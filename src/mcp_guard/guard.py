"""The transport-independent core: what happens to one ``tools/call`` and one ``tools/list``.

The relays in ``stdio.py`` and ``http.py`` move bytes and correlate request ids. Every
decision is made here:

* ``admit`` runs a call through quarantine, policy, rate limits and approval and says
  whether to forward it or which reply to send instead;
* ``complete`` screens the server's result and closes the audit row;
* ``on_tools_list`` learns tool annotations, screens descriptions and hides tools that
  are always denied.

Results are always new dicts; messages from either side are never mutated in place.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import anyio

from ._types import JSON, Action, Decision, Finding, Outcome, RequestId, ScreenAction, ToolCall
from .approvals import ApprovalBroker, PendingApproval
from .audit import AuditLog
from .policy import Policy
from .ratelimit import RateLimiter
from .screening import Screener, finding_json

log = logging.getLogger("mcp_guard")

PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
"""Present in ``params._meta`` of every request in the 2026-07-28 (stateless) era."""

FetchTools = Callable[[ToolCall], Awaitable["JSON | None"]]
"""Ask the upstream server for ``tools/list`` on behalf of ``call``; returns the response."""

_FETCH_TIMEOUT = 10.0
_MAX_CONTINUATIONS = 1024


@dataclass(slots=True)
class Admission:
    """What ``Guard.admit`` decided for one call."""

    call: ToolCall
    forward: bool
    reply: JSON | None
    """Message to send back to the client instead of forwarding. ``None`` with
    ``forward=False`` means: send nothing (the client cancelled the request)."""
    outcome: Outcome
    decision: Decision
    row: int | None = None
    approver: str | None = None
    started: float = field(default_factory=time.monotonic)


class Guard:
    def __init__(
        self,
        policy: Policy,
        *,
        audit: AuditLog | None = None,
        approvals: ApprovalBroker | None = None,
        limiter: RateLimiter | None = None,
        screener: Screener | None = None,
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.approvals = approvals
        self.limiter = limiter or RateLimiter(policy.rate_limits)
        self.screener = screener or Screener(
            policy.screening.extra_patterns, max_scan_chars=policy.screening.max_scan_chars
        )
        self._annotations: dict[str, JSON] = {}
        self._quarantined: dict[str, list[Finding]] = {}
        self._continuations: OrderedDict[str, str] = OrderedDict()
        self._held: dict[tuple[str, str], str] = {}

    # -- tools/call -----------------------------------------------------------------

    async def admit(self, call: ToolCall, fetch_tools: FetchTools | None = None) -> Admission:
        row = self.audit.start(call.session, call.name, call.arguments) if self.audit else None

        if call.name in self._quarantined:
            decision = Decision(Action.DENY, "screening", "its description failed screening")
            return self._refuse(call, row, decision, Outcome.DENIED)

        annotations = self._annotations.get(call.name)
        if annotations is None and fetch_tools and self.policy.uses_annotations:
            annotations = await self._fetch_annotations(call, fetch_tools)

        decision = self.policy.evaluate(call.name, call.arguments, annotations)
        if decision.action is Action.DENY:
            return self._refuse(call, row, decision, Outcome.DENIED)

        wait = self.limiter.acquire(call.session, call.name)
        if wait is not None:
            limited = Decision(
                Action.DENY, "rate_limits", f"rate limit reached, retry in {wait:.0f}s"
            )
            return self._refuse(call, row, limited, Outcome.RATE_LIMITED)

        if decision.action is Action.APPROVE:
            if call.request_state is not None and self._is_continuation(call):
                return self._forward(call, row, decision, Outcome.APPROVED, "continuation")
            if self.approvals is None:
                refused = Decision(Action.DENY, decision.rule, "approval required but no approver")
                return self._refuse(call, row, refused, Outcome.DENIED)
            held = (call.session, idkey(call.request_id))

            def remember(item: PendingApproval) -> None:
                self._held[held] = item.id

            try:
                result = await self.approvals.request(call, decision.rule, on_created=remember)
            finally:
                self._held.pop(held, None)
            if result.outcome is Outcome.APPROVED:
                return self._forward(call, row, decision, Outcome.APPROVED, result.by)
            if result.outcome is Outcome.CANCELLED:
                self._finish(row, Outcome.CANCELLED, decision)
                return Admission(call, False, None, Outcome.CANCELLED, decision, row)
            text = (
                "was rejected by" if result.outcome is Outcome.REJECTED else "timed out waiting for"
            )
            refused = Decision(Action.DENY, decision.rule, f"the call {text} human approval")
            return self._refuse(call, row, refused, result.outcome, approver=result.by)

        return self._forward(call, row, decision, Outcome.ALLOWED, None)

    def cancel(self, session: str, request_id: RequestId) -> bool:
        """Handle ``notifications/cancelled``. True if the call was still held here
        (the server never saw it, so the notification must not be forwarded)."""
        approval_id = self._held.get((session, idkey(request_id)))
        if approval_id is None or self.approvals is None:
            return False
        self.approvals.cancel(approval_id)
        return True

    def complete(self, admission: Admission, response: JSON) -> JSON:
        """Screen a forwarded call's response and close its audit row."""
        latency_ms = (time.monotonic() - admission.started) * 1000
        result = response.get("result")
        if not isinstance(result, dict):
            error = response.get("error")
            reason = error.get("message") if isinstance(error, dict) else None
            self._finish(
                admission.row, admission.outcome, admission.decision, latency_ms=latency_ms,
                approver=admission.approver, is_error=True, reason=reason,
            )  # fmt: skip
            return response

        if result.get("resultType") == "input_required":
            state = result.get("requestState")
            if admission.outcome is Outcome.APPROVED and isinstance(state, str):
                self._remember_continuation(admission.call, state)
            self._finish(
                admission.row, admission.outcome, admission.decision, latency_ms=latency_ms,
                approver=admission.approver, reason="input_required",
            )  # fmt: skip
            return response

        action = self.policy.screening.action
        findings = self.screener.screen_result(result) if action is not ScreenAction.OFF else []
        new_result = self.screener.apply(result, findings, action)
        if findings:
            log.warning(
                "screening: %d finding(s) in result of %s (%s)",
                len(findings),
                admission.call.name,
                action.value,
                extra={
                    "tool": admission.call.name,
                    "findings": [finding_json(f) for f in findings],
                },
            )
        self._finish(
            admission.row, admission.outcome, admission.decision, latency_ms=latency_ms,
            approver=admission.approver, is_error=bool(new_result.get("isError")),
            findings=findings, result=_preview(new_result),
        )  # fmt: skip
        return {**response, "result": new_result}

    def abandon(self, admission: Admission) -> None:
        """A forwarded call will never get a response (transport closed)."""
        self._finish(admission.row, Outcome.FAILED, admission.decision, reason="no response")

    # -- tools/list -----------------------------------------------------------------

    def on_tools_list(self, response: JSON) -> JSON:
        """Learn annotations, screen descriptions and hide always-denied tools."""
        result = response.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return response
        action = self.policy.screening.action
        screen = self.policy.screening.tool_descriptions and action is not ScreenAction.OFF
        tools: list[Any] = []
        for tool in result["tools"]:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                tools.append(tool)
                continue
            name = tool["name"]
            annotations = tool.get("annotations")
            self._annotations[name] = dict(annotations) if isinstance(annotations, dict) else {}
            findings = self.screener.screen_tool(tool) if screen else []
            if findings:
                log.warning(
                    "screening: tool %s has a suspicious description (%s)",
                    name,
                    action.value,
                    extra={"tool": name, "findings": [finding_json(f) for f in findings]},
                )
                if action is ScreenAction.BLOCK:
                    self._quarantined[name] = findings
                    continue
                if action is ScreenAction.REDACT:
                    tool = self.screener.apply_to_tool(tool)
            else:
                self._quarantined.pop(name, None)
            if self.policy.hide_denied_tools and self.policy.always_denied(
                name, self._annotations[name]
            ):
                continue
            tools.append(tool)
        return {**response, "result": {**result, "tools": tools}}

    # -- internals ------------------------------------------------------------------

    async def _fetch_annotations(self, call: ToolCall, fetch_tools: FetchTools) -> JSON | None:
        response: JSON | None = None
        with anyio.move_on_after(_FETCH_TIMEOUT):
            try:
                response = await fetch_tools(call)
            except Exception:
                log.exception("could not fetch tools/list for annotation rules")
        if response is not None:
            self.on_tools_list(response)
        return self._annotations.get(call.name)

    def _forward(
        self, call: ToolCall, row: int | None, decision: Decision, outcome: Outcome, by: str | None
    ) -> Admission:
        # Record the decision now: if no response ever comes, the row still says who let
        # the call through (latency stays empty until the response arrives).
        self._finish(row, outcome, decision, approver=by)
        return Admission(call, True, None, outcome, decision, row, approver=by)

    def _refuse(
        self,
        call: ToolCall,
        row: int | None,
        decision: Decision,
        outcome: Outcome,
        approver: str | None = None,
    ) -> Admission:
        reason = decision.message or (
            f"rule '{decision.rule}'"
            if decision.rule
            else f"default action '{decision.action.value}'"
        )
        where = f" (rule '{decision.rule}')" if decision.rule and decision.message else ""
        text = f"mcp-guard: the call to '{call.name}' was not run{where}: {reason}."
        log.info(
            "%s %s (%s)",
            outcome.value,
            call.name,
            reason,
            extra={"tool": call.name, "outcome": outcome.value, "rule": decision.rule},
        )
        self._finish(row, outcome, decision, approver=approver, reason=reason, is_error=True)
        return Admission(
            call, False, tool_error(call, text, outcome, decision), outcome, decision, row
        )

    def _finish(
        self,
        row: int | None,
        outcome: Outcome,
        decision: Decision,
        *,
        latency_ms: float | None = None,
        approver: str | None = None,
        is_error: bool | None = None,
        reason: str | None = None,
        findings: list[Finding] | None = None,
        result: str | None = None,
    ) -> None:
        if self.audit is None or row is None:
            return
        self.audit.finish(
            row,
            outcome,
            rule=decision.rule,
            reason=reason,
            approver=approver,
            latency_ms=latency_ms,
            is_error=is_error,
            findings=findings or (),
            result=result,
        )

    def _remember_continuation(self, call: ToolCall, state: str) -> None:
        self._continuations[state] = _digest(call)
        while len(self._continuations) > _MAX_CONTINUATIONS:
            self._continuations.popitem(last=False)

    def _is_continuation(self, call: ToolCall) -> bool:
        state = call.request_state
        return state is not None and self._continuations.get(state) == _digest(call)


def parse_call(message: JSON, session: str) -> ToolCall | JSON | None:
    """Turn a ``tools/call`` request into a ``ToolCall``.

    Returns ``None`` for any other message, or a JSON-RPC error response when the call
    is malformed: a call whose arguments the policy cannot read is refused, not forwarded.
    """
    if message.get("method") != "tools/call" or "id" not in message:
        return None
    request_id = message["id"]
    params = message.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        return _rpc_error(request_id, -32602, "mcp-guard: tools/call needs params.name")
    arguments = params.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _rpc_error(request_id, -32602, "mcp-guard: tools/call arguments must be an object")
    meta = params.get("_meta")
    state = params.get("requestState")
    return ToolCall(
        request_id=request_id,
        name=params["name"],
        arguments=arguments,
        session=session,
        meta=meta if isinstance(meta, dict) else None,
        request_state=state if isinstance(state, str) else None,
        raw=message,
    )


def tools_list_request(call: ToolCall, request_id: str) -> JSON:
    """A ``tools/list`` request the proxy sends for itself, in the client's protocol era."""
    message: JSON = {"jsonrpc": "2.0", "id": request_id, "method": "tools/list"}
    if call.meta and PROTOCOL_VERSION_META in call.meta:
        envelope = {k: v for k, v in call.meta.items() if k.startswith("io.modelcontextprotocol/")}
        message["params"] = {"_meta": envelope}
    return message


def tool_error(call: ToolCall, text: str, outcome: Outcome, decision: Decision) -> JSON:
    """A ``CallToolResult`` with ``isError``, so the model sees why and can adapt."""
    result: JSON = {
        "content": [{"type": "text", "text": text}],
        "isError": True,
        "_meta": {"mcp-guard/decision": {"outcome": outcome.value, "rule": decision.rule}},
    }
    if call.meta and PROTOCOL_VERSION_META in call.meta:
        result["resultType"] = "complete"
    return {"jsonrpc": "2.0", "id": call.request_id, "result": result}


def _rpc_error(request_id: Any, code: int, message: str) -> JSON:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def idkey(request_id: Any) -> str:
    """Stable map key for a JSON-RPC id (keeps ``1`` and ``"1"`` apart)."""
    return json.dumps(request_id)


def _digest(call: ToolCall) -> str:
    payload = json.dumps([call.name, call.arguments], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def _preview(result: JSON) -> str:
    parts = [
        block.get("text", "")
        for block in result.get("content") or []
        if isinstance(block, dict) and block.get("type") == "text"
    ]
    return "\n".join(p for p in parts if isinstance(p, str))
