"""Human approval for held tool calls.

A call that needs approval waits on an event until someone decides, the timeout
passes (treated as a rejection) or the client cancels the request. Decisions come in
through the web UI (``mcp_guard.web``). Each pending approval also has its own
capability key, so a link sent by webhook can approve exactly one call and nothing else.
"""

from __future__ import annotations

import json
import logging
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import anyio
import httpx

from ._types import JSON, Outcome, ToolCall
from .policy import Webhook

log = logging.getLogger("mcp_guard.approvals")

Notifier = Callable[["PendingApproval"], Awaitable[None]]


@dataclass(slots=True)
class PendingApproval:
    id: str
    key: str
    """Secret for the single-use approval link. Never shown in the shared UI list."""
    tool: str
    arguments: JSON
    session: str
    rule: str | None
    created: float
    expires: float
    event: anyio.Event = field(repr=False)
    approved: bool | None = None
    by: str | None = None
    cancelled: bool = False

    def public(self) -> JSON:
        return {
            "id": self.id,
            "tool": self.tool,
            "arguments": self.arguments,
            "session": self.session,
            "rule": self.rule,
            "created": self.created,
            "expires": self.expires,
        }


@dataclass(frozen=True, slots=True)
class ApprovalResult:
    outcome: Outcome
    """``APPROVED``, ``REJECTED``, ``TIMEOUT`` or ``CANCELLED``."""
    by: str | None = None


class ApprovalBroker:
    def __init__(
        self,
        timeout: float,
        notifiers: list[Notifier] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.timeout = timeout
        self.notifiers = list(notifiers or [])
        self._clock = clock
        self._pending: dict[str, PendingApproval] = {}

    def pending(self) -> list[PendingApproval]:
        return sorted(self._pending.values(), key=lambda p: p.created)

    def get(self, approval_id: str) -> PendingApproval | None:
        return self._pending.get(approval_id)

    async def request(
        self,
        call: ToolCall,
        rule: str | None,
        on_created: Callable[[PendingApproval], None] | None = None,
    ) -> ApprovalResult:
        now = self._clock()
        item = PendingApproval(
            id=secrets.token_hex(4),
            key=secrets.token_urlsafe(24),
            tool=call.name,
            arguments=call.arguments,
            session=call.session,
            rule=rule,
            created=now,
            expires=now + self.timeout,
            event=anyio.Event(),
        )
        self._pending[item.id] = item
        if on_created:
            on_created(item)
        try:
            for notify in self.notifiers:
                with anyio.move_on_after(5):
                    try:
                        await notify(item)
                    except Exception:
                        log.exception("approval notifier failed", extra={"approval": item.id})
            with anyio.move_on_after(max(0.0, item.expires - self._clock())):
                await item.event.wait()
        finally:
            self._pending.pop(item.id, None)
        if item.cancelled:
            return ApprovalResult(Outcome.CANCELLED)
        if item.approved is None:
            return ApprovalResult(Outcome.TIMEOUT)
        return ApprovalResult(Outcome.APPROVED if item.approved else Outcome.REJECTED, item.by)

    def decide(self, approval_id: str, approve: bool, by: str, key: str | None = None) -> bool:
        """Record a decision. With ``key``, it must match that approval's link secret.

        Returns ``False`` if the approval is unknown, already decided or the key is wrong.
        """
        item = self._pending.get(approval_id)
        if item is None or item.event.is_set():
            return False
        if key is not None and not secrets.compare_digest(key, item.key):
            return False
        item.approved = approve
        item.by = by
        item.event.set()
        return True

    def cancel(self, approval_id: str) -> None:
        item = self._pending.get(approval_id)
        if item is not None and not item.event.is_set():
            item.cancelled = True
            item.event.set()


def stderr_notifier(base_url: Callable[[], str | None]) -> Notifier:
    """Print each pending approval with its one-call link to stderr (the proxy's log)."""

    async def notify(item: PendingApproval) -> None:
        url = base_url()
        link = f"{url}/approvals/{item.id}?key={item.key}" if url else "(approval UI not running)"
        log.warning(
            "approval needed for %s %s -> %s",
            item.tool,
            json.dumps(item.arguments, ensure_ascii=False)[:300],
            link,
            extra={"approval": item.id, "tool": item.tool},
        )

    return notify


def webhook_notifier(hook: Webhook, base_url: Callable[[], str | None]) -> Notifier:
    """POST each pending approval to a webhook (generic JSON or a Slack incoming webhook).

    The link opens a confirmation page; it never approves on GET, because chat apps
    fetch links to build previews.
    """

    async def notify(item: PendingApproval) -> None:
        url = base_url()
        link = f"{url}/approvals/{item.id}?key={item.key}" if url else None
        args = json.dumps(item.arguments, ensure_ascii=False)
        if hook.format == "slack":
            body: JSON = {
                "text": f"mcp-guard: approval needed for `{item.tool}`\n```{args[:1500]}```\n"
                + (f"<{link}|Review and decide>" if link else "Open the approval UI to decide.")
            }
        else:
            body = {**item.public(), "approve_url": link}
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.post(hook.url, json=body)
            response.raise_for_status()

    return notify
