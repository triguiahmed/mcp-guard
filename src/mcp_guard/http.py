"""Streamable HTTP relay: ``mcp-guard serve --upstream https://server/mcp``.

Clients point at the proxy's URL instead of the server's. Each POST body is checked
(``tools/call`` admitted or refused, ``tools/list`` noted), forwarded with the client's
headers (``Mcp-Session-Id``, ``MCP-Protocol-Version``, ``Authorization`` ...), and the
answer is transformed message by message, whether the server replies with plain JSON
or with an SSE stream. GET (server-initiated stream) and DELETE pass through.

Replies always arrive on the POST that carried the request, so call bookkeeping is
local to one HTTP request and two clients reusing the same JSON-RPC id cannot collide.
"""

from __future__ import annotations

import itertools
import json
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

from ._types import JSON, ToolCall
from .guard import Admission, Guard, idkey, parse_call, tools_list_request

log = logging.getLogger("mcp_guard.http")

_HOP_BY_HOP = frozenset(
    {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "upgrade",
     "te", "trailer", "proxy-authorization", "proxy-connection", "accept-encoding"}
)  # fmt: skip
_DROP_FROM_UPSTREAM = frozenset(
    {"content-length", "content-encoding", "transfer-encoding", "connection", "keep-alive"}
)
_ids = itertools.count(1)


def create_app(
    guard: Guard,
    upstream: str,
    *,
    path: str = "/mcp",
    client_factory: Callable[[], httpx.AsyncClient] | None = None,
) -> Starlette:
    """Build the proxy as an ASGI app. ``client_factory`` lets tests inject a transport."""
    state: dict[str, httpx.AsyncClient] = {}

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        factory = client_factory or (
            lambda: httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=None))
        )
        async with factory() as client:
            state["client"] = client
            yield

    async def endpoint(request: Request) -> Response:
        relay = _HttpExchange(guard, state["client"], upstream, request)
        return await relay.handle()

    return Starlette(
        routes=[Route(path, endpoint, methods=["GET", "POST", "DELETE"])], lifespan=lifespan
    )


class _HttpExchange:
    def __init__(self, guard: Guard, client: httpx.AsyncClient, upstream: str, request: Request):
        self.guard = guard
        self.client = client
        self.upstream = upstream
        self.request = request
        self.headers = {k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP}
        self.headers["accept-encoding"] = "identity"
        peer = request.client.host if request.client else "unknown"
        self.session = request.headers.get("mcp-session-id") or f"http:{peer}"
        self.calls: dict[str, Admission] = {}
        self.lists: set[str] = set()

    async def handle(self) -> Response:
        body = await self.request.body()
        if self.request.method != "POST":
            return await self._forward(body, local=[])
        try:
            payload = json.loads(body)
        except ValueError:
            return await self._forward(body, local=[])
        batch = isinstance(payload, list)
        messages = payload if batch else [payload]
        forward: list[Any] = []
        local: list[JSON] = []
        for message in messages:
            reply = await self._from_client(message)
            if reply is _FORWARD:
                forward.append(message)
            elif reply is not None:
                local.append(reply)
        if not forward:
            if not local:
                return Response(status_code=202)
            return _json_response(local if batch else local[0])
        content = (
            body
            if len(forward) == len(messages)
            else json.dumps(forward if batch else forward[0]).encode()
        )
        return await self._forward(content, local=local, batch=batch)

    async def _from_client(self, message: Any) -> Any:
        if not isinstance(message, dict):
            return _FORWARD
        method = message.get("method")
        if method == "tools/call" and "id" in message:
            parsed = parse_call(message, self.session)
            if not isinstance(parsed, ToolCall):
                return parsed
            routed = self.request.headers.get("mcp-name")
            if routed is not None and routed != parsed.name:
                # Never let a header-routing hop and the policy see different tools.
                return {
                    "jsonrpc": "2.0",
                    "id": parsed.request_id,
                    "error": {
                        "code": -32600,
                        "message": "mcp-guard: Mcp-Name header does not match params.name",
                    },
                }
            admission = await self.guard.admit(parsed, fetch_tools=self._fetch_tools)
            if admission.forward:
                self.calls[idkey(parsed.request_id)] = admission
                return _FORWARD
            return admission.reply
        if method == "tools/list" and "id" in message:
            self.lists.add(idkey(message["id"]))
        elif method == "notifications/cancelled":
            params = message.get("params")
            request_id = params.get("requestId") if isinstance(params, dict) else None
            if request_id is not None and self.guard.cancel(self.session, request_id):
                return None
        return _FORWARD

    def _from_server(self, message: Any) -> Any:
        if not isinstance(message, dict) or "method" in message or "id" not in message:
            return message
        key = idkey(message["id"])
        if key in self.calls:
            return self.guard.complete(self.calls.pop(key), message)
        if key in self.lists:
            self.lists.discard(key)
            return self.guard.on_tools_list(message)
        return message

    async def _forward(self, content: bytes, *, local: list[JSON], batch: bool = False) -> Response:
        request = self.client.build_request(
            self.request.method, self.upstream, headers=self.headers, content=content,
            params=self.request.query_params,
        )  # fmt: skip
        try:
            upstream = await self.client.send(request, stream=True)
        except httpx.HTTPError as e:
            self._abandon()
            log.warning("upstream unreachable: %s", e)
            return _json_response({"error": f"mcp-guard: upstream unreachable: {e}"}, status=502)
        headers = {
            k: v for k, v in upstream.headers.items() if k.lower() not in _DROP_FROM_UPSTREAM
        }
        ctype = upstream.headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype == "text/event-stream":
            return StreamingResponse(
                self._sse(upstream, local), status_code=upstream.status_code, headers=headers
            )
        try:
            data = await upstream.aread()
        finally:
            await upstream.aclose()
        if ctype == "application/json" and (self.calls or self.lists or local):
            try:
                parsed = json.loads(data) if data else None
            except ValueError:
                parsed = None
            if parsed is not None:
                items = parsed if isinstance(parsed, list) else [parsed]
                out = [m for m in (self._from_server(m) for m in items) if m is not None]
                out += local
                self._abandon()
                body = out if batch or isinstance(parsed, list) or len(out) > 1 else out[0]
                headers["content-type"] = "application/json"
                return Response(json.dumps(body), upstream.status_code, headers=headers)
        self._abandon()
        return Response(data, upstream.status_code, headers=headers)

    async def _sse(self, upstream: httpx.Response, local: list[JSON]) -> AsyncIterator[bytes]:
        try:
            for message in local:
                yield _sse_event([], message)
            event: list[str] = []
            async for line in upstream.aiter_lines():
                if line:
                    event.append(line)
                    continue
                if event:
                    yield self._transform_event(event)
                    event = []
            if event:
                yield self._transform_event(event)
        finally:
            await upstream.aclose()
            self._abandon()

    def _transform_event(self, lines: list[str]) -> bytes:
        data = [line[5:].removeprefix(" ") for line in lines if line.startswith("data:")]
        other = [line for line in lines if not line.startswith("data:")]
        if not data:
            return ("\n".join(lines) + "\n\n").encode()
        try:
            message = json.loads("\n".join(data))
        except ValueError:
            return ("\n".join(lines) + "\n\n").encode()
        out = self._from_server(message)
        if out is message:
            return ("\n".join(lines) + "\n\n").encode()
        return _sse_event(other, out)

    async def _fetch_tools(self, call: ToolCall) -> JSON | None:
        request_id = f"mcp-guard-{next(_ids)}"
        body = json.dumps(tools_list_request(call, request_id)).encode()
        # 2026-07-28 HTTP routing headers must describe *this* body, not the client's call.
        headers = {k: v for k, v in self.headers.items() if not _routing_header(k)}
        if "mcp-method" in {k.lower() for k in self.headers}:
            headers["mcp-method"] = "tools/list"
        response = await self.client.post(self.upstream, headers=headers, content=body)
        ctype = response.headers.get("content-type", "")
        messages: list[Any] = []
        if "text/event-stream" in ctype:
            for chunk in response.text.split("\n\n"):
                data = [
                    ln[5:].removeprefix(" ") for ln in chunk.splitlines() if ln.startswith("data:")
                ]
                if data:
                    try:
                        messages.append(json.loads("\n".join(data)))
                    except ValueError:
                        continue
        elif response.content:
            parsed = response.json()
            messages = parsed if isinstance(parsed, list) else [parsed]
        for message in messages:
            if isinstance(message, dict) and message.get("id") == request_id:
                return message
        return None

    def _abandon(self) -> None:
        for admission in self.calls.values():
            self.guard.abandon(admission)
        self.calls.clear()


_FORWARD = object()


def _routing_header(name: str) -> bool:
    lower = name.lower()
    return lower in ("mcp-method", "mcp-name") or lower.startswith("mcp-param-")


def _sse_event(other_lines: list[str], message: Any) -> bytes:
    lines = [*other_lines, f"data: {json.dumps(message, ensure_ascii=False)}"]
    return ("\n".join(lines) + "\n\n").encode()


def _json_response(body: Any, status: int = 200) -> Response:
    return Response(json.dumps(body), status, media_type="application/json")
