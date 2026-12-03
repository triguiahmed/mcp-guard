"""stdio relay: the client launches ``mcp-guard run -- <server command>`` instead of the server.

Messages are newline-delimited JSON-RPC in both directions. Only ``tools/call``,
``tools/list`` and ``notifications/cancelled`` from the client, and the responses to
them, are looked at. Every other line is forwarded byte for byte, so features the
proxy does not know about (resources, prompts, sampling, elicitation, new protocol
methods) keep working.

Request ids are only unique per direction (a server's ``elicitation/create`` may reuse
id 1 while the client's ``initialize`` is id 1), so a server message counts as a reply
to the client only if it has no ``method``.
"""

from __future__ import annotations

import itertools
import json
import logging
import subprocess
import sys
from collections.abc import Mapping, Sequence
from typing import Any, BinaryIO

import anyio
import anyio.abc
from anyio.streams.memory import MemoryObjectSendStream

from ._types import JSON, ToolCall
from .guard import Admission, Guard, idkey, parse_call, tools_list_request

log = logging.getLogger("mcp_guard.stdio")

_INTERNAL_PREFIX = "mcp-guard-"
_SHUTDOWN_GRACE = 5.0


class StdioRelay:
    def __init__(self, guard: Guard, *, session: str = "stdio") -> None:
        self.guard = guard
        self.session = session
        self._calls: dict[str, Admission] = {}
        self._lists: set[str] = set()
        self._internal: dict[str, MemoryObjectSendStream[JSON]] = {}
        self._ids = itertools.count(1)
        self._to_client = anyio.Lock()
        self._to_server = anyio.Lock()
        self._client_out: BinaryIO = sys.stdout.buffer
        self._proc: anyio.abc.Process | None = None
        self._inflight = 0
        self._idle = anyio.Event()
        self._idle.set()

    async def run(
        self,
        command: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
    ) -> int:
        """Run until the client closes stdin or the server exits. Returns the server's exit code."""
        client_in = client_in or sys.stdin.buffer
        self._client_out = client_out or sys.stdout.buffer
        proc = await anyio.open_process(
            list(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
            env=dict(env) if env is not None else None, cwd=cwd,
        )  # fmt: skip
        self._proc = proc
        async with proc, anyio.create_task_group() as tg:
            tg.start_soon(self._client_loop, client_in, tg)
            await self._server_loop()
            tg.cancel_scope.cancel()
        for admission in self._calls.values():
            self.guard.abandon(admission)
        self._calls.clear()
        return proc.returncode if proc.returncode is not None else 0

    # -- client -> server -----------------------------------------------------------

    async def _client_loop(self, client_in: BinaryIO, tg: anyio.abc.TaskGroup) -> None:
        while True:
            line = await anyio.to_thread.run_sync(client_in.readline, abandon_on_cancel=True)
            if not line:
                break
            message = _parse(line)
            if isinstance(message, list):
                for item in message:  # JSON-RPC batch (2025-03-26 only): handle one by one
                    await self._from_client(item, json.dumps(item).encode() + b"\n", tg)
            else:
                await self._from_client(message, line, tg)
        # Like a server reading stdin directly, let calls already received reach the
        # server (after policy and approval) before it sees EOF.
        await self._idle.wait()
        await self._close_server()

    async def _from_client(self, message: Any, line: bytes, tg: anyio.abc.TaskGroup) -> None:
        if not isinstance(message, dict):
            await self._send_server(line)
            return
        method = message.get("method")
        if method == "tools/call" and "id" in message:
            self._inflight += 1
            self._idle = anyio.Event()
            tg.start_soon(self._handle_call, message)
            return
        if method == "tools/list" and "id" in message:
            self._lists.add(idkey(message["id"]))
        elif method == "notifications/cancelled":
            params = message.get("params")
            request_id = params.get("requestId") if isinstance(params, dict) else None
            if request_id is not None and self.guard.cancel(self.session, request_id):
                return  # the server never saw that request
        await self._send_server(line)

    async def _handle_call(self, message: JSON) -> None:
        try:
            await self._admit_and_send(message)
        finally:
            self._inflight -= 1
            if self._inflight == 0:
                self._idle.set()

    async def _admit_and_send(self, message: JSON) -> None:
        parsed = parse_call(message, self.session)
        if parsed is None:  # pragma: no cover - _from_client only routes tools/call here
            return
        if not isinstance(parsed, ToolCall):
            await self._send_client(parsed)
            return
        admission = await self.guard.admit(parsed, fetch_tools=self._fetch_tools)
        if admission.forward:
            self._calls[idkey(parsed.request_id)] = admission
            await self._send_server(_dump(message))
        elif admission.reply is not None:
            await self._send_client(admission.reply)

    async def _fetch_tools(self, call: ToolCall) -> JSON | None:
        request_id = f"{_INTERNAL_PREFIX}{next(self._ids)}"
        send, receive = anyio.create_memory_object_stream[JSON](1)
        self._internal[idkey(request_id)] = send
        try:
            await self._send_server(_dump(tools_list_request(call, request_id)))
            async with receive:
                return await receive.receive()
        finally:
            self._internal.pop(idkey(request_id), None)
            send.close()

    # -- server -> client -----------------------------------------------------------

    async def _server_loop(self) -> None:
        stdout = self._proc.stdout if self._proc else None
        if stdout is None:
            return
        async for line in _lines(stdout):
            message = _parse(line)
            if isinstance(message, list):
                items = [self._from_server(m) for m in message]
                kept = [m for m in items if m is not None]
                if kept:
                    await self._send_client_bytes(_dump(kept))
                continue
            out = self._from_server(message)
            if out is message:
                await self._send_client_bytes(line if line.endswith(b"\n") else line + b"\n")
            elif out is not None:
                await self._send_client(out)

    def _from_server(self, message: Any) -> Any:
        if not isinstance(message, dict) or "method" in message or "id" not in message:
            return message
        key = idkey(message["id"])
        if key in self._internal:
            self._internal[key].send_nowait(message)
            return None
        if key in self._calls:
            return self.guard.complete(self._calls.pop(key), message)
        if key in self._lists:
            self._lists.discard(key)
            return self.guard.on_tools_list(message)
        return message

    # -- io -------------------------------------------------------------------------

    async def _send_client(self, message: Any) -> None:
        await self._send_client_bytes(_dump(message))

    async def _send_client_bytes(self, data: bytes) -> None:
        out = self._client_out

        def write() -> None:
            out.write(data)
            out.flush()

        async with self._to_client:
            await anyio.to_thread.run_sync(write)

    async def _send_server(self, data: bytes) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            return
        async with self._to_server:
            try:
                await proc.stdin.send(data if data.endswith(b"\n") else data + b"\n")
            except (anyio.BrokenResourceError, anyio.ClosedResourceError):
                log.warning("server stdin closed; dropping message")

    async def _close_server(self) -> None:
        proc = self._proc
        if proc is None:
            return
        if proc.stdin is not None:
            await proc.stdin.aclose()
        with anyio.move_on_after(_SHUTDOWN_GRACE):
            await proc.wait()
            return
        proc.terminate()


async def _lines(stream: anyio.abc.ByteReceiveStream) -> Any:
    buffer = bytearray()
    while True:
        try:
            chunk = await stream.receive()
        except (anyio.EndOfStream, anyio.ClosedResourceError, anyio.BrokenResourceError):
            break
        buffer.extend(chunk)
        while (end := buffer.find(b"\n")) >= 0:
            yield bytes(buffer[: end + 1])
            del buffer[: end + 1]
    if buffer:
        yield bytes(buffer)


def _parse(line: bytes) -> Any:
    try:
        return json.loads(line)
    except ValueError:
        return None


def _dump(message: Any) -> bytes:
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
