"""The test oracle: real MCP SDK clients talking to a real SDK server, with and without
the proxy in between. Nothing here imitates the protocol; if the SDK accepts it on the
wire, so do the tests. Works with mcp 1.x and 2.x (field names changed between them).
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from importlib.metadata import version
from pathlib import Path
from typing import IO, Any, TextIO

import anyio
from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

DEMO = Path(__file__).parent / "servers" / "demo_server.py"
GUARD_PYTHON = os.environ.get("MCP_GUARD_PYTHON", sys.executable)
"""Interpreter that runs the proxy. CI points it at an environment pinned to the oldest
supported dependencies, while the SDK client and servers keep their own environment."""
MCP_MAJOR = int(version("mcp").split(".")[0])
UI_LINE = re.compile(r"approval UI at (http://\S+?)/\?token=(\S+)")


def attr(obj: Any, *names: str) -> Any:
    for name in names:
        if hasattr(obj, name):
            return getattr(obj, name)
    raise AttributeError(names[0])


def is_error(result: Any) -> bool:
    return bool(attr(result, "is_error", "isError"))


def text(result: Any) -> str:
    return "\n".join(c.text for c in result.content if getattr(c, "type", None) == "text")


def structured(result: Any) -> Any:
    return attr(result, "structured_content", "structuredContent")


def meta(result: Any) -> dict[str, Any]:
    return attr(result, "meta", "_meta") or {}


def proxy_command(
    policy: Path, audit: Path, *server: str, ui_listen: str = "127.0.0.1:0"
) -> list[str]:
    return [
        GUARD_PYTHON, "-m", "mcp_guard.cli", "run", "-p", str(policy), "--audit", str(audit),
        "--ui-listen", ui_listen, "--", *server,
    ]  # fmt: skip


def demo_command() -> list[str]:
    return [sys.executable, str(DEMO)]


@asynccontextmanager
async def stdio_session(
    command: list[str],
    env: dict[str, str] | None = None,
    errlog: TextIO | None = None,
    **session_kwargs: Any,
) -> AsyncIterator[ClientSession]:
    params = StdioServerParameters(
        command=command[0], args=command[1:], env={**os.environ, **(env or {})}
    )
    async with (
        stdio_client(params, errlog=errlog or sys.stderr) as streams,
        ClientSession(streams[0], streams[1], **session_kwargs) as session,
    ):
        await session.initialize()
        yield session


@asynccontextmanager
async def http_session(url: str) -> AsyncIterator[ClientSession]:
    async with (
        streamable_http_client(url) as streams,
        ClientSession(streams[0], streams[1]) as session,
    ):
        await session.initialize()
        yield session


def executed(log: Path) -> list[dict[str, Any]]:
    """Tool calls the demo server actually ran."""
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines()]


async def ui_from_log(path: Path, timeout: float = 15) -> tuple[str, str]:
    """Read the approval UI URL and token the proxy printed to stderr."""
    with anyio.fail_after(timeout):
        while True:
            if path.exists() and (m := UI_LINE.search(path.read_text())):
                return m.group(1), m.group(2)
            await anyio.sleep(0.05)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, proc: subprocess.Popen[Any], timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with {proc.returncode}")
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise TimeoutError(f"port {port} never opened")


@contextmanager
def background(command: list[str], port: int, env: dict[str, str] | None = None,
               stderr: IO[str] | None = None) -> Iterator[subprocess.Popen[Any]]:  # fmt: skip
    proc = subprocess.Popen(
        command, env={**os.environ, **(env or {})}, stdout=subprocess.DEVNULL,
        stderr=stderr or subprocess.DEVNULL,
    )  # fmt: skip
    try:
        wait_port(port, proc)
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()
