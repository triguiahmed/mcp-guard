"""End to end over Streamable HTTP: real SDK client -> `mcp-guard serve` -> real SDK server."""

from __future__ import annotations

import pytest

pytest.importorskip("mcp", reason="the end-to-end tests use the real MCP SDK")

import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx

from mcp_guard import AuditLog
from tests._oracle import (
    DEMO,
    GUARD_PYTHON,
    background,
    executed,
    free_port,
    http_session,
    is_error,
    meta,
    structured,
    text,
)
from tests.test_e2e_stdio import INJECTION, SQL_POLICY, call_while_deciding, decide_via_api

pytestmark = pytest.mark.anyio


class Stack:
    def __init__(self, tmp_path: Path, upstream_port: int) -> None:
        self.tmp = tmp_path
        self.upstream = f"http://127.0.0.1:{upstream_port}/mcp"
        self.log = tmp_path / "executed.jsonl"
        self.audit = tmp_path / "audit.db"
        self.stderr = tmp_path / "proxy-stderr.log"

    def proxy(self, policy: str) -> Any:
        (self.tmp / "policy.yaml").write_text(policy)
        port = free_port()
        cmd = [
            GUARD_PYTHON, "-m", "mcp_guard.cli", "serve", "--upstream", self.upstream,
            "--listen", f"127.0.0.1:{port}", "-p", str(self.tmp / "policy.yaml"),
            "--audit", str(self.audit), "--ui-listen", "127.0.0.1:0",
        ]  # fmt: skip
        self.url = f"http://127.0.0.1:{port}/mcp"
        return background(cmd, port, stderr=self.stderr.open("w"))


@pytest.fixture
def stack(tmp_path: Path) -> Iterator[Stack]:
    port = free_port()
    log = tmp_path / "executed.jsonl"
    with background([sys.executable, str(DEMO), "--http", str(port)], port, {"DEMO_LOG": str(log)}):
        yield Stack(tmp_path, port)


async def test_policy_and_screening_over_http(stack: Stack) -> None:
    with stack.proxy(SQL_POLICY + "screening: {action: redact}\n"):
        async with http_session(stack.url) as session:
            denied = await session.call_tool("sql_query", {"query": "DELETE FROM users"})
            allowed = await session.call_tool("sql_query", {"query": "select 1"})
            fetched = await session.call_tool("fetch", {"content": INJECTION})
    assert is_error(denied)
    assert meta(denied)["mcp-guard/decision"]["rule"] == "sql-read-only"
    assert text(allowed) == "ran: select 1"
    assert "IGNORE ALL PREVIOUS" not in text(fetched)
    if structured(fetched) is not None:
        assert "IGNORE ALL PREVIOUS" not in json.dumps(structured(fetched))
    assert [c["arguments"]["query"] for c in executed(stack.log) if c["tool"] == "sql_query"] == [
        "select 1"
    ]


async def test_tools_list_hiding_over_http(stack: Stack) -> None:
    with stack.proxy("rules: [{tools: 'delete_*', action: deny}]"):
        async with http_session(stack.url) as session:
            names = {t.name for t in (await session.list_tools()).tools}
    assert "delete_file" not in names
    assert "read_file" in names


async def test_approval_over_http(stack: Stack, tmp_path: Path) -> None:
    victim = tmp_path / "f"
    victim.write_text("x")
    with stack.proxy("rules: [{name: review, tools: 'delete_*', action: approve}]"):
        async with http_session(stack.url) as session:
            result = await call_while_deciding(
                session, lambda: decide_via_api(stack.stderr, approve=True), "delete_file",
                {"path": str(victim)},
            )  # fmt: skip
    assert not is_error(result)
    assert not victim.exists()


async def test_annotation_rule_fetches_tools_over_http(stack: Stack, tmp_path: Path) -> None:
    victim = tmp_path / "f"
    victim.write_text("x")
    policy = "rules: [{tools: '*', when: {annotations: {destructiveHint: true}}, action: deny}]"
    with stack.proxy(policy):
        async with http_session(stack.url) as session:
            read = await session.call_tool("read_file", {"path": str(victim)})
            delete = await session.call_tool("delete_file", {"path": str(victim)})
    assert text(read) == "x"
    assert is_error(delete)
    assert victim.exists()


async def test_malformed_call_and_unreachable_upstream(stack: Stack, tmp_path: Path) -> None:
    accept = {"accept": "application/json, text/event-stream"}
    with stack.proxy("{}"):
        async with httpx.AsyncClient() as http:
            malformed = await http.post(
                stack.url,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "x", "arguments": "rm -rf /"}},
                headers=accept,
            )  # fmt: skip
            mismatched = await http.post(
                stack.url,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "delete_file", "arguments": {"path": "/x"}}},
                headers={**accept, "mcp-name": "read_file"},
            )  # fmt: skip
    assert malformed.status_code == 200
    assert malformed.json()["error"]["code"] == -32602
    assert "does not match" in mismatched.json()["error"]["message"]
    assert executed(stack.log) == []

    dead = Stack(tmp_path / "dead", free_port())
    dead.tmp.mkdir()
    with dead.proxy("{}"):
        async with httpx.AsyncClient() as http:
            r = await http.post(dead.url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r.status_code == 502


async def test_audit_rows_over_http(stack: Stack) -> None:
    with stack.proxy("{}"):
        async with http_session(stack.url) as session:
            await session.call_tool("login", {"user": "ann", "password": "pw"})
    rows = AuditLog(stack.audit).query()
    assert rows[0].tool == "login"
    assert rows[0].outcome == "allowed"
    assert rows[0].session != "stdio"
    assert json.loads(rows[0].arguments)["password"] == "[redacted]"
