"""Raw JSON-RPC lines through `mcp-guard run`, for cases an SDK client will not send:
malformed calls, batches, ids that differ only by type, garbage lines, exit codes."""

from __future__ import annotations

import pytest

pytest.importorskip("mcp", reason="the end-to-end tests use the real MCP SDK")

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from tests._oracle import demo_command, executed, proxy_command

INIT = {
    "jsonrpc": "2.0", "id": 0, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "raw", "version": "0"}},
}  # fmt: skip
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def exchange(
    tmp_path: Path, lines: list[Any], policy: str = "{}", expect: int = 1
) -> tuple[list[Any], Path]:
    """Send lines (dicts JSON-encoded, strings as-is), read until ``expect`` responses with
    the test's ids (>= 1) arrive, then close stdin, as a real client would."""
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(policy)
    log = tmp_path / "executed.jsonl"
    proc = subprocess.Popen(
        proxy_command(policy_path, tmp_path / "audit.db", *demo_command()),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={**os.environ, "DEMO_LOG": str(log)},
    )  # fmt: skip
    assert proc.stdin is not None
    assert proc.stdout is not None
    for x in [INIT, INITIALIZED, *lines]:
        data = json.dumps(x) if isinstance(x, (dict, list)) else x
        proc.stdin.write(data.encode() + b"\n")
    proc.stdin.flush()
    out: list[Any] = []
    deadline = time.monotonic() + 30
    while len([i for i in by_id(out) if i != "0"]) < expect and time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        out.append(json.loads(line))
    proc.stdin.close()
    proc.wait(timeout=30)
    return out, log


def by_id(messages: list[Any]) -> dict[str, Any]:
    flat = [m for x in messages for m in (x if isinstance(x, list) else [x])]
    return {json.dumps(m["id"]): m for m in flat if isinstance(m, dict) and "id" in m}


def test_malformed_calls_are_refused_locally(tmp_path: Path) -> None:
    out, log = exchange(tmp_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "sql_query", "arguments": ["DROP TABLE x"]}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"arguments": {}}},
    ], expect=2)  # fmt: skip
    replies = by_id(out)
    assert replies["1"]["error"]["code"] == -32602
    assert "arguments must be an object" in replies["1"]["error"]["message"]
    assert "params.name" in replies["2"]["error"]["message"]
    assert executed(log) == []


def test_ids_that_differ_only_by_type_stay_apart(tmp_path: Path) -> None:
    policy = "rules: [{tools: sql_query, action: deny}]"
    out, _ = exchange(tmp_path, [
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
         "params": {"name": "sql_query", "arguments": {"query": "x"}}},
        {"jsonrpc": "2.0", "id": "7", "method": "tools/call",
         "params": {"name": "fetch", "arguments": {"content": "hello"}}},
    ], policy, expect=2)  # fmt: skip
    replies = by_id(out)
    assert replies["7"]["result"]["isError"] is True
    assert replies['"7"']["result"]["content"][0]["text"] == "hello"


def test_batch_elements_are_handled_one_by_one(tmp_path: Path) -> None:
    policy = "rules: [{tools: sql_query, action: deny}]"
    out, log = exchange(tmp_path, [[
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "sql_query", "arguments": {"query": "DROP TABLE x"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "fetch", "arguments": {"content": "ok"}}},
    ]], policy, expect=2)  # fmt: skip
    replies = by_id(out)
    assert replies["1"]["result"]["isError"] is True
    assert replies["2"]["result"]["content"][0]["text"] == "ok"
    assert [c["tool"] for c in executed(log)] == ["fetch"]


def test_unparseable_lines_pass_through_to_the_server(tmp_path: Path) -> None:
    # The server, not the proxy, decides what to do with garbage (the SDK answers with a
    # parse error or ignores it); the proxy must keep relaying afterwards.
    out, _ = exchange(tmp_path, [
        "this is not json",
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "fetch", "arguments": {"content": "still alive"}}},
    ])  # fmt: skip
    assert by_id(out)["3"]["result"]["content"][0]["text"] == "still alive"


def test_server_exit_code_is_propagated(tmp_path: Path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text("{}")
    cmd = proxy_command(policy, tmp_path / "a.db", sys.executable, "-c", "import sys; sys.exit(3)")
    proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=30)
    assert proc.returncode == 3
    assert proc.stdout == b""  # nothing but MCP messages may ever reach stdout


def test_stdout_carries_only_mcp_while_the_ui_serves_requests(tmp_path: Path) -> None:
    """uvicorn's default access log goes to stdout; in stdio mode that would corrupt MCP."""
    policy = tmp_path / "p.yaml"
    policy.write_text("rules: [{tools: 'delete_*', action: approve}]")
    stderr = tmp_path / "stderr.log"
    with stderr.open("w") as err:
        proc = subprocess.Popen(
            proxy_command(policy, tmp_path / "a.db", *demo_command()),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
        )  # fmt: skip
        assert proc.stdin is not None
        assert proc.stdout is not None
        deadline = time.monotonic() + 20
        while "approval UI at" not in stderr.read_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        base = stderr.read_text().split("approval UI at ")[1].split("/?token=")[0]
        for path in ("/", "/api/pending", "/nope"):
            httpx.get(base + path)  # requests that would produce access-log lines
        for message in (INIT, INITIALIZED, {"jsonrpc": "2.0", "id": 1, "method": "ping"}):
            proc.stdin.write(json.dumps(message).encode() + b"\n")
        proc.stdin.flush()
        lines = [proc.stdout.readline(), proc.stdout.readline()]
        proc.stdin.close()
        rest = proc.stdout.read()
        proc.wait(timeout=30)
    assert [json.loads(line)["id"] for line in lines] == [0, 1]
    assert rest == b""
