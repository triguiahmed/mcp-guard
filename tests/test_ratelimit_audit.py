from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_guard import AuditLog, Outcome, RateLimiter, load_policy
from mcp_guard._types import Finding


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def limiter(spec: list[dict[str, object]], clock: Clock) -> RateLimiter:
    return RateLimiter(load_policy({"rate_limits": spec}).rate_limits, clock)


def test_bucket_refills_over_time() -> None:
    clock = Clock()
    rl = limiter([{"tools": "send", "limit": "2/minute"}], clock)
    assert rl.acquire("c", "send") is None
    assert rl.acquire("c", "send") is None
    wait = rl.acquire("c", "send")
    assert wait == pytest.approx(30.0)
    clock.now += 30
    assert rl.acquire("c", "send") is None


def test_per_tool_vs_shared_and_per_client() -> None:
    clock = Clock()
    rl = limiter([
        {"tools": "send_*", "limit": "1/minute"},
        {"tools": "*", "limit": "3/minute", "per": "rule"},
    ], clock)  # fmt: skip
    assert rl.acquire("a", "send_email") is None
    assert rl.acquire("a", "send_sms") is None  # separate per-tool budget
    assert rl.acquire("a", "send_email") is not None
    assert rl.acquire("a", "read") is None  # 3rd call against the shared budget
    assert rl.acquire("a", "read") is not None  # shared budget exhausted
    assert rl.acquire("b", "read") is None  # other client, own budget


def test_refused_call_does_not_spend_other_budgets() -> None:
    clock = Clock()
    rl = limiter([
        {"tools": "*", "limit": "10/minute", "per": "rule"},
        {"tools": "send", "limit": "1/minute"},
    ], clock)  # fmt: skip
    assert rl.acquire("c", "send") is None
    for _ in range(5):
        assert rl.acquire("c", "send") is not None
    for _ in range(9):  # the 5 refused calls did not use the shared budget
        assert rl.acquire("c", "other") is None
    assert rl.acquire("c", "other") is not None


def test_audit_roundtrip_redaction_and_truncation(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "sub" / "audit.db", redact_keys=["password", "token"], max_chars=200)
    row = log.start("s1", "login", {"user": "a", "Password": "pw", "nested": {"api_token": "t"}})
    log.finish(row, Outcome.ALLOWED, latency_ms=3.2, is_error=False,
               findings=[Finding("instruction_override", "content[0].text", "ignore...")],
               result="x" * 500)  # fmt: skip
    big = log.start("s1", "upload", {"blob": "y" * 1000})
    log.finish(big, Outcome.DENIED, rule="r", reason="no")
    rows = log.query()
    assert [r.tool for r in rows] == ["upload", "login"]
    login = rows[1].as_json()
    assert login["arguments"] == {
        "user": "a",
        "Password": "[redacted]",
        "nested": {"api_token": "[redacted]"},
    }
    assert login["findings"][0]["detector"] == "instruction_override"
    assert len(login["result"]) == 200
    assert login["is_error"] is False
    assert rows[0].as_json()["arguments"]["truncated"] is True
    assert [r.tool for r in log.query(outcome="denied")] == ["upload"]
    assert [r.tool for r in log.query(tool="login")] == ["login"]
    assert log.query(since=rows[0].ts + 10) == []
    log.close()


def test_pending_row_survives_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    log = AuditLog(path)
    log.start("s", "delete_file", {"path": "/x"})
    log.close()  # no finish(): the proxy died mid-call
    (row,) = AuditLog(path).query()
    assert row.outcome == "pending"
    assert json.loads(row.arguments) == {"path": "/x"}
