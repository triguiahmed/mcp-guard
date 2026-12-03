"""Append-only audit log of tool calls, stored in SQLite.

One row per ``tools/call``. The row is written when the call arrives (``pending``) and
updated when it ends, so a call that was forwarded but never answered, because the
proxy or the server died, still leaves a trace.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._types import JSON, Finding, Outcome
from .screening import finding_json

_SCHEMA = """
CREATE TABLE IF NOT EXISTS calls (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    session     TEXT    NOT NULL,
    tool        TEXT    NOT NULL,
    arguments   TEXT    NOT NULL,
    outcome     TEXT    NOT NULL,
    rule        TEXT,
    reason      TEXT,
    approver    TEXT,
    latency_ms  REAL,
    is_error    INTEGER,
    findings    TEXT,
    result      TEXT
);
CREATE INDEX IF NOT EXISTS calls_ts ON calls (ts);
CREATE INDEX IF NOT EXISTS calls_tool ON calls (tool);
"""

COLUMNS = (
    "id", "ts", "session", "tool", "arguments", "outcome", "rule", "reason",
    "approver", "latency_ms", "is_error", "findings", "result",
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class AuditRow:
    id: int
    ts: float
    session: str
    tool: str
    arguments: str
    outcome: str
    rule: str | None
    reason: str | None
    approver: str | None
    latency_ms: float | None
    is_error: bool | None
    findings: str | None
    result: str | None

    def as_json(self) -> JSON:
        data: JSON = {c: getattr(self, c) for c in COLUMNS}
        for key in ("arguments", "findings"):
            if data[key] is not None:
                data[key] = json.loads(data[key])
        return data


def _row(data: dict[str, Any]) -> AuditRow:
    flag = data.pop("is_error")
    return AuditRow(**data, is_error=None if flag is None else bool(flag))


class AuditLog:
    """Thread-safe SQLite audit store. Use ``":memory:"`` for tests."""

    def __init__(
        self,
        path: str | Path,
        *,
        redact_keys: Sequence[str] = (),
        max_chars: int = 4000,
    ) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            self.path = str(Path(self.path).expanduser())
        self._redact = tuple(k.lower() for k in redact_keys)
        self._max = max_chars
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self, session: str, tool: str, arguments: JSON) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO calls (ts, session, tool, arguments, outcome) VALUES (?,?,?,?,?)",
                (time.time(), session, tool, self._args(arguments), Outcome.PENDING.value),
            )
        return int(cur.lastrowid or 0)

    def finish(
        self,
        row_id: int,
        outcome: Outcome,
        *,
        rule: str | None = None,
        reason: str | None = None,
        approver: str | None = None,
        latency_ms: float | None = None,
        is_error: bool | None = None,
        findings: Sequence[Finding] = (),
        result: str | None = None,
    ) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE calls SET outcome=?, rule=?, reason=?, approver=?, latency_ms=?,"
                " is_error=?, findings=?, result=? WHERE id=?",
                (
                    outcome.value,
                    rule,
                    reason,
                    approver,
                    latency_ms,
                    None if is_error is None else int(is_error),
                    json.dumps([finding_json(f) for f in findings]) if findings else None,
                    None if result is None else result[: self._max],
                    row_id,
                ),
            )

    def query(
        self,
        *,
        limit: int = 50,
        tool: str | None = None,
        outcome: str | None = None,
        since: float | None = None,
    ) -> list[AuditRow]:
        sql = f"SELECT {', '.join(COLUMNS)} FROM calls"
        where: list[str] = []
        params: list[Any] = []
        if tool:
            where.append("tool = ?")
            params.append(tool)
        if outcome:
            where.append("outcome = ?")
            params.append(outcome)
        if since is not None:
            where.append("ts >= ?")
            params.append(since)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        return [_row(dict(zip(COLUMNS, row, strict=True))) for row in rows]

    def _args(self, arguments: JSON) -> str:
        return self._clip(json.dumps(self._redact_tree(arguments), ensure_ascii=False, default=str))

    def _redact_tree(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                k: "[redacted]"
                if any(r in str(k).lower() for r in self._redact)
                else self._redact_tree(v)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self._redact_tree(v) for v in value]
        return value

    def _clip(self, text: str) -> str:
        if len(text) <= self._max:
            return text
        # Keep stored arguments valid JSON so `as_json` still works.
        return json.dumps({"truncated": True, "prefix": text[: self._max]})
