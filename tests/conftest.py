from __future__ import annotations

import os
from pathlib import Path

import pytest

EXAMPLES = int(os.environ.get("HYPOTHESIS_EXAMPLES", "300"))
"""Property-test examples per test; stress once with HYPOTHESIS_EXAMPLES=5000."""


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(autouse=True)
def _close_audit_logs(monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    """Close every AuditLog a test opened (Python 3.13 warns about open sqlite handles)."""
    from mcp_guard import audit

    opened: list[audit.AuditLog] = []
    original = audit.AuditLog.__init__

    def tracking(self: audit.AuditLog, *args: object, **kwargs: object) -> None:
        original(self, *args, **kwargs)  # type: ignore[arg-type]
        opened.append(self)

    monkeypatch.setattr(audit.AuditLog, "__init__", tracking)
    yield
    for log in opened:
        log.close()


@pytest.fixture
def write_policy(tmp_path: Path):  # type: ignore[no-untyped-def]
    """Write a YAML policy into tmp_path and return its path."""

    def write(text: str, name: str = "policy.yaml") -> Path:
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        return path

    return write
