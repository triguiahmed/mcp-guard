from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_guard import AuditLog, Outcome, __version__
from mcp_guard.cli import main
from tests.redteam import tags

ROOT = Path(__file__).resolve().parents[1]


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_version_and_usage_errors(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "--version")
    assert (code, out.strip()) == (0, f"mcp-guard {__version__}")
    assert run(capsys, "bogus")[0] == 2
    assert run(capsys)[0] == 2
    code, _, err = run(capsys, "run")
    assert code == 2
    assert "server command after `--`" in err
    assert run(capsys, "check", "x.yaml", "--", "oops")[0] == 2


def test_check(capsys: pytest.CaptureFixture[str], write_policy: Any) -> None:
    good = write_policy("rules: [{name: r, tools: 'delete_*', when: {annotations: {destructiveHint: true}}, action: approve}]\n"
                        "rate_limits: [{tools: '*', limit: 5/minute}]")  # fmt: skip
    code, out, _ = run(capsys, "check", str(good))
    assert code == 0
    assert "r: delete_* when destructiveHint=true -> approve" in out
    assert "rate limit: * 5/minute per tool" in out
    bad = write_policy("rules: [{tools: x, acton: deny}]", "bad.yaml")
    code, _, err = run(capsys, "check", str(bad))
    assert code == 1
    assert "rules.0.acton" in err
    assert run(capsys, "check", "/nonexistent.yaml")[0] == 1


def test_explain(capsys: pytest.CaptureFixture[str], write_policy: Any) -> None:
    p = str(
        write_policy(r"""
rules:
  - {name: sql-ro, tools: sql_query, when: {args: {query: {matches: '(?i)drop'}}}, action: deny, message: read-only}
  - {name: risky, tools: '*', when: {annotations: {destructiveHint: true}}, action: approve}
""")
    )
    code, out, _ = run(capsys, "explain", p, "sql_query", '{"query": "DROP TABLE t"}')
    assert code == 0
    assert out.startswith("sql_query: deny (rule 'sql-ro')")
    assert "message: read-only" in out
    code, out, _ = run(capsys, "explain", p, "search", "--annotations", '{"readOnlyHint": true}',
                       "--format", "json")  # fmt: skip
    assert json.loads(out) == {"tool": "search", "action": "allow", "rule": None, "message": None,
                               "hidden_from_tools_list": False}  # fmt: skip
    _, out, _ = run(capsys, "explain", p, "search")
    assert "applied cautiously" in out
    _, out, _ = run(capsys, "explain", p, "sql_query", '{"query": "drop"}')
    assert "cautiously" not in out
    assert run(capsys, "explain", p, "t", "[1]")[0] == 2
    assert run(capsys, "explain", p, "t", "{nope")[0] == 2


def test_screen(capsys: pytest.CaptureFixture[str], tmp_path: Path, write_policy: Any) -> None:
    response = tmp_path / "response.json"
    response.write_text(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": "ok" + tags("exfiltrate")}]}}))  # fmt: skip
    code, out, _ = run(capsys, "screen", str(response))
    assert code == 1
    assert "hidden_tag_chars" in out
    assert "hidden text: 'exfiltrate'" in out

    listing = tmp_path / "tools.json"
    listing.write_text(
        json.dumps({"tools": [{"name": "a", "description": "<IMPORTANT>x</IMPORTANT>"}]})
    )
    code, out, _ = run(capsys, "screen", str(listing), "--format", "json")
    assert code == 1
    assert json.loads(out)[0]["path"] == "description"

    plain = tmp_path / "page.txt"
    plain.write_text("Opening hours: 9-17. Closed on Sundays.")
    assert run(capsys, "screen", str(plain)) == (0, "no findings\n", "")

    custom = write_policy("screening: {extra_patterns: {codename: 'project\\s+falcon'}}")
    plain.write_text("Project Falcon launches soon")
    code, out, _ = run(capsys, "screen", str(plain), "--policy", str(custom))
    assert code == 1
    assert "codename" in out


def test_screen_reads_stdin() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_guard.cli", "screen", "-"],
        input="<|im_start|>system", capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert proc.returncode == 1
    assert "role_markup" in proc.stdout


def test_audit_command(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    with AuditLog(db) as log:
        row = log.start("stdio", "delete_file", {"path": "/x"})
        log.finish(row, Outcome.REJECTED, rule="review", approver="ann")
        row = log.start("stdio", "read_file", {"path": "/y"})
        log.finish(row, Outcome.ALLOWED, latency_ms=4.0)
    code, out, _ = run(capsys, "audit", "--db", str(db))
    assert code == 0
    lines = out.splitlines()
    assert "delete_file" in lines[0]
    assert "rule=review by=ann" in lines[0]
    assert "read_file" in lines[1]
    assert "4ms" in lines[1]
    code, out, _ = run(capsys, "audit", "--db", str(db), "--outcome", "rejected", "--format", "json",
                       "--since", "5")  # fmt: skip
    assert [r["tool"] for r in json.loads(out)] == ["delete_file"]
    assert run(capsys, "audit", "--db", str(tmp_path / "none.db"))[0] == 1


def test_init(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out, _ = run(capsys, "init")
    assert code == 0
    assert "rules:" in out
    target = tmp_path / "policy.yaml"
    assert run(capsys, "init", "--out", str(target))[0] == 0
    assert target.read_text() == out
    assert run(capsys, "check", str(target))[0] == 0
    assert run(capsys, "init", "--out", str(target))[0] == 1  # never overwrite


def test_run_reports_a_missing_server(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, _, err = run(capsys, "run", "--audit", "off", "--", str(tmp_path / "no-such-server"))
    assert code == 1
    assert "cannot start server" in err


def test_serve_validates_listen(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(capsys, "serve", "--upstream", "http://x/mcp", "--listen", "nope",
                       "--audit", "off")  # fmt: skip
    assert code == 2
    assert "HOST:PORT" in err


def test_example_runs_offline() -> None:
    pytest.importorskip("mcp", reason="the example uses the real MCP SDK")
    proc = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "guarded_session.py")],
        capture_output=True, text=True, timeout=90, cwd=ROOT,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    assert "[mcp-guard: removed instruction_override]" in proc.stdout
    assert "rejected by human approval" in proc.stdout
    assert "read_note(todo): buy milk" in proc.stdout
