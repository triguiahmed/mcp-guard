from __future__ import annotations

import fnmatch
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_guard import Action, PolicyError, load_policy
from mcp_guard.policy import parse_rate
from tests.conftest import EXAMPLES

POLICY = load_policy(r"""
default: allow
rules:
  - {name: no-shell, tools: [run_shell, "exec_*"], action: deny}
  - name: sql-read-only
    tools: sql_query
    when: {args: {query: {matches: '(?i)\b(drop|delete|update|insert)\b'}}}
    action: deny
    message: read-only
  - {name: big-transfers, tools: transfer, when: {args: {amount: {in: [0]}}}, action: deny}
  - name: outside-tmp
    tools: write_file
    when: {args: {path: {not_matches: '^/tmp/'}}}
    action: approve
  - name: force-flag
    tools: deploy
    when: {args: {options.force: {equals: true}}}
    action: approve
  - {name: review-deletes, tools: "delete_*", action: approve}
  - name: destructive
    tools: "*"
    when: {annotations: {destructiveHint: true}}
    action: approve
""")

READ_ONLY = {"readOnlyHint": True}

CASES: list[tuple[str, dict[str, Any], dict[str, Any] | None, Action, str | None]] = [
    ("run_shell", {}, READ_ONLY, Action.DENY, "no-shell"),
    ("exec_python", {}, READ_ONLY, Action.DENY, "no-shell"),
    ("sql_query", {"query": "DROP TABLE x"}, READ_ONLY, Action.DENY, "sql-read-only"),
    ("sql_query", {"query": "select * from dropped_items"}, READ_ONLY, Action.ALLOW, None),
    ("sql_query", {}, READ_ONLY, Action.ALLOW, None),  # missing arg fails `matches`
    ("transfer", {"amount": 0}, READ_ONLY, Action.DENY, "big-transfers"),
    ("transfer", {"amount": 5}, READ_ONLY, Action.ALLOW, None),
    ("write_file", {"path": "/tmp/a"}, READ_ONLY, Action.ALLOW, None),
    ("write_file", {"path": "/etc/passwd"}, READ_ONLY, Action.APPROVE, "outside-tmp"),
    ("write_file", {}, READ_ONLY, Action.APPROVE, "outside-tmp"),  # missing -> not_matches holds
    ("deploy", {"options": {"force": True}}, READ_ONLY, Action.APPROVE, "force-flag"),
    ("deploy", {"options": {"force": "true"}}, READ_ONLY, Action.ALLOW, None),  # equals is typed
    ("delete_user", {}, READ_ONLY, Action.APPROVE, "review-deletes"),
    ("Delete_user", {}, READ_ONLY, Action.ALLOW, None),  # globs are case-sensitive
    ("search", {}, {"destructiveHint": True}, Action.APPROVE, "destructive"),
    ("search", {}, {"destructiveHint": False}, Action.ALLOW, None),
    ("search", {}, {}, Action.APPROVE, "destructive"),  # absent hint = MCP default (true)
    ("search", {}, {"readOnlyHint": True}, Action.ALLOW, None),  # read-only implies not destructive
    ("search", {}, None, Action.APPROVE, "destructive"),  # unknown annotations -> caution
]


@pytest.mark.parametrize(("tool", "args", "ann", "action", "rule"), CASES)
def test_evaluate(tool: str, args: dict[str, Any], ann: dict[str, Any] | None,
                  action: Action, rule: str | None) -> None:  # fmt: skip
    decision = POLICY.evaluate(tool, args, ann)
    assert (decision.action, decision.rule) == (action, rule)


def test_message_is_carried() -> None:
    assert POLICY.evaluate("sql_query", {"query": "drop x"}, {}).message == "read-only"


def test_unknown_annotations_never_unlock_an_allow_rule() -> None:
    p = load_policy({
        "default": "deny",
        "rules": [{"tools": "*", "when": {"annotations": {"readOnlyHint": True}}, "action": "allow"}],
    })  # fmt: skip
    assert p.evaluate("x", {}, None).action is Action.DENY
    assert p.evaluate("x", {}, {"readOnlyHint": True}).action is Action.ALLOW


def test_always_denied() -> None:
    assert POLICY.always_denied("run_shell", {})
    assert not POLICY.always_denied("sql_query", {})  # depends on arguments
    assert not POLICY.always_denied("search", {})
    deny_default = load_policy({"default": "deny", "rules": [
        {"tools": "safe_*", "action": "allow"},
        {"tools": "*", "when": {"args": {"x": {"exists": True}}}, "action": "allow"},
    ]})  # fmt: skip
    assert not deny_default.always_denied("safe_read", {})
    assert not deny_default.always_denied("other", {})  # an arg rule could still allow it
    assert load_policy({"default": "deny"}).always_denied("anything", {})


def test_list_index_paths_and_non_string_matches() -> None:
    p = load_policy({"rules": [
        {"tools": "t", "when": {"args": {"items.1": {"equals": "b"}}}, "action": "deny"},
        {"tools": "u", "when": {"args": {"cfg": {"matches": '"admin": true'}}}, "action": "deny"},
        {"tools": "v", "when": {"args": {"x": {"exists": False}}}, "action": "deny"},
    ]})  # fmt: skip
    assert p.evaluate("t", {"items": ["a", "b"]}, {}).action is Action.DENY
    assert p.evaluate("t", {"items": ["a"]}, {}).action is Action.ALLOW
    assert p.evaluate("u", {"cfg": {"admin": True}}, {}).action is Action.DENY
    assert p.evaluate("v", {}, {}).action is Action.DENY
    assert p.evaluate("v", {"x": 1}, {}).action is Action.ALLOW


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("rules: [{tools: x, acton: deny}]", "rules.0.acton"),
        ("rules: [{tools: x, action: maybe}]", "rules.0.action"),
        ("rules: [{tools: [], action: deny}]", "rules.0.tools"),
        ("rules: [{tools: x, action: deny, when: {args: {q: {matches: '('}}}}]", "invalid regex"),
        ("rate_limits: [{tools: x, limit: 10/fortnight}]", "rate limit must look like"),
        ("screening: {action: shred}", "screening.action"),
        ("approval: {listen: localhost}", "HOST:PORT"),
        (
            "rules: [{name: a, tools: x, action: deny}, {name: a, tools: y, action: deny}]",
            "duplicate",
        ),
        ("version: 2", "version"),
        ("- just a list", "must be a mapping"),
        ("rules: [", "invalid YAML"),
    ],
)
def test_invalid_policies_are_rejected_with_a_location(text: str, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        load_policy(text)


def test_load_from_file_dict_and_empty(tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text("default: deny\n")
    assert load_policy(path).default is Action.DENY
    assert load_policy(str(path)).default is Action.DENY
    assert load_policy({"default": "approve"}).default is Action.APPROVE
    assert load_policy("").default is Action.ALLOW
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(tmp_path / "missing.yaml")


def test_shipped_example_policy_is_valid() -> None:
    text = resources.files("mcp_guard").joinpath("example-policy.yaml").read_text()
    p = load_policy(text)
    assert p.evaluate("sql_query", {"query": "SELECT 1"}, {}).action is Action.ALLOW
    assert p.evaluate("sql_query", {"query": "DELETE FROM t"}, {}).action is Action.DENY
    assert p.evaluate("run_shell", {}, READ_ONLY).action is Action.DENY
    assert p.evaluate("read_file", {}, READ_ONLY).action is Action.ALLOW
    assert p.evaluate("write_file", {}, {}).action is Action.APPROVE


@pytest.mark.parametrize(
    ("spec", "rate"),
    [
        ("60/minute", (60, 60.0)),
        ("1/second", (1, 1.0)),
        ("5/hours", (5, 3600.0)),
        ("2/ day", (2, 86400.0)),
    ],
)
def test_parse_rate(spec: str, rate: tuple[int, float]) -> None:
    assert parse_rate(spec) == rate


@pytest.mark.parametrize("spec", ["0/minute", "-1/minute", "x/minute", "10", "10/week"])
def test_parse_rate_rejects(spec: str) -> None:
    with pytest.raises(ValueError, match="rate limit"):
        parse_rate(spec)


names = st.text(alphabet="abcdefghij_*", min_size=1, max_size=8)


@settings(max_examples=EXAMPLES)
@given(st.lists(st.tuples(names, st.sampled_from(list(Action))), max_size=5), names,
       st.sampled_from(list(Action)))  # fmt: skip
def test_first_matching_rule_wins(
    rules: list[tuple[str, Action]], tool: str, default: Action
) -> None:
    p = load_policy({"default": default.value,
                     "rules": [{"tools": g, "action": a.value} for g, a in rules]})  # fmt: skip
    expected = next((a for g, a in rules if fnmatch.fnmatchcase(tool, g)), default)
    assert p.evaluate(tool, {}, {}).action is expected
    if p.always_denied(tool, {}):
        assert p.evaluate(tool, {}, {}).action is Action.DENY
