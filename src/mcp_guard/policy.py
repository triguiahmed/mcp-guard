"""The YAML policy: schema, loading and evaluation.

Evaluation is pure: ``Policy.evaluate`` takes a tool name, its arguments and the
annotations the server advertised, and returns a ``Decision``. Rules are checked in
order and the first one that applies wins, like a firewall. Unknown keys anywhere in
the file are an error, because a typo in a security policy (``acton: deny``) must not
silently fall through to the default.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from ._types import JSON, Action, Decision, PolicyError, ScreenAction

_MISSING = object()

_PERIODS = {"second": 1.0, "minute": 60.0, "hour": 3600.0, "day": 86400.0}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArgCondition(_Strict):
    """A test on one argument, addressed by a dotted path such as ``options.force``.

    All operators given must hold. A missing argument fails ``equals``, ``in`` and
    ``matches`` and passes ``not_matches``, so a deny rule written with
    ``not_matches`` fails closed when the argument is absent.
    """

    equals: Any = _MISSING
    in_: list[Any] | None = Field(default=None, alias="in")
    matches: str | None = None
    not_matches: str | None = None
    exists: bool | None = None

    @field_validator("matches", "not_matches")
    @classmethod
    def _compiles(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                re.compile(v)
            except re.error as e:
                raise ValueError(f"invalid regex {v!r}: {e}") from e
        return v

    def holds(self, value: Any) -> bool:
        missing = value is _MISSING
        if self.exists is not None and self.exists == missing:
            return False
        if self.equals is not _MISSING and (missing or value != self.equals):
            return False
        if self.in_ is not None and (missing or value not in self.in_):
            return False
        if self.matches is not None and (missing or not re.search(self.matches, _text(value))):
            return False
        return not (
            self.not_matches is not None
            and not missing
            and re.search(self.not_matches, _text(value))
        )


class When(_Strict):
    args: dict[str, ArgCondition] = Field(default_factory=dict)
    annotations: dict[str, bool] = Field(default_factory=dict)
    """Tool annotation hints, e.g. ``{destructiveHint: true}``. Hints come from the
    server and are untrusted: use them to tighten a policy, never to loosen it."""


class Rule(_Strict):
    name: str | None = None
    tools: list[str] = Field(min_length=1)
    """Glob patterns on the tool name (``fnmatch``, case-sensitive)."""
    when: When | None = None
    action: Action
    message: str | None = None

    @field_validator("tools", mode="before")
    @classmethod
    def _one_or_many(cls, v: Any) -> Any:
        return [v] if isinstance(v, str) else v

    def label(self, index: int) -> str:
        return self.name or f"rules[{index}]"

    def matches_name(self, tool: str) -> bool:
        return any(fnmatch.fnmatchcase(tool, pattern) for pattern in self.tools)


class RateLimit(_Strict):
    tools: list[str] = Field(min_length=1)
    limit: str
    """``N/second``, ``N/minute``, ``N/hour`` or ``N/day``."""
    per: Literal["tool", "rule"] = "tool"
    """``tool``: each matching tool gets its own budget. ``rule``: they share one."""

    @field_validator("tools", mode="before")
    @classmethod
    def _one_or_many(cls, v: Any) -> Any:
        return [v] if isinstance(v, str) else v

    @field_validator("limit")
    @classmethod
    def _parse(cls, v: str) -> str:
        parse_rate(v)
        return v

    @property
    def rate(self) -> tuple[int, float]:
        return parse_rate(self.limit)

    def matches_name(self, tool: str) -> bool:
        return any(fnmatch.fnmatchcase(tool, pattern) for pattern in self.tools)


class Screening(_Strict):
    action: ScreenAction = ScreenAction.REDACT
    tool_descriptions: bool = True
    """Also screen tool descriptions in ``tools/list`` (tool poisoning)."""
    extra_patterns: dict[str, str] = Field(default_factory=dict)
    """Additional detectors: ``name: regex`` (case-insensitive)."""
    max_scan_chars: int = Field(default=1_000_000, gt=0)
    """Strings longer than this are scanned only up to this many characters."""

    @field_validator("extra_patterns")
    @classmethod
    def _compiles(cls, v: dict[str, str]) -> dict[str, str]:
        for name, pattern in v.items():
            try:
                re.compile(pattern)
            except re.error as e:
                raise ValueError(f"extra_patterns.{name}: invalid regex: {e}") from e
        return v


class Webhook(_Strict):
    url: str
    format: Literal["json", "slack"] = "json"


class Approval(_Strict):
    timeout: float = Field(default=50.0, gt=0)
    """Seconds to wait before treating the call as rejected. Keep it below your
    client's request timeout (the TypeScript SDK's default is 60 s)."""
    listen: str = "127.0.0.1:8765"
    """Where the approval UI listens. Port 0 picks a free port."""
    public_url: str | None = None
    """Base URL used in webhook links, if the UI sits behind a proxy."""
    webhook: Webhook | None = None

    @field_validator("listen")
    @classmethod
    def _host_port(cls, v: str) -> str:
        host, sep, port = v.rpartition(":")
        if not sep or not host or not port.isdigit():
            raise ValueError("listen must look like HOST:PORT")
        return v


class Audit(_Strict):
    path: str = "mcp-guard-audit.db"
    redact_keys: list[str] = Field(
        default_factory=lambda: [
            "password",
            "secret",
            "token",
            "api_key",
            "apikey",
            "authorization",
        ]
    )
    """Argument keys containing any of these (case-insensitive) are stored as ``[redacted]``."""
    max_chars: int = Field(default=4000, gt=0)


class Policy(_Strict):
    version: Literal[1] = 1
    default: Action = Action.ALLOW
    hide_denied_tools: bool = True
    """Remove tools that are always denied from ``tools/list``."""
    rules: list[Rule] = Field(default_factory=list)
    rate_limits: list[RateLimit] = Field(default_factory=list)
    screening: Screening = Field(default_factory=Screening)
    approval: Approval = Field(default_factory=Approval)
    audit: Audit = Field(default_factory=Audit)

    @model_validator(mode="after")
    def _unique_names(self) -> Policy:
        names = [r.name for r in self.rules if r.name]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise ValueError(f"duplicate rule names: {', '.join(dupes)}")
        return self

    @property
    def uses_annotations(self) -> bool:
        return any(r.when and r.when.annotations for r in self.rules)

    def evaluate(
        self, tool: str, arguments: Mapping[str, Any], annotations: Mapping[str, Any] | None
    ) -> Decision:
        """Return the first applicable rule's decision, or the default.

        ``annotations`` is ``None`` when the tool's annotations are unknown (the server
        never listed it). An annotation condition then counts as met for ``deny`` and
        ``approve`` rules and as unmet for ``allow`` rules: unknown means "be careful".
        """
        for i, rule in enumerate(self.rules):
            if rule.matches_name(tool) and _applies(rule, arguments, annotations):
                return Decision(rule.action, rule.label(i), rule.message)
        return Decision(self.default, None)

    def always_denied(self, tool: str, annotations: Mapping[str, Any] | None) -> bool:
        """True when every possible call to ``tool`` is denied (safe to hide it)."""
        for rule in self.rules:
            if not rule.matches_name(tool):
                continue
            if rule.when and rule.when.args:
                return False  # depends on the arguments
            if _applies(rule, {}, annotations):
                return rule.action is Action.DENY
        return self.default is Action.DENY


def _applies(
    rule: Rule, arguments: Mapping[str, Any], annotations: Mapping[str, Any] | None
) -> bool:
    when = rule.when
    if when is None:
        return True
    if when.annotations:
        if annotations is None:
            if rule.action is Action.ALLOW:
                return False
        elif any(_hint(annotations, k) != v for k, v in when.annotations.items()):
            return False
    return all(cond.holds(_lookup(arguments, path)) for path, cond in when.args.items())


# Defaults from the MCP schema: a hint that is absent means its documented default.
_HINT_DEFAULTS = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": False,
    "openWorldHint": True,
}


def _hint(annotations: Mapping[str, Any], key: str) -> Any:
    if key in annotations:
        return annotations[key]
    if key == "destructiveHint" and annotations.get("readOnlyHint") is True:
        return False  # the schema: destructiveHint is meaningful only when not read-only
    return _HINT_DEFAULTS.get(key)


def _lookup(arguments: Mapping[str, Any], path: str) -> Any:
    value: Any = arguments
    for part in path.split("."):
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return _MISSING
    return value


def _text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)


def parse_rate(spec: str) -> tuple[int, float]:
    """``"60/minute"`` -> ``(60, 60.0)``."""
    count, sep, unit = spec.partition("/")
    unit = unit.strip()
    if unit.endswith("s") and unit[:-1] in _PERIODS:
        unit = unit[:-1]
    if not sep or not count.strip().isdigit() or int(count) <= 0 or unit not in _PERIODS:
        raise ValueError(
            f"rate limit must look like '60/minute' (second|minute|hour|day), got {spec!r}"
        )
    return int(count), _PERIODS[unit]


def load_policy(source: str | Path | JSON) -> Policy:
    """Load a policy from a YAML file path, a YAML string or an already-parsed dict."""
    if isinstance(source, dict):
        data: Any = source
        origin = "<dict>"
    else:
        path = Path(source)
        is_file = isinstance(source, Path) or ("\n" not in str(source) and path.is_file())
        try:
            text = path.read_text(encoding="utf-8") if is_file else str(source)
        except OSError as e:
            raise PolicyError(f"cannot read policy {source}: {e}") from e
        origin = str(path) if is_file else "<string>"
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise PolicyError(f"{origin}: invalid YAML: {e}") from e
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise PolicyError(f"{origin}: the policy must be a mapping")
    try:
        return Policy.model_validate(data)
    except ValidationError as e:
        lines = [f"{origin}: invalid policy"]
        for err in e.errors():
            loc = ".".join(str(p) for p in err["loc"]) or "(root)"
            lines.append(f"  {loc}: {err['msg']}")
        raise PolicyError("\n".join(lines)) from None
