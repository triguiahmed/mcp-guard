"""Small shared types: actions, decisions and errors."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

JSON = dict[str, Any]
RequestId = int | str


class Action(str, Enum):
    """What the policy says to do with a tool call."""

    ALLOW = "allow"
    DENY = "deny"
    APPROVE = "approve"
    """Hold the call until a human approves or rejects it."""


class ScreenAction(str, Enum):
    """What to do when a tool output (or tool description) looks like an injection."""

    OFF = "off"
    FLAG = "flag"
    """Forward unchanged; record findings in the audit log and in ``_meta``."""
    REDACT = "redact"
    """Replace the matched text and strip hidden characters, keep the rest."""
    BLOCK = "block"
    """Replace the whole result with an error the model can see."""


class Outcome(str, Enum):
    """Final state of one tool call, as written to the audit log."""

    PENDING = "pending"
    ALLOWED = "allowed"
    DENIED = "denied"
    APPROVED = "approved"
    REJECTED = "rejected"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    CANCELLED = "cancelled"
    FAILED = "failed"
    """Forwarded, but the transport closed before a response arrived."""


@dataclass(frozen=True, slots=True)
class Decision:
    """The policy verdict for one call."""

    action: Action
    rule: str | None
    """Name of the rule that matched, or ``None`` when the default applied."""
    message: str | None = None
    """Optional human text from the rule, shown to the model on denial."""


@dataclass(frozen=True, slots=True)
class Finding:
    """One suspicious span in a tool output or description."""

    detector: str
    path: str
    """Where it was found, e.g. ``content[0].text`` or ``structuredContent.result``."""
    excerpt: str
    """The matched text (hidden characters decoded where possible), truncated."""


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A ``tools/call`` request as seen on the wire."""

    request_id: RequestId
    name: str
    arguments: JSON
    session: str
    """Client key: ``stdio`` or the HTTP session / remote address."""
    meta: JSON | None = None
    """``params._meta``; in the 2026-07-28 era it carries the per-request envelope."""
    request_state: str | None = None
    """``params.requestState`` on a retry after an ``input_required`` result."""
    raw: JSON = field(default_factory=dict, repr=False, compare=False)


class PolicyError(ValueError):
    """The policy file is invalid. The message points at the offending field."""
