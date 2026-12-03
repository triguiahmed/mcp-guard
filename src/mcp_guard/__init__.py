"""mcp-guard: policy, human approval, audit and injection screening for MCP tool calls.

The proxy sits between any MCP client and any MCP server and only looks at
``tools/list``, ``tools/call`` and their responses; every other message passes through
unchanged. The pieces are usable on their own:

>>> from mcp_guard import load_policy
>>> policy = load_policy({"rules": [{"tools": "delete_*", "action": "approve"}]})
>>> policy.evaluate("delete_file", {"path": "/tmp/x"}, annotations={}).action.value
'approve'
"""

from __future__ import annotations

from ._types import Action, Decision, Finding, Outcome, PolicyError, ScreenAction, ToolCall
from .approvals import ApprovalBroker, ApprovalResult, PendingApproval
from .audit import AuditLog, AuditRow
from .guard import Admission, Guard, parse_call
from .policy import Policy, load_policy
from .ratelimit import RateLimiter
from .screening import Screener

__version__ = "0.1.0"

__all__ = [
    "Action",
    "Admission",
    "ApprovalBroker",
    "ApprovalResult",
    "AuditLog",
    "AuditRow",
    "Decision",
    "Finding",
    "Guard",
    "Outcome",
    "PendingApproval",
    "Policy",
    "PolicyError",
    "RateLimiter",
    "ScreenAction",
    "Screener",
    "ToolCall",
    "__version__",
    "load_policy",
    "parse_call",
]
