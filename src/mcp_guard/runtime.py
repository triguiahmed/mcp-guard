"""Wiring: build a ``Guard`` and its helpers from a policy, and run the UI next to a relay."""

from __future__ import annotations

import contextlib
import errno
import logging
import socket
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import uvicorn
from starlette.applications import Starlette

from ._types import Action
from .approvals import ApprovalBroker, stderr_notifier, webhook_notifier
from .audit import AuditLog
from .guard import Guard
from .policy import Policy
from .web import create_ui

log = logging.getLogger("mcp_guard")


@dataclass
class Runtime:
    guard: Guard
    broker: ApprovalBroker | None
    audit: AuditLog | None
    ui: Starlette
    ui_token: str
    ui_url: str | None = None
    """Base URL of the running UI; set by ``ui_socket``."""


def needs_approval(policy: Policy) -> bool:
    return policy.default is Action.APPROVE or any(r.action is Action.APPROVE for r in policy.rules)


def build_runtime(
    policy: Policy, *, audit_path: str | None = None, ui_token: str | None = None
) -> Runtime:
    """Create the audit log, approval broker, guard and UI app described by ``policy``.

    ``audit_path="off"`` disables the audit log.
    """
    path = audit_path or policy.audit.path
    audit = None
    if path != "off":
        audit = AuditLog(
            path, redact_keys=policy.audit.redact_keys, max_chars=policy.audit.max_chars
        )
    broker: ApprovalBroker | None = None
    holder: dict[str, Runtime] = {}

    def base_url() -> str | None:
        runtime = holder.get("rt")
        if runtime is None:
            return None
        return policy.approval.public_url or runtime.ui_url

    if needs_approval(policy):
        notifiers = [stderr_notifier(base_url)]
        if policy.approval.webhook:
            notifiers.append(webhook_notifier(policy.approval.webhook, base_url))
        broker = ApprovalBroker(policy.approval.timeout, notifiers)
    guard = Guard(policy, audit=audit, approvals=broker)
    ui, token = create_ui(broker, audit, token=ui_token)
    runtime = Runtime(guard, broker, audit, ui, token)
    holder["rt"] = runtime
    return runtime


@contextlib.contextmanager
def ui_socket(runtime: Runtime, listen: str) -> Iterator[socket.socket]:
    """Bind the UI socket. If the port is taken (two proxies on one machine), use a free one."""
    host, _, port_text = listen.rpartition(":")
    host = host.strip("[]")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, int(port_text)))
    except OSError as e:
        if e.errno != errno.EADDRINUSE:
            sock.close()
            raise
        log.warning("port %s is in use; the approval UI will use a free port", port_text)
        sock.bind((host, 0))
    sock.listen(128)
    sock.setblocking(False)
    bound_host, bound_port = sock.getsockname()[:2]
    shown = f"[{bound_host}]" if family == socket.AF_INET6 else bound_host
    runtime.ui_url = f"http://{shown}:{bound_port}"
    try:
        yield sock
    finally:
        sock.close()


class _EmbeddedServer(uvicorn.Server):
    """A uvicorn server that leaves signal handling to its host process."""

    def install_signal_handlers(self) -> None:  # uvicorn < 0.29
        return None

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:  # uvicorn >= 0.29
        yield


def embedded_server(app: Any) -> uvicorn.Server:
    """uvicorn without its own logging config: its access log writes to stdout, which in
    stdio mode is the MCP channel, so it must stay off."""
    config = uvicorn.Config(
        app, log_config=None, access_log=False, lifespan="on", log_level="warning"
    )
    return _EmbeddedServer(config)
