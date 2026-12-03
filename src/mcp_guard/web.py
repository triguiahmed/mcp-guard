"""Approval UI and audit view: a few server-rendered pages, no JavaScript build.

Access:

* the operator opens ``/?token=<admin token>`` once; the token moves into an
  ``HttpOnly; SameSite=Strict`` cookie, which also protects the decision forms from
  cross-site posts;
* a webhook link ``/approvals/<id>?key=<key>`` grants exactly one decision;
* scripts use ``Authorization: Bearer <admin token>`` on ``/api/...``.

GET never changes state, because chat apps fetch links to build previews.
"""

from __future__ import annotations

import html
import json
import secrets
import time
from typing import Any
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from .approvals import ApprovalBroker, PendingApproval
from .audit import AuditLog

COOKIE = "mcp_guard"

_CSS = """
body{font:14px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;
color:#1d1d1f}
h1{font-size:1.3rem}h2{font-size:1.05rem;margin-top:2rem}
.card{border:1px solid #d0d0d6;border-radius:8px;padding:1rem;margin:.75rem 0}
pre{background:#f5f5f7;padding:.6rem;border-radius:6px;overflow:auto;max-height:18rem}
button{font:inherit;padding:.35rem .9rem;border-radius:6px;border:1px solid #888;cursor:pointer}
.approve{background:#1f7a3a;color:#fff;border-color:#1f7a3a}.reject{background:#fff}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{text-align:left;padding:.3rem;
border-bottom:1px solid #e5e5ea;vertical-align:top}.muted{color:#6e6e73}
.denied,.rejected,.timeout,.rate_limited,.failed{color:#b3261e}.approved,.allowed{color:#1f7a3a}
"""


def create_ui(
    broker: ApprovalBroker | None,
    audit: AuditLog | None,
    *,
    token: str | None = None,
) -> tuple[Starlette, str]:
    """Return the UI app and its admin token (generated when not given)."""
    admin = token or secrets.token_urlsafe(24)

    def authorized(request: Request) -> bool:
        bearer = request.headers.get("authorization", "")
        supplied = request.cookies.get(COOKIE) or bearer.removeprefix("Bearer ").strip()
        return bool(supplied) and secrets.compare_digest(supplied, admin)

    async def index(request: Request) -> Response:
        supplied = request.query_params.get("token")
        if supplied is not None:
            if not secrets.compare_digest(supplied, admin):
                return _page("Forbidden", "<p>Wrong token.</p>", status=403)
            response = RedirectResponse("/", status_code=303)
            response.set_cookie(COOKIE, admin, httponly=True, samesite="strict")
            return response
        if not authorized(request):
            return _page("mcp-guard", "<p>Open the link with <code>?token=…</code> printed "
                         "on the proxy's stderr.</p>", status=401)  # fmt: skip
        pending = broker.pending() if broker else []
        cards = (
            "".join(_card(p, key=None) for p in pending) or '<p class="muted">Nothing waiting.</p>'
        )
        rows = audit.query(limit=50) if audit else []
        table = "".join(
            f"<tr><td class=muted>{time.strftime('%H:%M:%S', time.localtime(r.ts))}</td>"
            f"<td>{_e(r.tool)}</td><td class={_e(r.outcome)}>{_e(r.outcome)}</td>"
            f"<td>{_e(r.rule or '')}</td><td>{_e(r.approver or '')}</td>"
            f"<td>{'' if r.latency_ms is None else f'{r.latency_ms:.0f} ms'}</td>"
            f"<td>{'⚠ ' + str(len(json.loads(r.findings))) if r.findings else ''}</td>"
            f"<td><code>{_e(r.arguments[:160])}</code></td></tr>"
            for r in rows
        )
        body = (
            f"<h2>Waiting for approval ({len(pending)})</h2>{cards}"
            "<h2>Recent calls</h2><table><tr><th>time</th><th>tool</th><th>outcome</th>"
            "<th>rule</th><th>approver</th><th>latency</th><th>findings</th><th>arguments</th>"
            f"</tr>{table}</table>"
        )
        return _page("mcp-guard", body, refresh=None if pending else 5)

    async def approval_page(request: Request) -> Response:
        item = broker.get(request.path_params["id"]) if broker else None
        key = request.query_params.get("key")
        if item is None:
            return _page(
                "mcp-guard", "<p>This approval was already decided or has expired.</p>", 404
            )
        if not (authorized(request) or (key and secrets.compare_digest(key, item.key))):
            return _page("Forbidden", "<p>Invalid or missing key.</p>", status=403)
        return _page("Approve tool call?", _card(item, key=key))

    async def decide(request: Request) -> Response:
        form = {
            k: v[0] for k, v in parse_qs((await request.body()).decode(errors="replace")).items()
        }
        approval_id = request.path_params["id"]
        approve = form.get("decision") == "approve"
        key = form.get("key")
        name = str(form.get("by") or "").strip()[:64]
        if authorized(request):
            ok = (
                broker.decide(approval_id, approve, by=f"ui:{name}" if name else "ui")
                if broker
                else False
            )
        elif isinstance(key, str) and key:
            ok = (
                broker.decide(approval_id, approve, by=f"link:{name}" if name else "link", key=key)
                if broker
                else False
            )
        else:
            return _page("Forbidden", "<p>Not authorized.</p>", status=403)
        if not ok:
            return _page("mcp-guard", "<p>Already decided, expired, or wrong key.</p>", status=409)
        verdict = "approved" if approve else "rejected"
        if authorized(request):
            return RedirectResponse("/", status_code=303)
        return _page("mcp-guard", f"<p>Call <b>{verdict}</b>. You can close this page.</p>")

    async def api_pending(request: Request) -> Response:
        if not authorized(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        return JSONResponse([p.public() for p in (broker.pending() if broker else [])])

    async def api_decide(request: Request) -> Response:
        if not authorized(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        try:
            body: Any = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("approve"), bool):
            return JSONResponse({"error": 'body must be {"approve": true|false, "by": "..."}'}, 400)
        by = str(body.get("by") or "api")[:64]
        ok = broker.decide(request.path_params["id"], body["approve"], by=by) if broker else False
        return JSONResponse({"ok": ok}, 200 if ok else 409)

    async def api_audit(request: Request) -> Response:
        if not authorized(request):
            return JSONResponse({"error": "unauthorized"}, 401)
        limit = min(int(request.query_params.get("limit", "100") or 100), 1000)
        rows = audit.query(
            limit=limit,
            tool=request.query_params.get("tool"),
            outcome=request.query_params.get("outcome"),
        ) if audit else []  # fmt: skip
        return JSONResponse([r.as_json() for r in rows])

    app = Starlette(
        routes=[
            Route("/", index),
            Route("/approvals/{id}", approval_page),
            Route("/approvals/{id}/decide", decide, methods=["POST"]),
            Route("/api/pending", api_pending),
            Route("/api/approvals/{id}", api_decide, methods=["POST"]),
            Route("/api/audit", api_audit),
        ]
    )
    return app, admin


def _card(item: PendingApproval, key: str | None) -> str:
    remaining = max(0, int(item.expires - time.time()))
    key_field = f'<input type="hidden" name="key" value="{_e(key)}">' if key else ""
    return (
        f'<div class="card"><b>{_e(item.tool)}</b> <span class="muted">session {_e(item.session)}'
        f" · rule {_e(item.rule or 'default')} · {remaining}s left</span>"
        f"<pre>{_e(json.dumps(item.arguments, indent=2, ensure_ascii=False))}</pre>"
        f'<form method="post" action="/approvals/{_e(item.id)}/decide">{key_field}'
        '<input name="by" placeholder="your name (optional)" size="18"> '
        '<button class="approve" name="decision" value="approve">Approve</button> '
        '<button class="reject" name="decision" value="reject">Reject</button></form></div>'
    )


def _page(title: str, body: str, status: int = 200, refresh: int | None = None) -> HTMLResponse:
    meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
    return HTMLResponse(
        f'<!doctype html><html><head><meta charset="utf-8"><title>{_e(title)}</title>{meta}'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<style>{_CSS}</style></head><body><h1>{_e(title)}</h1>{body}</body></html>",
        status_code=status,
    )


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)
