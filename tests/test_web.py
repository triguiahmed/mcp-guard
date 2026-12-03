from __future__ import annotations

from typing import Any

import anyio
import httpx
import pytest

from mcp_guard import ApprovalBroker, AuditLog, Outcome, ToolCall
from mcp_guard.approvals import webhook_notifier
from mcp_guard.policy import Webhook
from mcp_guard.web import COOKIE, create_ui

pytestmark = pytest.mark.anyio


async def with_pending(broker: ApprovalBroker, body: Any) -> Any:
    """Run ``body(item)`` while one call waits for approval; return the approval result."""
    out: dict[str, Any] = {}

    async def wait() -> None:
        out["result"] = await broker.request(ToolCall(1, "delete_file", {"path": "/x"}, "s"), "r")

    async with anyio.create_task_group() as tg:
        tg.start_soon(wait)
        while not broker.pending():
            await anyio.sleep(0.01)
        await body(broker.pending()[0])
        if broker.pending():
            broker.cancel(broker.pending()[0].id)
    return out["result"]


def client(app: Any, **kw: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://ui", **kw)


async def test_ui_requires_the_token_and_sets_a_strict_cookie() -> None:
    app, token = create_ui(ApprovalBroker(5), AuditLog(":memory:"), token="t0k")
    async with client(app) as http:
        assert (await http.get("/")).status_code == 401
        assert (await http.get("/?token=wrong")).status_code == 403
        r = await http.get(f"/?token={token}")
        assert r.status_code == 303
        cookie = r.headers["set-cookie"]
        assert f"{COOKIE}=t0k" in cookie
        assert "httponly" in cookie.lower()
        assert "samesite=strict" in cookie.lower()
        assert (await http.get("/api/pending")).status_code == 200  # the cookie works
    async with client(app) as fresh:
        assert (await fresh.get("/api/pending")).status_code == 401


async def test_get_never_decides_and_link_key_decides_once() -> None:
    broker = ApprovalBroker(5)
    app, _ = create_ui(broker, None)

    async def body(item: Any) -> None:
        async with client(app) as http:
            page = await http.get(f"/approvals/{item.id}?key={item.key}")  # link preview bots
            assert page.status_code == 200
            assert "delete_file" in page.text
            assert broker.pending()  # still waiting after GET
            assert (await http.get(f"/approvals/{item.id}?key=nope")).status_code == 403
            bad = await http.post(
                f"/approvals/{item.id}/decide", data={"decision": "approve", "key": "x"}
            )
            assert bad.status_code == 409
            r = await http.post(f"/approvals/{item.id}/decide",
                                data={"decision": "approve", "key": item.key, "by": "kim"})  # fmt: skip
            assert "approved" in r.text

    result = await with_pending(broker, body)
    assert (result.outcome, result.by) == (Outcome.APPROVED, "link:kim")


async def test_api_decide_with_bearer_and_html_escaping() -> None:
    broker = ApprovalBroker(5)
    audit = AuditLog(":memory:")
    row = audit.start("s", "<script>alert(1)</script>", {"q": "<b>"})
    audit.finish(row, Outcome.DENIED)
    app, token = create_ui(broker, audit)

    async def body(item: Any) -> None:
        async with client(app, headers={"Authorization": f"Bearer {token}"}) as http:
            (pending,) = (await http.get("/api/pending")).json()
            assert pending["tool"] == "delete_file"
            assert "key" not in pending  # link secrets never leak through the shared list
            page = (await http.get("/")).text
            assert "<script>alert(1)</script>" not in page
            assert "&lt;script&gt;" in page
            assert (
                await http.post(f"/api/approvals/{item.id}", json={"approve": "yes"})
            ).status_code == 400
            r = await http.post(f"/api/approvals/{item.id}", json={"approve": False, "by": "ops"})
            assert r.json() == {"ok": True}
            again = await http.post(f"/api/approvals/{item.id}", json={"approve": True})
            assert again.status_code == 409
            audit_rows = (await http.get("/api/audit?outcome=denied")).json()
            assert audit_rows[0]["arguments"] == {"q": "<b>"}

    result = await with_pending(broker, body)
    assert (result.outcome, result.by) == (Outcome.REJECTED, "ops")


async def test_unauthenticated_post_is_refused() -> None:
    broker = ApprovalBroker(5)
    app, _ = create_ui(broker, None)

    async def body(item: Any) -> None:
        async with client(app) as http:
            r = await http.post(f"/approvals/{item.id}/decide", data={"decision": "approve"})
            assert r.status_code == 403
            assert (
                await http.post(f"/api/approvals/{item.id}", json={"approve": True})
            ).status_code == 401

    result = await with_pending(broker, body)
    assert result.outcome is Outcome.CANCELLED


@pytest.mark.parametrize("fmt", ["json", "slack"])
async def test_webhook_payloads(fmt: str, monkeypatch: pytest.MonkeyPatch) -> None:
    received: list[Any] = []

    async def receiver(scope: Any, receive: Any, send: Any) -> None:
        body = b""
        while True:
            msg = await receive()
            body += msg.get("body", b"")
            if not msg.get("more_body"):
                break
        received.append(body.decode())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    real = httpx.AsyncClient

    def patched(**kw: Any) -> httpx.AsyncClient:
        return real(transport=httpx.ASGITransport(app=receiver), **kw)

    monkeypatch.setattr(httpx, "AsyncClient", patched)
    hook = Webhook.model_validate({"url": "http://hook/x", "format": fmt})
    broker = ApprovalBroker(5, [webhook_notifier(hook, lambda: "http://ui:1")])

    async def body(item: Any) -> None:
        assert f"/approvals/{item.id}?key={item.key}" in received[0]

    await with_pending(broker, body)
    assert ('"text"' in received[0]) is (fmt == "slack")
    assert "delete_file" in received[0]
