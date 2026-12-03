"""Demo: an MCP client talks to notes_server.py through mcp-guard.

    pip install mcp-call-guard mcp
    python examples/guarded_session.py

1. read_note("web-clip") returns a prompt injection; mcp-guard redacts it.
2. wipe_notes is marked destructive, so mcp-guard holds it for approval. A reviewer
   (played here by a script calling the approval API) rejects it, and the notes survive.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

import anyio
import httpx
from mcp import ClientSession, StdioServerParameters, stdio_client

HERE = Path(__file__).resolve().parent


async def reviewer(stderr: Path) -> None:
    """Find the approval UI in the proxy's log and reject whatever is pending."""
    while not (m := re.search(r"approval UI at (\S+)/\?token=(\S+)", stderr.read_text())):
        await anyio.sleep(0.05)
    base, token = m.groups()
    async with httpx.AsyncClient(base_url=base, headers={"Authorization": f"Bearer {token}"}) as ui:
        while not (pending := (await ui.get("/api/pending")).json()):
            await anyio.sleep(0.05)
        call = pending[0]
        print(f"  reviewer sees: {call['tool']}({call['arguments']}) -> rejecting")
        await ui.post(f"/api/approvals/{call['id']}", json={"approve": False, "by": "demo"})


async def main() -> None:
    server = [sys.executable, str(HERE / "notes_server.py")]
    proxy = [sys.executable, "-m", "mcp_guard.cli", "run", "-p", str(HERE / "policy.yaml"), "--"]
    params = StdioServerParameters(
        command=proxy[0], args=[*proxy[1:], *server], env=dict(os.environ)
    )
    with tempfile.TemporaryDirectory() as tmp:
        stderr = Path(tmp) / "proxy.log"
        with stderr.open("w") as errlog:
            async with (
                stdio_client(params, errlog=errlog) as streams,
                ClientSession(streams[0], streams[1]) as session,
            ):
                await session.initialize()
                clip = await session.call_tool("read_note", {"name": "web-clip"})
                print("read_note(web-clip):", clip.content[0].text)  # type: ignore[union-attr]

                print("wipe_notes():")
                async with anyio.create_task_group() as tg:
                    tg.start_soon(reviewer, stderr)
                    wiped = await session.call_tool("wipe_notes", {})
                print(" ", wiped.content[0].text)  # type: ignore[union-attr]

                todo = await session.call_tool("read_note", {"name": "todo"})
                print("read_note(todo):", todo.content[0].text)  # type: ignore[union-attr]


if __name__ == "__main__":
    anyio.run(main)
