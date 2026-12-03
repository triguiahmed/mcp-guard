"""Command line: ``mcp-guard run|serve|check|explain|screen|audit|init``.

Exit codes: 0 ok, 1 problem found (invalid policy, suspicious content, server failed),
2 usage error.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any

import anyio

from . import __version__
from ._types import JSON, Action, PolicyError
from .audit import AuditLog
from .policy import Policy, load_policy
from .screening import Screener, finding_json

log = logging.getLogger("mcp_guard")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args_list = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in args_list:  # everything after `--` is the server command, untouched
        cut = args_list.index("--")
        args_list, command = args_list[:cut], args_list[cut + 1 :]
    try:
        args = parser.parse_args(args_list)
    except SystemExit as e:
        return int(e.code or 0)
    _setup_logging(args.verbose)
    try:
        if args.cmd == "run":
            return _run(args, command)
        if command:
            parser.error("`--` is only used with `run`")
        handler = {
            "serve": _serve, "check": _check, "explain": _explain,
            "screen": _screen, "audit": _audit, "init": _init,
        }[args.cmd]  # fmt: skip
        return handler(args)
    except PolicyError as e:
        print(f"mcp-guard: {e}", file=sys.stderr)
        return 1
    except SystemExit as e:
        return int(e.code or 0)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-guard",
        description="Policy, approval, audit and injection screening for MCP tool calls.",
    )
    p.add_argument("--version", action="version", version=f"mcp-guard {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="log every decision")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="proxy a stdio server: mcp-guard run [opts] -- CMD ...")
    _proxy_opts(run)
    run.add_argument("--session", default="stdio", help="client name in the audit log")
    run.add_argument("--ui", action="store_true", help="serve the UI even without approval rules")

    serve = sub.add_parser("serve", help="proxy a Streamable HTTP server")
    _proxy_opts(serve)
    serve.add_argument("--upstream", required=True, help="the server's MCP URL")
    serve.add_argument("--listen", default="127.0.0.1:8100", help="HOST:PORT (default %(default)s)")
    serve.add_argument("--path", default="/mcp", help="MCP endpoint path (default %(default)s)")

    check = sub.add_parser("check", help="validate a policy and summarise it")
    check.add_argument("policy")

    explain = sub.add_parser("explain", help="show the decision for one tool call")
    explain.add_argument("policy")
    explain.add_argument("tool")
    explain.add_argument("arguments", nargs="?", default="{}", help="JSON object")
    explain.add_argument("--annotations", help="JSON object of tool annotation hints")
    explain.add_argument("--format", choices=["text", "json"], default="text")

    screen = sub.add_parser("screen", help="scan a tool result, tools/list or text file")
    screen.add_argument("file", help="path, or - for stdin")
    screen.add_argument("--policy", help="use this policy's extra_patterns")
    screen.add_argument("--format", choices=["text", "json"], default="text")

    audit = sub.add_parser("audit", help="query the audit log")
    audit.add_argument("--db", default="mcp-guard-audit.db")
    audit.add_argument("--limit", type=int, default=20)
    audit.add_argument("--tool")
    audit.add_argument("--outcome")
    audit.add_argument("--since", type=float, help="only the last N minutes")
    audit.add_argument("--format", choices=["text", "json"], default="text")

    init = sub.add_parser("init", help="print a starter policy")
    init.add_argument("--out", help="write to this file instead of stdout")
    return p


def _proxy_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("-p", "--policy", help="policy YAML (default: allow all, screen outputs)")
    p.add_argument("--audit", help="audit database path, or 'off' (overrides the policy)")
    p.add_argument("--ui-listen", help="approval UI HOST:PORT (overrides the policy)")


# -- proxies ---------------------------------------------------------------------------


def _load(path: str | None) -> Policy:
    return load_policy(path) if path else Policy()


def _run(args: argparse.Namespace, command: list[str]) -> int:
    if not command:
        print("mcp-guard: run needs a server command after `--`", file=sys.stderr)
        return 2
    from .runtime import build_runtime, embedded_server, needs_approval, ui_socket
    from .stdio import StdioRelay

    policy = _load(args.policy)
    runtime = build_runtime(policy, audit_path=args.audit)
    listen = args.ui_listen or policy.approval.listen

    async def main() -> int:
        relay = StdioRelay(runtime.guard, session=args.session)
        if not (needs_approval(policy) or args.ui):
            return await relay.run(command)
        with ui_socket(runtime, listen) as sock:
            _announce(runtime)
            server = embedded_server(runtime.ui)
            async with anyio.create_task_group() as tg:
                tg.start_soon(server.serve, [sock])
                code = await relay.run(command)
                server.should_exit = True
                tg.cancel_scope.cancel()
            return code

    try:
        return anyio.run(main)
    except FileNotFoundError as e:
        print(f"mcp-guard: cannot start server: {e}", file=sys.stderr)
        return 1
    finally:
        if runtime.audit:
            runtime.audit.close()


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .http import create_app
    from .runtime import build_runtime, embedded_server, ui_socket

    policy = _load(args.policy)
    runtime = build_runtime(policy, audit_path=args.audit)
    app = create_app(runtime.guard, args.upstream, path=args.path)
    host, _, port = args.listen.rpartition(":")
    if not host or not port.isdigit():
        print("mcp-guard: --listen must be HOST:PORT", file=sys.stderr)
        return 2
    config = uvicorn.Config(app, host=host, port=int(port), log_config=None, access_log=False)
    proxy = uvicorn.Server(config)

    async def main() -> None:
        with ui_socket(runtime, args.ui_listen or policy.approval.listen) as sock:
            _announce(runtime)
            print(f"mcp-guard: proxying http://{args.listen}{args.path} -> {args.upstream}",
                  file=sys.stderr)  # fmt: skip
            ui = embedded_server(runtime.ui)
            async with anyio.create_task_group() as tg:
                tg.start_soon(ui.serve, [sock])
                await proxy.serve()
                ui.should_exit = True
                tg.cancel_scope.cancel()

    try:
        anyio.run(main)
    finally:
        if runtime.audit:
            runtime.audit.close()
    return 0


def _announce(runtime: Any) -> None:
    print(f"mcp-guard: approval UI at {runtime.ui_url}/?token={runtime.ui_token}", file=sys.stderr)


# -- offline tools -----------------------------------------------------------------------


def _check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    print(f"{args.policy}: ok")
    print(f"  default: {policy.default.value}")
    for i, rule in enumerate(policy.rules):
        cond = ""
        if rule.when:
            parts = [f"args.{k}" for k in rule.when.args] + [
                f"{k}={str(v).lower()}" for k, v in rule.when.annotations.items()
            ]
            cond = f" when {', '.join(parts)}"
        print(f"  {rule.label(i)}: {', '.join(rule.tools)}{cond} -> {rule.action.value}")
    for limit in policy.rate_limits:
        print(f"  rate limit: {', '.join(limit.tools)} {limit.limit} per {limit.per}")
    print(f"  screening: {policy.screening.action.value}"
          f"{' (+ tool descriptions)' if policy.screening.tool_descriptions else ''}")  # fmt: skip
    print(f"  approval timeout: {policy.approval.timeout:g}s, audit: {policy.audit.path}")
    if policy.default is Action.ALLOW and not policy.rules:
        print("  note: no rules; every call is allowed (screening and audit still apply)")
    return 0


def _explain(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    arguments = _json_object(args.arguments, "arguments")
    annotations = _json_object(args.annotations, "--annotations") if args.annotations else None
    decision = policy.evaluate(args.tool, arguments, annotations)
    hidden = policy.always_denied(args.tool, annotations if annotations is not None else {})
    if args.format == "json":
        print(json.dumps({
            "tool": args.tool, "action": decision.action.value, "rule": decision.rule,
            "message": decision.message, "hidden_from_tools_list": hidden,
        }))  # fmt: skip
    else:
        by = f"rule '{decision.rule}'" if decision.rule else "the default"
        print(f"{args.tool}: {decision.action.value} ({by})")
        if decision.message:
            print(f"  message: {decision.message}")
        decided_by = next(
            (r for i, r in enumerate(policy.rules) if r.label(i) == decision.rule), None
        )
        if annotations is None and decided_by and decided_by.when and decided_by.when.annotations:
            print("  note: no --annotations given; the annotation rule was applied cautiously")
    return 0


def _screen(args: argparse.Namespace) -> int:
    text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    policy = _load(args.policy)
    screener = Screener(
        policy.screening.extra_patterns, max_scan_chars=policy.screening.max_scan_chars
    )
    try:
        data: Any = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]  # a whole JSON-RPC response
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        findings = [
            f for tool in data["tools"] if isinstance(tool, dict)
            for f in screener.screen_tool(tool)
        ]  # fmt: skip
    elif isinstance(data, dict) and ("content" in data or "structuredContent" in data):
        findings = screener.screen_result(data)
    else:
        findings = screener.scan_text(text, "text")
    if args.format == "json":
        print(json.dumps([finding_json(f) for f in findings], ensure_ascii=False))
    elif findings:
        for f in findings:
            print(f"{f.detector:22} {f.path or '-':28} {f.excerpt}")
    else:
        print("no findings")
    return 1 if findings else 0


def _audit(args: argparse.Namespace) -> int:
    if not Path(args.db).expanduser().exists():
        print(f"mcp-guard: no audit database at {args.db}", file=sys.stderr)
        return 1
    log_db = AuditLog(args.db)
    since = time.time() - args.since * 60 if args.since else None
    rows = log_db.query(limit=args.limit, tool=args.tool, outcome=args.outcome, since=since)
    log_db.close()
    if args.format == "json":
        print(json.dumps([r.as_json() for r in rows], ensure_ascii=False))
        return 0
    for r in reversed(rows):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.ts))
        latency = "" if r.latency_ms is None else f"{r.latency_ms:.0f}ms"
        extra = f" rule={r.rule}" if r.rule else ""
        extra += f" by={r.approver}" if r.approver else ""
        extra += f" findings={len(json.loads(r.findings))}" if r.findings else ""
        print(f"{stamp} {r.outcome:12} {r.tool:24} {latency:>7}{extra}  {r.arguments[:80]}")
    return 0


def _init(args: argparse.Namespace) -> int:
    text = resources.files("mcp_guard").joinpath("example-policy.yaml").read_text(encoding="utf-8")
    if args.out:
        out = Path(args.out)
        if out.exists():
            print(f"mcp-guard: {out} exists; not overwriting", file=sys.stderr)
            return 1
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def _json_object(text: str, what: str) -> JSON:
    try:
        value = json.loads(text)
    except ValueError as e:
        raise SystemExit(_usage(f"{what} is not valid JSON: {e}")) from None
    if not isinstance(value, dict):
        raise SystemExit(_usage(f"{what} must be a JSON object"))
    return value


def _usage(message: str) -> int:
    print(f"mcp-guard: {message}", file=sys.stderr)
    return 2


def _setup_logging(verbose: bool) -> None:
    root = logging.getLogger("mcp_guard")
    if root.handlers:
        return
    handler = _StderrHandler()  # never stdout: in stdio mode it is the MCP channel
    handler.setFormatter(logging.Formatter("mcp-guard %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.INFO if verbose else logging.WARNING)
    root.propagate = False


class _StderrHandler(logging.Handler):
    """Writes to whatever ``sys.stderr`` is at emit time (tests swap it)."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            sys.stderr.write(self.format(record) + "\n")
            sys.stderr.flush()
        except Exception:
            self.handleError(record)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
