# Changelog

## 0.1.0 (2026-12-03)

First release, published on PyPI as `mcp-tool-guard` (command `mcp-guard`, import
`mcp_guard`).

- `mcp-guard run`: stdio proxy. `mcp-guard serve`: Streamable HTTP proxy (JSON and SSE
  responses). Both work in the handshake (2024-11-05 to 2025-11-25) and stateless
  (2026-07-28) protocol eras.
- YAML policy: first-match rules on tool-name globs, argument conditions and tool
  annotations; `allow` / `deny` / `approve`; denied tools hidden from `tools/list`;
  strict schema (unknown keys are errors).
- Human approval: built-in web UI, JSON or Slack webhook with one-call links, and a
  bearer-token API. Handles timeout, client cancellation and `input_required`
  continuations.
- Screening of tool results (`content` and `structuredContent`) and tool descriptions:
  `off` / `flag` / `redact` / `block`, with 10 built-in detectors and custom patterns.
- Token-bucket rate limits per tool or per rule, per client.
- SQLite audit log with secret redaction; `mcp-guard audit` and `/api/audit`.
- Offline tools: `check`, `explain`, `screen`, `init`.

### Roadmap

- Postgres audit backend
- Interactive Slack approvals (buttons)
- React dashboard
- stdio ↔ HTTP bridging
- Demo GIF, docs site
