# Design notes

## Where it sits

```mermaid
flowchart LR
    C[MCP client<br/>Claude, Cursor, agent] -- "stdio / Streamable HTTP" --> R
    subgraph mcp-guard
        R[relay<br/>stdio.py / http.py] -- "tools/call, tools/list" --> G[Guard<br/>guard.py]
        G --> P[policy.py]
        G --> L[ratelimit.py]
        G --> A[approvals.py]
        G --> S[screening.py]
        G --> D[(audit.py<br/>SQLite)]
        A <--> W[web.py<br/>approval UI + API]
    end
    R -- "everything else, byte for byte" --> U[MCP server]
    R -- "admitted calls" --> U
    H[reviewer] --> W
```

The relays move bytes and correlate request ids. `Guard` makes every decision. The
policy, screener and rate limiter are pure (inputs in, new values out), which is why
they can be tested without any I/O.

## Decisions

### 1. A message-level relay, not an MCP server re-serving an MCP client

*Alternative:* build the proxy with the SDK, as a `Server` whose handlers call a
`ClientSession` to the real server.

*Why not:* a re-serving proxy forwards only what it re-implements. Resources,
prompts, completions, sampling, elicitation, logging, subscriptions and every method
added later would each need explicit plumbing, and each leg would negotiate its own
protocol version. The probe made this concrete: the SDK went from 1.x to 2.x with a new
server API, and protocol 2026-07-28 replaced the `initialize` handshake with
`server/discover` and a per-request `_meta` envelope. A relay that only understands
`tools/list` and `tools/call` and passes everything else through byte for byte survived
both changes with no code change for the pass-through part.

*Cost:* the proxy cannot add features of its own to the session (it cannot advertise
capabilities, for example), and it has to know the wire format of the two methods it
inspects, in both protocol eras.

### 2. Refusals are tool results with `isError`, not JSON-RPC errors

*Alternative:* answer a denied call with a JSON-RPC error.

*Why not:* the schema says errors from a tool belong in the result with `isError` so
the model can see them and adjust. A JSON-RPC error surfaces as an exception in most
clients, and agents tend to stop or retry blindly. The result also carries
`_meta["mcp-guard/decision"]` (outcome and rule), so clients that care can tell a policy
refusal apart from a tool failure. In the 2026-07-28 era it carries
`resultType: "complete"`, which that revision requires.

*Cost:* a client that ignores `isError` shows the refusal text as if it were output.
Malformed calls (arguments that are not an object, or a missing name) get a real
`-32602` error, because no tool ran.

### 3. Annotations can only add caution

*Alternative:* trust `readOnlyHint` and `destructiveHint` as the server states them.

*Why not:* a malicious server can claim anything, and the schema itself tells clients
not to base decisions on annotations from untrusted servers. Annotation conditions are
therefore three-valued. Known hints are compared, using the schema's defaults when a
hint is absent (`destructiveHint` defaults to true, and read-only implies
non-destructive). When a tool's hints are unknown, the condition counts as met for
`deny`/`approve` rules and unmet for `allow` rules.

*Cost:* tools that publish no annotations get caught by "review destructive" rules. The
starter policy accepts that and says so in a comment.

### 4. The proxy fetches `tools/list` itself when it needs annotations

The probe showed the v2 SDK `Client` calling `tools/call` *before* `tools/list` (it
lists afterwards, to validate output schemas). A policy that depends on annotations
would then see "unknown" on the first call. When the policy uses annotation rules and
the tool is unknown, the relay sends its own `tools/list` with an id the client never
uses (`"mcp-guard-N"`), consumes the response, and caches it.

* stdio: written to the server's stdin. The response is taken out of the stream and
  never reaches the client.
* HTTP: a separate POST with the client's headers. In the 2026-07-28 era the proxy has
  to rewrite `Mcp-Method` to `tools/list` and drop `Mcp-Name`/`Mcp-Param-*`, because the
  server rejects routing headers that do not match the body. This bug was found by the
  modern-era HTTP test.
* The request is built in the client's era: no params in the handshake era; in the
  stateless era, the `io.modelcontextprotocol/*` envelope copied from the call's `_meta`
  (without its `progressToken`).

If the fetch fails or times out (10 s), the cautious fallback from decision 3 applies.

### 5. Request ids are only compared within one direction

The probe showed a server sending `elicitation/create` with id 1 while the client's
`initialize` also used id 1. A server message counts as a reply to the client only if it
has no `method`. Ids are keyed by their JSON encoding, so `7` and `"7"` stay apart. Both
cases have wire tests.

### 6. Approval waits on an event, with timeout, cancellation and continuation

* **Timeout** counts as rejection. The default of 50 s sits below the TypeScript SDK's
  60 s request timeout (checked in `@modelcontextprotocol/sdk` 1.32.2:
  `DEFAULT_REQUEST_TIMEOUT_MSEC = 60000`, and `resetTimeoutOnProgress` defaults to
  false). So sending progress notifications would not keep those clients waiting, and
  is not attempted.
* **Cancellation:** a `notifications/cancelled` for a held call drops the call and is
  not forwarded, because the server never saw the request. The audit row says
  `cancelled`.
* **`input_required` (2026-07-28):** a tool can answer "I need more input", and the
  client retries the same call with `requestState`. Asking a person again on every
  round would be absurd, so an approved call whose result carries a `requestState`
  pre-approves exactly one retry: same tool, same arguments (SHA-256 of name and
  arguments) and that state. Changed arguments or a made-up state require approval
  again (tested).
* **Webhook links:** each pending call has its own random key, and the link opens a
  confirmation page. Approval needs a POST, because Slack and other chat apps fetch
  links to build previews.
* **UI auth:** the admin token moves into an `HttpOnly; SameSite=Strict` cookie. SameSite
  stops cross-site form posts from approving calls.

### 7. Screening covers `structuredContent`, and both redact and block keep results valid

The probe showed the SDK copying a tool's string return value into `structuredContent`.
A screener that only reads `content[].text` misses one of the two copies the client
receives. Redaction rewrites strings in place, so a result keeps its JSON shape and the
v2 client still validates it against the tool's `outputSchema` (tested end to end).
Block mode drops `structuredContent` and sets `isError`, which the client accepts
because it validates structured output only on success (tested).

Hidden characters are matched as runs. One ZWJ inside an emoji or one ZWNJ in Persian
is normal text, while three or more zero-width characters in a row is not. Unicode tag
characters are decoded for the audit log, so a reviewer sees `hidden text: 'send
secrets'` instead of an empty string.

*Alternative considered:* an ML classifier. *Why not here:* it adds a heavy dependency
and latency on every call, and it is still bypassable. The regex detectors explain
themselves in the audit log and come with a false-positive corpus. They cost about
0.4 ms for a 2 KB result. Every quantifier is bounded, so time grows linearly with
input: measured at 0.2 s for 1 MB of prose and 0.7 s for 1 MB built to maximise partial
matches, with no catastrophic backtracking.

### 8. Audit rows are written twice

The row is inserted when the call arrives, updated with the decision when the call is
forwarded or refused, and completed with latency, findings and a preview when the
response arrives. If the proxy or the server dies mid-call, the row still says who let
it through. SQLite runs in WAL mode with `synchronous=NORMAL` behind one lock, which is
enough for one proxy process. Postgres is on the roadmap.

### 9. Stdout belongs to MCP

In stdio mode the process's stdout *is* the protocol channel. uvicorn's default
logging config sends access logs to stdout, so the embedded UI server runs with
`log_config=None, access_log=False`. All logging goes to stderr, and a wire test checks
that a run produces no stray bytes on stdout.

### 10. Drain before EOF

When the client closes stdin, calls that are still in policy evaluation or approval are
finished and forwarded before the server's stdin is closed. The proxy should not lose
messages the client sent. Whether the server answers after EOF is up to the server: the
probe showed the Python SDK racing its shutdown against in-flight handlers.

## Observed behaviour (probe, mcp 2.3.0 unless noted)

| Observation | Consequence |
|---|---|
| `destructiveHint: true` tool runs with no prompt; file deleted | approval rules exist |
| injection text and Unicode tag chars delivered verbatim | screening; tag decoding |
| `structuredContent` duplicates string results | screen and redact both |
| server→client `elicitation/create` reuses id 1 | direction-aware correlation |
| v2 `Client` calls a tool before `tools/list` | proxy-initiated `tools/list` |
| 2026-07-28: `server/discover`, `_meta` envelope, `resultType` required | era-aware replies and fetches |
| 2026-07-28 HTTP: `Mcp-Method`/`Mcp-Name` must match the body | header rewrite for own requests; refuse mismatched `Mcp-Name` |
| uvicorn default access log → stdout | UI server logs disabled |
| TS SDK 1.32.2: 60 s request timeout, no reset on progress by default | 50 s default approval timeout |
| Python SDK server: in-flight call may be dropped at stdin EOF | tests keep stdin open like real clients |

## Testing strategy

1. **Oracle = real SDK on both ends**, stdio and HTTP, handshake and stateless eras,
   SDK 1.30 and 2.3. Each scenario runs once without the proxy to prove the failure is
   real.
2. **Wire tests** with raw JSON lines, for traffic an SDK will not produce.
3. **Unit tests** for the pure parts, with tables of cases. **Hypothesis** checks
   invariants: redaction removes all findings and is stable, inputs are never mutated,
   the first match wins, and "always denied" implies denied.
4. **Red-team corpus** with a false-positive corpus next to it, so a stricter detector
   cannot quietly start eating normal output.
5. **Floor job:** the proxy runs on the oldest supported dependencies while real SDK
   peers, which need newer libraries, talk to it as a subprocess
   (`MCP_GUARD_PYTHON`).

## Known limits

* JSON-RPC batches (2025-03-26 only) are handled per element. Over stdio, replies may
  come back as separate messages rather than one batch array.
* Strings longer than `screening.max_scan_chars` (default 1 MB) are scanned only up to
  that length. Lower it if very large results make the cost noticeable (up to ~0.7 s per
  MB, see decision 7).
* The HTTP proxy keeps call bookkeeping per POST. A reply that a server delivers later
  on a resumed GET stream (rare) passes through unscreened.
* Rate-limit and approval state are in memory, per process.
