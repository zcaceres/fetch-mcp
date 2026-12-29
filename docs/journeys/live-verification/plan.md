# Live Verification: Plan

How the journey is built, slice by slice. What it must do is in its [acceptance criteria](acceptance-criteria.md);
decisions (D#) and questions (U#) are in [`REQUIREMENTS.md`](../../../REQUIREMENTS.md).

## Sources

The designs, flows, tickets and documents behind this journey, from its design session.

- Anthropic / MCP `2025-11-25` server specification & `@modelcontextprotocol/inspector` docs, Google Gemini CLI MCP docs, and OpenAI Responses API / Agents SDK MCP docs (reviewed 2026-11-27).
- GitHub repository issues & PRs (`zcaceres/fetch-mcp`): real-world user failure reports (international pages, Readability/Markdown edge cases, live YouTube transcripts, Node/jsdom bundling, MCP client capability probing).

## Shape

An **Agent** or **Operator** verifies `fetch-mcp` end to end without brittle mocks or flaky CI:
1. A pure bounded context `src/verification/` defines **Cassette**, **Form Factor**, **Live Sample**, **Output Check**,
   and **Verification Report** *(derived)*, cross-vendor MCP conformance checks (Anthropic, Gemini, OpenAI rules
   per `D28`, `D33`), secret redaction (`I7`), resilient **Output Checks**, and report summarization
   (`pass` / `fail` / `skipped_env` per **Live Sample** × **Form Factor**).
2. A local HTTPS `CONNECT` replay proxy (`src/integrations/replay/`) generates an ephemeral CA (`NODE_EXTRA_CA_CERTS`)
   and replays wire-level **Cassettes** from `fixtures/cassettes/` through unmodified built `dist/` binaries via
   Operator `HTTP_PROXY`/`HTTPS_PROXY` — keeping `I1`–`I7` 100% unmodified with zero SSRF backdoors (`D34`).
3. An on-demand runner (`bun run verify:replay` for offline cassette replay; `bun run verify:live` / `--record` for live
   internet checks & safe cassette refreshes) drives all three **Form Factors** (`dist/cli.js`, `dist/index.js` stdio,
   `dist/index.js --http` Streamable HTTP), never overwrites valid **Cassettes** on live failure, and prints the
   structured **Verification Report** JSON plus a human-readable summary (`D34`).

## Verification tooling vocabulary

These terms are scoped to the `live-verification` harness (`src/verification/`) rather than the core fetching Terminology in [`REQUIREMENTS.md`](../../../REQUIREMENTS.md):

- **Cassette:** a versioned, secret-redacted wire-level HTTP/YouTube recording (status, headers, raw bytes per hop) captured from a real-internet **Live Sample** for deterministic offline replay across all supported **Form Factors** (D34, I7).
- **Live Sample:** a curated real-world URL paired with the tool or subcommand to invoke on it, its **Output Checks**, and its optional **Cassette** (D34).
- **Output Check:** a structural assertion evaluated against a **Live Sample** outcome (such as success or error status, minimum length, required or forbidden substrings, prefix, or valid JSON) (D34).
- **Verification Report** *(derived)*: the `pass` / `fail` / `skipped_env` matrix and totals computed across every **Live Sample** × **Form Factor** (D34).
- **parse cassette:** parse and validate raw JSON into a typed **Cassette**, failing explicitly on schema mismatch (D34).
- **update cassette:** redact secrets from a recorded **Cassette** and refuse to overwrite an existing valid **Cassette** when live verification fails (D34, I7).

## Contexts, verbs and queries

Where this journey lives in the code. Contexts never import each other; callers (harness, verification runner, tests)
link `src/verification/` to `src/mcp/` and `src/integrations/replay/`.

| Context | Nouns | Verbs | Queries | Harness commands |
|---|---|---|---|---|
| `src/verification/` | `FormFactor`, `Cassette`, `LiveSample`, `OutputCheck`, `VerificationReport` *(derived)* | `parseCassette`, `updateCassette` | `validateVendorSchemas`, `redactCassette`, `evaluateOutputChecks`, `classifyCellStatus`, `checkFormFactorParity`, `verificationReport`, `formatVerificationReport` | `verify-mcp check-schemas`, `verify-mcp check-strict <tool> <jsonArgs...>` |

## External systems

| System | What we need from it | World commands / Adapter |
|---|---|---|
| Local Replay Proxy (`src/integrations/replay/`) | Ephemeral TLS CA + HTTP/HTTPS `CONNECT` server replaying `fixtures/cassettes/` offline and recording live wire hops on demand | Real local proxy in `src/integrations/replay/proxy.ts` + in-memory cassette store in tests |
| Built `dist/` Binaries (`dist/cli.js`, `dist/index.js`) | Unmodified Node subprocesses for `cli`, `mcp-stdio`, and `mcp-http` | Subprocess drivers in `src/integrations/replay/drivers.ts` |
| Live Internet Targets | Real public web pages, JSON endpoints, refusal URLs, and public YouTube videos (on-demand live mode only) | Real network only under `bun run verify:live` (never in default `bun test` / PR CI) |

## Slices

*(All planned slices for `live-verification` are complete; no open slices queued. See [runbook.md](runbook.md) and `scenarios/live-verification/` for verification coverage.)*

## Deferred

- Invoking paid Anthropic / Gemini / OpenAI LLM APIs directly with API keys inside automated runs: schema, annotation, wire-protocol, and `@modelcontextprotocol/sdk` client conformance cover cross-vendor server correctness without requiring API billing.
- Automated scheduled nightly live runs in GitHub Actions: can be added later once the on-demand local/agent runner (`bun run verify:live`) is proven stable.
