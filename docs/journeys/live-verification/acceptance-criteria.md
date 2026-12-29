# Live Verification: Acceptance Criteria

An **Agent** or **Operator** verifies `fetch-mcp` against Anthropic (Claude), Google (Gemini), and OpenAI MCP server
requirements and against real-world internet **Live Samples** captured in wire-level **Cassettes**, replayed offline
across all three supported **Form Factors** (`cli`, `mcp-stdio`, `mcp-http`) and refreshed on demand against the live
internet ([plan](plan.md)).

Rules that hold whichever journey is involved, and the decisions (D#), questions (U#) and invariants (I#) cited here,
are in [`REQUIREMENTS.md`](../../../REQUIREMENTS.md). These criteria say what **Agent** and **Operator** can do and
see; they cite rules rather than restate them.

Each criterion is one or more Gherkin scenarios tagged with its id (`@LV-1`) and the decisions, questions and
invariants it cites. Scenarios that share an id make up one criterion.

## Steps

1. **Validate Cross-Vendor MCP Conformance.** Runner checks all six MCP tool schemas, `2025-11-25` annotations, strict unknown-key refusal, and `stdio` `stdout` hygiene against Anthropic, Gemini, and OpenAI rules.
2. **Parse, Redact & Evaluate Cassettes.** Domain core parses wire-level **Cassettes**, redacts secrets, and evaluates resilient **Output Checks** without brittle exact-body diffs.
3. **Replay Cassettes Offline Across Real Binaries.** Local HTTPS `CONNECT` replay proxy replays versioned **Cassettes** offline against unmodified built binaries while keeping all security and limit invariants intact.
4. **Cover Real-World Internet Material.** Curated **Live Samples** span HTML article/Readability & Markdown/docs, public JSON & compressed/redirected/non-ASCII UTF-8, real refusal cases (404, binary, SSRF), and public YouTube transcripts.
5. **Verify Parity Across All Three Form Factors.** Matrix runner executes every **Live Sample** across `cli`, `mcp-stdio`, and `mcp-http`.
6. **Refresh & Report On Demand Against Live Internet.** Separate on-demand live verification hits real public URLs, never overwrites a valid **Cassette** on failure, prints a **Verification Report** (JSON + human summary), and exits `1` on any failure.

## 1. Validate Cross-Vendor MCP Conformance

```gherkin
@LV-1 @D12 @D28 @D33 @I6
Scenario: All six MCP tools pass Anthropic, Gemini, and OpenAI schema, annotation, and strict unknown-key rules
  Given MCP `tools/list` returns the six Terminology-aligned tool definitions
  When the cross-vendor conformance validator inspects every tool definition
  Then every tool declares root strictness, typed string-map `headers`, no unsupported composition keywords, no `proxy` property, and MCP `2025-11-25` read-only annotations
  And calling any tool with an unexpected key (including a smuggled `proxy`) returns `CallToolResult` with `isError: true` before touching the network
  And `mcp-fetch-server` over `stdio` writes strictly valid JSON-RPC frames to `stdout` with zero diagnostic log pollution
```

## 2. Parse, Redact & Evaluate Cassettes

```gherkin
@LV-2 @D34 @I7
Scenario: Wire-level Cassettes redact secrets before persistence and evaluate resilient Output Checks
  Given a captured wire-level HTTP/YouTube exchange containing `Authorization`, `Cookie`, `Set-Cookie`, or proxy credentials
  When the Cassette is redacted and serialized
  Then all sensitive request/response headers and URL credentials are stripped or redacted without corrupting relative `Location` paths
  And Output Checks verify status/error kind, non-empty output, required substrings/headings, and valid JSON without brittle exact-body matching
```

## 3. Replay Cassettes Offline Across Real Binaries

```gherkin
@LV-3 @D34 @I1 @I2 @I3 @I4 @I5 @I6 @I7
Scenario: Local HTTPS CONNECT replay proxy drives unmodified built binaries offline with zero SSRF backdoors
  Given versioned Cassettes and a local HTTPS CONNECT replay proxy with an ephemeral trusted CA
  When unmodified built binaries for `cli`, `mcp-stdio`, and `mcp-http` run with Operator proxy configuration pointing at the replay proxy
  Then public `http:` and `https:` Target URLs replay real wire bytes, redirects, compression, and YouTube captions completely offline
  And SSRF checks (`127.0.0.1`, `localhost`), YouTube host allowlisting, byte caps, and Operator-only proxy rules remain fully enforced
```

## 4. Cover Real-World Internet Material

```gherkin
@LV-4 @D34
Scenario: Curated Live Samples exercise all four web and YouTube categories
  Given the versioned Live Samples manifest and Cassettes
  Then the Live Samples include real-world targets across (1) HTML article/Readability & Markdown/docs, (2) public JSON & compressed/redirected/non-ASCII UTF-8, (3) real refusal cases (404, binary, SSRF), and (4) public YouTube transcripts
```

## 5. Verify Parity Across All Three Form Factors

```gherkin
@LV-5 @D1 @D32 @D34
Scenario: Matrix runner executes every Live Sample across cli, mcp-stdio, and mcp-http
  Given built binaries for `cli`, `mcp-stdio`, and `mcp-http` and the offline replay proxy (or live internet)
  When the Agent or Operator runs the matrix verification runner
  Then every Live Sample runs across `cli`, `mcp-stdio`, and `mcp-http`, verifying Output Checks and success/refusal consistency across all three Form Factors
  And in deterministic offline Cassette replay mode, all three Form Factors match byte-for-byte on success status and output text
```

## 6. Refresh & Report On Demand Against Live Internet

```gherkin
@LV-6 @D34 @I7
Scenario: Passing Live Sample in record mode updates its redacted Cassette
  Given an Agent or Operator invokes on-demand live verification in record mode (kept separate from default offline test and CI runs)
  When a Live Sample succeeds
  Then its redacted Cassette is updated cleanly via `update cassette`

@LV-6 @D34
Scenario: Failed required Live Sample or failed Output Check preserves existing Cassette and exits 1
  Given an Agent or Operator invokes on-demand live verification
  When a required Live Sample fails, or an optional Live Sample succeeds at fetching but fails an Output Check
  Then any existing valid Cassette on disk is left untouched, the runner prints the full Verification Report JSON and human summary (`pass` / `fail` / `skipped_env` per Live Sample × Form Factor), and the process exits with code 1

@LV-6 @D34
Scenario: Optional Live Sample failing to fetch in live mode is classified as skipped_env
  Given an Agent or Operator invokes on-demand live verification
  When an optional Live Sample fails to fetch due to environment or rate-limit unavailability
  Then that cell is classified as `skipped_env` (exiting with code 0 if no other cell failed) while existing valid Cassettes remain untouched
```
