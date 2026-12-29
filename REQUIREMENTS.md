# Fetch MCP Requirements

What is true however Fetch MCP is used: terminology, rules, invariants (I#), decisions (D#) and open questions (U#).
One numbering covers every journey; a new decision, question or invariant takes the next number, whichever journey
raised it. Everything here says what's true now; git keeps how it got there (`git log --grep D7`). Ids never move: a
number is never reused, a resolved question points to its decision under [Resolved questions](#resolved-questions),
and a withdrawn decision keeps its heading as one line.

<!-- Next ids: D37 · U5 · I8 (earlier ids compacted; see git log --grep <id>) -->

What each journey's users can do and see is in its acceptance criteria, which cite these rules:

- **Fetch Web Content:** an Agent or CLI User fetches a public web Target URL in a Format and receives a Windowed Excerpt ([acceptance criteria](docs/journeys/fetch-web-content/acceptance-criteria.md)).
- **Fetch Transcript:** an Agent or CLI User fetches a YouTube video's captions and receives a Windowed Excerpt of the Transcript ([acceptance criteria](docs/journeys/fetch-transcript/acceptance-criteria.md)).
- **Proxy & Limits:** an Operator configures environment proxy routing and response limits (or a CLI User passes `--proxy`), enforced consistently across `fetch` and `fetch transcript` ([acceptance criteria](docs/journeys/proxy-and-limits/acceptance-criteria.md)).
- **MCP Interface:** an Agent connects over MCP stdio (`2025-11-25`), discovers the six Terminology-aligned tools, and invokes them over the shared domain core with Operator-only proxy routing ([acceptance criteria](docs/journeys/mcp-interface/acceptance-criteria.md)).
- **Streamable HTTP:** an Agent connects over MCP `2025-11-25` Streamable HTTP (`mcp-fetch-server --http` on `/mcp`), guarded by localhost `Origin`/`Host` validation and sharing the same domain core and Operator trust boundary ([acceptance criteria](docs/journeys/streamable-http/acceptance-criteria.md)).
- **Live Verification:** an Agent or Operator validates cross-vendor MCP conformance (Anthropic, Gemini, OpenAI) and verifies real-internet live samples and wire-level cassettes across all three supported **Form Factors** (`cli`, `mcp-stdio`, `mcp-http`) offline and on demand against the live internet ([acceptance criteria](docs/journeys/live-verification/acceptance-criteria.md)).

## Sources

Where the context came from: briefs, documents, designs, tickets, code, people. Re-read them before deciding
something they cover.

- GitHub issues & pull requests (`zcaceres/fetch-mcp` issues `#47`, `#49`, `#50`; PRs `#44`, `#46`, `#48`, `#57`).
- Anthropic / MCP `2025-11-25` server specification & `@modelcontextprotocol/inspector` docs (reviewed 2026-11-27): `stdio` stdout hygiene, Streamable HTTP transport, `2025-11-25` tool annotations, and cross-client testing.
- Google Gemini CLI MCP server documentation (reviewed 2026-11-27): `mcpServers` stdio/Streamable HTTP configuration and Gemini API tool schema validation rules.
- OpenAI Responses API & Agents SDK MCP documentation (reviewed 2026-11-27): `MCPServerStdio` / `MCPServerStreamableHttp` / hosted MCP expectations, root `additionalProperties: false` strict schema rules, and tool safety annotations.

## Terminology

The vocabulary. Documents, code and harness commands use these words and no others; a new word, or a change to one,
is a decision. Each entry cites the decisions behind it. An entry marked *(proposed)* was inferred, not confirmed. A
noun marked *(derived)* is computed from others, never stored, and its entry says how.

### Actors

- **Agent:** an untrusted MCP client or AI model invoking tools over MCP (`stdio` or Streamable HTTP); untrusted with host network routing (D1, D6, D32).
- **CLI User:** a local human or script invoking the local CLI directly; trusted as the local operator (D1, D6).
- **Operator:** the trusted person or runtime configuring process-level Operator Limits and Proxy Policy via OS Environment (D6, D9).

### Nouns

- **Target URL:** an `http:` or `https:` URL identifying a public web resource or YouTube video (D3, D8).
- **Resolved IP:** a validated public IPv4 or IPv6 address returned by the DNS Resolver (or parsed from a public IP literal) and pinned to the socket for direct connections (D8, I2).
- **Format:** the requested output representation — one of the five web formats (`html`, `markdown`, `readable`, `text`, `json`) or `youtube-transcript` (D3, D12).
- **Language Code:** a validated caption language identifier (letters, digits, and hyphens starting with an alphanumeric character; default `"en"`) used to select a YouTube Caption Track (D20, I3).
- **Window:** the non-negative integer start offset and maximum character length selecting a Windowed Excerpt from Rendered Output or Transcript (D9).
- **Web Fetch Request:** an actor's request carrying a Target URL, desired web Format (`html`, `markdown`, `readable`, `text`, or `json`), optional custom request headers, and optional Window (D6, D12).
- **Transcript Request:** an actor's request for a YouTube video's captions carrying a YouTube Target URL, optional Language Code, optional custom request headers, and optional Window (D6, D7, D20).
- **Wire Response:** the undecoded HTTP response status, headers, final URL, and raw byte payload returned by a Remote Origin Server before decompression and UTF-8 decoding into a Raw Response (D9, D17, I5).
- **Raw Response:** the bounded HTTP response status, headers, final URL, and decoded UTF-8 body retrieved from an origin server (D9, D17, I5).
- **Operator Limits:** the process-level default Window length and Raw Response byte cap configured by the Operator via OS Environment (D9, D25, D29).
- **Proxy URL:** a validated HTTP, HTTPS, or SOCKS proxy endpoint URL resolved from Operator proxy settings or a CLI User override, with credentials always redacted from output (D5, D24, D25, I7).
- **Proxy Policy:** the effective routing rule (direct or a Proxy URL) resolved for a Target URL from Operator proxy environment settings or a CLI User's explicit proxy override (D5, D6, D24).
- **Caption Track:** a YouTube video's timed-text track metadata (language code, display name, and track URL) extracted from a watch page and matched against the requested Language Code (D7, D20).
- **Rendered Output:** the unpersisted text produced by transforming a Raw Response into a requested web Format; not derived because rendering can fail on binary or unparseable content (D3, D14, D16, D17).
- **Transcript:** unpersisted formatted timestamped caption lines prefixed with a language header, extracted from a YouTube video via `yt-dlp` or direct caption parsing; not derived because extraction and XML parsing can fail (D3, D7, D21, D22).
- **Form Factor:** one of the three supported interfaces through which Fetch MCP runs: `cli`, `mcp-stdio`, or `mcp-http` (D1, D3, D32).
- **Windowed Excerpt** *(derived)*: the character substring of Rendered Output or Transcript selected by a Window (with zero max length meaning unlimited), computed from the rendered text and Window bounds (D9, D15).

### Verbs

- **fetch:** retrieve a public web resource for a Web Fetch Request, transform its Raw Response into Rendered Output for the requested Format, and return a Windowed Excerpt (D3, D16).
- **fetch transcript:** retrieve a YouTube video's captions for a Transcript Request (trying `yt-dlp` first, then direct extraction), build a Transcript, and return a Windowed Excerpt (D7, D20, D21).
- **parse operator limits:** parse and validate Operator Limits from OS Environment, failing explicitly on invalid values (D9, D25, D29).
- **resolve proxy policy:** determine the effective Proxy Policy for a Target URL from a CLI User's proxy override or Operator proxy environment settings, failing explicitly on malformed or unsupported Proxy URLs (D5, D24, D25).

## External Systems

Everything outside the system that it talks to, time included. Each is mocked in `src/integrations/<system>/`. When a
system computes a value for us, its rule for it is recorded here, as that system's, not as a D#.

| System | What we need from it | Source |
|---|---|---|
| Remote Origin Server | HTTP/HTTPS `GET` responses (status, headers, redirects, raw/compressed body) | D3, D9 |
| DNS Resolver | IPv4/IPv6 address lookup for hostnames prior to direct connections | D8 |
| Proxy Server | HTTP/HTTPS/SOCKS proxied request forwarding or `CONNECT` tunneling (and remote DNS resolution when proxied) | D5, D8 |
| YouTube | Video watch pages (`ytInitialPlayerResponse`) and timed-text caption XML (`srv1`) | D3, D7, D8 |
| `yt-dlp` CLI | Optional local subprocess for downloading YouTube `.srv1` subtitles | D7 |
| OS Environment | Operator configuration (`DEFAULT_LIMIT`, `MAX_RESPONSE_BYTES`, proxy env vars) | D5, D6, D9 |
| Clock | Request and subprocess timeouts (`30s`) | D9 |

## Functional Requirements

### Web Content Fetching
- An Agent or CLI User can `fetch` a public `http:` or `https:` Target URL and receive its Rendered Output as `html`, `markdown`, `readable`, `text`, or `json`, with single-attempt delivery, case-insensitive `User-Agent`/`Accept-Encoding` defaulting, case-insensitive last-value-wins deduplication of duplicate caller headers, and rejection of CR/LF, non-HTTP-token header names, and invalid header-value characters (D1, D3, D12, D16, D18).
- `fetch` follows up to 10 HTTP redirects, resolving relative `Location` headers against the current URL, validating every redirect hop against SSRF rules, stripping `Authorization`, `Cookie`, and `Proxy-Authorization` headers across origin boundaries, and treating redirect statuses without a `Location` header as non-2xx HTTP errors (D8, D9, D14, D17, I1, I4).
- `fetch` rejects clearly binary `Content-Type` responses with a typed error, skips decompression for non-2xx or 0-byte responses, decodes text-based responses as UTF-8, decompresses single-token `gzip`/`x-gzip`/`deflate`/`br` responses (failing explicitly on corrupted payloads), and passes unknown or multi-value `Content-Encoding` values through unchanged (D14, D17, I5).
- `fetch` returns a Windowed Excerpt (sliced text only) selected by `startIndex` (default `0`) and `maxLength` (default `DEFAULT_LIMIT` = `5000`; `0` = unlimited), returning `""` when `startIndex` is at or beyond the output length (D9, D14, D15).
- Non-2xx HTTP responses, invalid JSON payloads for `json` format, and pages unparseable by Readability for `readable` format fail explicitly with typed domain errors (D14, D16).

### YouTube Transcript Fetching
- An Agent or CLI User can `fetch transcript` for an allowlisted YouTube Target URL with an optional caption language code (default `"en"`, matching `/^[a-zA-Z0-9][a-zA-Z0-9-]*$/`) and Window bounds (D3, D7, D12, D20, I3).
- `fetch transcript` tries local `yt-dlp` first (with `--write-sub`, `--write-auto-sub`, `--` end-of-options sentinel, and `30s` timeout) when present on `PATH` and falls back to direct YouTube watch-page and caption-XML extraction if `yt-dlp` is unavailable or fails, without swallowing validation or SSRF errors and stripping sensitive headers across origin boundaries when fetching caption track URLs (D7, D9, D21, I3, I4).
- When a YouTube video has captions but none matching the requested language, `fetch transcript` fails explicitly with a typed error listing available language codes (D14, D20).
- `fetch transcript` extracts `ytInitialPlayerResponse` resiliently (scanning past non-JSON matches and skipping malformed individual track entries), parses `srv1`/`srv3` XML (decoding standard, decimal, case-insensitive hex, and double-encoded HTML entities), and returns a Windowed Excerpt of the Transcript, formatted as a language header followed by timestamped caption lines (D9, D15, D21, D22).

### Interfaces & Proxy Routing
- The MCP server (`mcp-fetch-server`, over `stdio` or Streamable HTTP via `--http [--host <addr>] [--port <n>]`, defaulting to `127.0.0.1:3000` on `/mcp`) exposes six tools aligned to Terminology: `fetch_html`, `fetch_markdown`, `fetch_readable`, `fetch_text`, `fetch_json`, and `fetch_transcript`, accepting custom request headers and never accepting a caller-supplied `proxy` parameter (D1, D6, D12, D32, D33, I6).
- `mcp-fetch-server` validates Operator `DEFAULT_LIMIT` and `MAX_RESPONSE_BYTES` at startup (writing a typed error to `stderr` and exiting `1` if invalid), serves Streamable HTTP statelessly with `404` on unknown or legacy `/sse` paths and `Host`/`Origin` DNS-rebinding guards, returns JSON-RPC `-32602` on unknown tool names or unrecognized `tools/list` cursors, and returns `CallToolResult` with `isError: true` on unexpected arguments (including smuggled `proxy`) and domain errors (D14, D25, D27, D28, D29, D32, I6).
- The local CLI (`mcp-fetch`) exposes six matching subcommands (`html`, `markdown`, `readable`, `text`, `json`, `transcript`) and supports `--header`, `--proxy`, `--max-length`, `--start-index`, and `--lang` (`--lang` is valid only on `transcript` and rejected on web subcommands) (D1, D6, D12).
- Operator proxy configuration (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, honoring `NO_PROXY`) and CLI `--proxy` overrides support HTTP, HTTPS, and SOCKS (`socks4`, `socks4a`, `socks5`, `socks5h`) proxies, re-evaluating Proxy Policy per redirect hop, redacting proxy credentials from all error/diagnostic output, and failing explicitly on invalid or blank proxy URLs or invalid `DEFAULT_LIMIT` / `MAX_RESPONSE_BYTES` env settings (D5, D6, D24, D25, D26, I7).
- Typed domain errors map to `isError: true` text results in MCP responses and `stderr` output with exit code `1` in the CLI (D14).

## Non-Functional Requirements

- **Security (SSRF & Isolation):** Every Target URL and redirect hop is restricted to `http:`/`https:` and blocked from `localhost`, `*.localhost`, and all IANA-reserved IPv4/IPv6 ranges (including IPv4-mapped IPv6 and multicast), failing closed on malformed IPs or DNS failures; direct connections pin validated DNS records to sockets while proxied connections delegate hostname DNS resolution to the proxy across both `fetch` and `fetch transcript`; Streamable HTTP enforces `Host` and `Origin` DNS-rebinding guards on `/mcp` (D5, D8, D26, D32, I1, I2, I3, I4, I6).
- **Resource Safety:** Raw Response bodies are capped at `MAX_RESPONSE_BYTES` (default `10 MB`) across both raw wire bytes and decompressed streams, and network requests and `yt-dlp` subprocesses time out after `30s` (D9, I5).
- **Runtime & Distribution:** Supports Node.js `>= 22` LTS and Bun, uses Bun (`bun test`, `bun build`, committed `bun.lock`) with `tsc --noEmit`, Biome linting, and a Bun-runnable DD harness + `scenarios/` runner, and publishes a static landing page from `site/` to GitHub Pages at `fetch.zach.dev` without adding runtime dependencies or assets to the npm package (D11, D13, D36).
- **Protocol Conformance:** Conforms to the latest MCP specification supported by `@modelcontextprotocol/sdk` (`2025-11-25`), advertising only implemented capabilities, rejecting unrecognized `tools/list` cursors with `-32602`, enforcing cross-vendor Anthropic/Gemini/OpenAI tool schema and read-only annotation rules, and keeping `stdio` `stdout` strictly valid JSON-RPC (D13, D27, D33).
- **Verification:** Replays curated wire-level cassettes offline across `cli`, `mcp-stdio`, and `mcp-http` with byte-for-byte parity while keeping `I1`–`I7` intact, and supports separate on-demand live-internet verification that never overwrites valid cassettes on failure (D34, I7).
- **Privacy & Statelessness:** No fetched content, credentials, or request history is persisted across calls (D3).

## Invariants

Statements that must always be true, however the system is used, in whatever order things happen, and whatever data
the outside world sends.

**Status:** *Decided* invariants follow from a decision or requirement (the source column), or were confirmed
directly. *Proposed* ones were inferred while building and need confirming. *Placeholder* ones describe a stand-in
for an undecided rule and will change with it.

| # | Invariant | Source | Status |
|---|---|---|---|
| I1 | Every Target URL (initial request and every redirect hop) uses `http:` or `https:` and never targets `localhost`, `*.localhost`, or any IANA-reserved IPv4/IPv6 literal (including IPv4-mapped IPv6 and multicast); malformed IP inputs fail closed. | D8 | Decided |
| I2 | On direct (non-proxied) connections, every DNS record resolved for a hostname must be a public IP and validated addresses are pinned directly to the socket; DNS errors or empty answers fail closed. | D8 | Decided |
| I3 | `fetch transcript` accepts only allowlisted YouTube hosts (`youtube.com`, `www.youtube.com`, `m.youtube.com`, `music.youtube.com`, `youtu.be`), and input/SSRF validation failures (including invalid language codes) are never swallowed into fallback. | D7, D8 | Decided |
| I4 | Sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) are never forwarded across an origin boundary during HTTP redirects or from a YouTube watch page to a cross-origin caption track URL in direct transcript extraction. | D7, D9 | Decided |
| I5 | No Raw Response may exceed `MAX_RESPONSE_BYTES` in either raw wire bytes or decompressed bytes. | D9 | Decided |
| I6 | An Agent calling an MCP tool can never supply or override proxy routing. | D6 | Decided |
| I7 | Proxy URL credentials (username and password, in both valid and malformed proxy strings — including passwords containing `@`, `/`, `?`, `#`, or `%`) are always redacted before appearing in error messages, CLI `stderr`, MCP tool results, harness output, or persisted cassettes. | Interfaces & Proxy Routing | Decided |

## Not Yet in Scope

- Headless browser / JavaScript-rendered SPA execution (D3).
- Non-GET HTTP methods (POST, PUT, DELETE, etc.) and persistent cookie jars or sessions (D3).
- Multi-tenant authentication and per-user access scoping (D3; see GitHub issue #47).
- Persistent caching or local storage of fetched pages (D3).
- Legacy HTTP+SSE MCP transport (replaced by Streamable HTTP per MCP `2025-11-25`, D3, D32).

## Decision Log

### D1. Shared domain core across CLI and MCP interfaces

- **Decided (2026-11-25):** Fetch MCP exposes an MCP server (`mcp-fetch-server`, over `stdio` and Streamable HTTP per D32) and a local CLI (`mcp-fetch`), all delegating to one shared pure domain core so validation, SSRF, rendering, and proxy rules never diverge across Form Factors.

### D3. Core scope and explicit non-goals

- **Decided (2026-11-27):** Fetch MCP is a lightweight, SSRF-hardened web fetcher retrieving public HTTP(S) content and YouTube video transcripts in agent-ready text formats over three Form Factors (`cli`, `mcp-stdio`, and `mcp-http` per D32). Headless browser rendering, non-GET HTTP methods and cookie jars, multi-tenant auth, persistent response caching, and legacy HTTP+SSE MCP transport remain out of scope.

### D5. Supported proxy protocols and SOCKS DNS delegation

- **Decided (2026-11-26):** Operator proxies (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, honoring `NO_PROXY`) and CLI `--proxy` overrides support `http:`, `https:`, `socks4:`, `socks4a:`, `socks5:`, and `socks5h:`. All supported SOCKS schemes delegate hostname DNS resolution to the proxy per D8 (using SOCKS4a domain extension for `socks4:` hostnames and remote domain-name addressing for `socks5:`/`socks5h:`) rather than resolving hostnames locally.

### D6. Interface parameter parity and proxy trust boundary

- **Decided (2026-11-25):** MCP tools never accept a caller-supplied `proxy` parameter because an **Agent** is untrusted with host network routing; proxy routing for MCP comes exclusively from **Operator** environment variables (I6). Both MCP tools and the CLI (`--header`) accept custom request headers, while only the CLI accepts `--proxy` because the **CLI User** is the local operator.

### D7. YouTube transcript retrieval strategy

- **Decided (2026-11-27):** `fetch transcript` invokes local `yt-dlp` first when available on `PATH`, falling back to direct YouTube watch-page and caption-XML extraction if `yt-dlp` is unavailable or fails, while never swallowing input validation or SSRF errors into fallback (I3). In direct extraction, caption track URLs go through full SSRF/DNS validation without restricting track hosts to the watch-page allowlist, and sensitive headers are stripped cross-origin (I4).

### D8. SSRF protection and proxy DNS delegation

- **Decided (2026-11-25):** Every Target URL and redirect hop is validated locally to allow only `http:`/`https:` and block `localhost`/`*.localhost` and all IANA-reserved IPv4/IPv6 ranges (including IPv4-mapped IPv6 and multicast), failing closed on malformed IPs (I1). Direct connections resolve, validate, and pin all DNS records to the socket to prevent DNS rebinding (I2); when a proxy is active, URL and IP-literal validation still runs locally while hostname DNS resolution is delegated to the proxy across both `fetch` and `fetch transcript`.

### D9. Response limits, timeouts, redirects, and cross-origin header stripping

- **Decided (2026-11-25):** Default Windowed Excerpt length is `5000` characters (`DEFAULT_LIMIT`, with `0` meaning unlimited), max Raw Response body size is `10 MB` (`MAX_RESPONSE_BYTES`, enforced on both raw wire and decompressed streams per I5), request and subprocess timeout is `30s`, maximum redirect hops is `10` (resolving relative `Location` headers against the current URL), and sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) are stripped on any cross-origin redirect (I4).

### D11. Bun toolchain with typecheck, Biome lint, and DD harness

- **Decided (2026-11-25):** Use Bun (`bun test`, `bun build`, committed `bun.lock`) as the build and test toolchain alongside `tsc --noEmit` typechecking, Biome linting, and a Bun-runnable DD harness and `scenarios/` runner.

### D12. MCP tool and CLI subcommand names

- **Decided (2026-11-27):** Align MCP tool names and CLI subcommands directly to Terminology: six MCP tools (`fetch_html`, `fetch_markdown`, `fetch_readable`, `fetch_text`, `fetch_json`, `fetch_transcript`) and six matching CLI subcommands (`html`, `markdown`, `readable`, `text`, `json`, `transcript`). In the CLI, `--lang` is accepted only on `transcript` and rejected with an explicit validation error on web subcommands.

### D13. Runtime floor and MCP conformance target

- **Decided (2026-11-27):** Support Node.js `>= 22` LTS and Bun (Node.js 20 reached EOL on 2026-04-30), and conform to the latest MCP specification supported by `@modelcontextprotocol/sdk` (`2025-11-25`, deferring `2026-07-28` `server/discover` until SDK support lands).

### D14. Explicit failure semantics and typed domain errors

- **Decided (2026-11-25):** Non-2xx HTTP responses, invalid JSON in `json` format, unparseable Readability documents in `readable` format, and SSRF, limit, or timeout violations all return typed domain errors (`Result`), mapped to `isError: true` in MCP responses and `stderr` with exit code `1` in the CLI. A `startIndex` at or beyond output length returns an empty Windowed Excerpt (`""`).

### D15. Windowed Excerpt returns sliced text only

- **Decided (2026-11-25):** **Windowed Excerpt** returns only the sliced character substring with no appended truncation footer or inline metadata, keeping machine-parseable formats (such as JSON and HTML) unmodified.

### D16. Web Format rendering rules

- **Decided (2026-11-25):** Rendering rules for web formats are: `html` returns unmodified response text; `json` parses and compactly re-serializes JSON (failing on invalid JSON); `text` strips `<script>` and `<style>` elements, extracts body text, and collapses/trims whitespace; `markdown` strips `<script>` and `<style>` elements before Markdown conversion; `readable` extracts the main article with Mozilla Readability, converts it to Markdown, and prepends `# <title>\n\n` when a non-empty title is present (failing if Readability returns no article).

### D17. Binary Content-Type guard and HTTP response decoding

- **Decided (2026-11-27):** `fetch` rejects clearly binary `Content-Type` responses (`image/*` excluding `image/svg+xml`, `audio/*`, `video/*`, `application/octet-stream`, `application/pdf`, `application/zip`, `font/*`) with a typed error, while decoding text-based, `image/svg+xml`, or missing `Content-Type` responses as UTF-8. Redirect statuses (`301`, `302`, `303`, `307`, `308`) without a non-blank `Location` header are treated as non-2xx HTTP errors, and non-2xx or 0-byte bodies skip decompression (raw byte caps still apply per I5). Single-token `gzip`, `x-gzip`, `deflate`, and `br` responses are decompressed under `MAX_RESPONSE_BYTES` (failing explicitly on corrupted payloads per D14), whereas unknown or comma-separated multi-value `Content-Encoding` headers pass through unchanged.

### D18. Single-attempt delivery and request header hygiene

- **Decided (2026-11-27):** `fetch` is strictly single-attempt and never auto-retries 5xx, connection, or timeout errors. Default `User-Agent` and `Accept-Encoding` (`gzip, deflate, br`) headers apply only when not supplied by the caller (case-insensitively), and duplicate caller headers differing only in case deduplicate with last value wins. Custom headers reject CR/LF characters, non-RFC-9110 HTTP token names, and invalid header-value characters (control bytes other than HTAB, `0x7f`, or non-Latin-1 code points) with a typed validation error.

### D20. Missing caption language fails explicitly with available languages

- **Decided (2026-11-26):** Requested caption `lang` defaults to `"en"` and must match `/^[a-zA-Z0-9][a-zA-Z0-9-]*$/`. Caption Track selection matches case-insensitively by exact code first, then by regional prefix (e.g., `en` → `en-US`). When a YouTube video has caption tracks but none matches, `fetch transcript` returns a typed error listing available language codes rather than silently falling back to another language.

### D21. YouTube auto-generated subtitles, resilient extraction, and HTML entity decoding

- **Decided (2026-11-27):** When invoking `yt-dlp`, `fetch transcript` enables both manual and auto-generated subtitles (`--write-sub` and `--write-auto-sub`) with the `--` end-of-options sentinel and `30s` timeout so auto-generated captions work consistently with direct extraction. Direct extraction scans subsequent `ytInitialPlayerResponse` JSON candidates when an earlier match is invalid JSON and skips individual malformed caption track entries rather than failing the whole list. Caption XML entity decoding handles standard named entities, decimal and case-insensitive hex numeric entities, and YouTube's double-encoded entities.

### D22. Empty or unrecognized caption XML fails explicitly

- **Decided (2026-11-26):** When fetched caption XML parses to zero non-empty caption lines (empty or unrecognized XML format), `fetch transcript` fails explicitly with a typed parse error rather than returning a header-only transcript.

### D24. Proxy Policy precedence, `NO_PROXY`, bare `host:port`, and per-hop evaluation

- **Decided (2026-11-30):** Effective **Proxy Policy** is resolved per Target URL and re-evaluated on every HTTP redirect hop: explicit CLI `--proxy` always takes precedence and bypasses `NO_PROXY`; otherwise Operator env vars apply while honoring `NO_PROXY`/`no_proxy` (`*`, exact host, `.domain`/`*.domain` matching both subdomains and apex, optional `:port`, and canonical `[ipv6]:port`; non-empty `NO_PROXY` takes precedence over `no_proxy`). For `https:` targets, precedence is `HTTPS_PROXY` → `https_proxy` → `HTTP_PROXY` → `http_proxy` → `ALL_PROXY` → `all_proxy`; for `http:` targets, `HTTP_PROXY` → `http_proxy` → `ALL_PROXY` → `all_proxy`. Bare scheme-less proxy values require an explicit `:<port>` (`host:port` or `[ipv6]:port`) to normalize to `http://<host:port>`; bare hostnames without `:port` fail as malformed per D25.

### D25. Fail explicitly on invalid Operator limits and invalid proxy URLs

- **Decided (2026-11-27):** Non-empty invalid `DEFAULT_LIMIT` (must be a non-negative integer; `0` = unlimited) or `MAX_RESPONSE_BYTES` (must be a positive integer) env values fail explicitly with a typed configuration error rather than falling back to defaults. Malformed, unsupported, bare scheme-less without `:<port>`, or explicitly empty/whitespace-only CLI `--proxy` values likewise fail explicitly and never silently fall back to Operator env or a direct connection.

### D26. Proxy routing for `fetch transcript`

- **Decided (2026-11-26):** When an effective **Proxy Policy** routes a YouTube Target URL through a proxy, `fetch transcript` still validates URL syntax, scheme, and the YouTube host allowlist locally (I1, I3), skips local DNS lookup per D8, passes the effective proxy URL to `yt-dlp` via `--proxy` (D21) and to direct fallback fetches, and re-evaluates **Proxy Policy** (`NO_PROXY`) across watch-page redirects and caption track URLs.

### D27. MCP `2025-11-25` capabilities, `-32602` invalid cursor, and `2026-07-28` deferral

- **Decided (2026-11-27):** `mcp-fetch-server` advertises only implemented capabilities (`tools: {}`, never `resources` or `prompts`) and rejects any unrecognized `cursor` string on `tools/list` with JSON-RPC `-32602` (`InvalidParams`), while malformed non-spec JSON-RPC `params` types retain the SDK's default `-32603` schema rejection. Adoption of MCP `2026-07-28` `server/discover` remains deferred until `@modelcontextprotocol/sdk` supports it (D13).

### D28. MCP `tools/call` error surface and strict unknown-key rejection

- **Decided (2026-11-27):** Unknown tool names on `tools/call` return JSON-RPC `-32602` (`InvalidParams`). Tool argument validation errors (including any unexpected or undocumented property such as a smuggled `proxy` key) and domain/transport/proxy errors return `CallToolResult` with `isError: true` and the typed error message so the Agent can self-correct without touching the network (D14, D33, I6), while malformed non-object JSON-RPC `arguments` retain the SDK's default `-32603` rejection.

### D29. Fail-fast Operator limits at MCP server startup

- **Decided (2026-11-26):** `mcp-fetch-server` runs **parse operator limits** (D25) at startup, writing the typed error to `stderr` and exiting `1` before advertising `tools/list` or binding an HTTP socket if `DEFAULT_LIMIT` or `MAX_RESPONSE_BYTES` is invalid.

### D32. Streamable HTTP MCP transport form factor

- **Decided (2026-11-27):** In addition to MCP `stdio` and the local CLI (D1), `mcp-fetch-server` supports MCP `2025-11-25` Streamable HTTP via `--http [--host <addr>] [--port <n>]` (defaulting to `127.0.0.1:3000` on `/mcp`; `--host` and `--port` (`1..65535`) require `--http`; stateless per-request handling; `404` on unknown or legacy `/sse` paths). Every `/mcp` request validates `Host` and `Origin` headers to prevent DNS rebinding (requiring loopback `Host` on the bound port and loopback `http:`/`https:` `Origin` when bound to loopback, or matching the bound host otherwise), sharing the exact same domain core and Operator trust boundary (D29, I6).

### D33. Cross-vendor MCP schema compatibility and `2025-11-25` tool annotations

- **Decided (2026-11-27):** All six MCP tool schemas (D12) conform to Anthropic (Claude), Google (Gemini), and OpenAI MCP server requirements: `snake_case` tool names, root `additionalProperties: false` (paired with strict runtime validation per D28), typed string-map `headers`, flat portable JSON Schema without `oneOf`/`anyOf`/`allOf` or non-portable `format` keywords, MCP `2025-11-25` read-only/non-destructive/idempotent/open-world tool annotations, clean `stdio` `stdout` JSON-RPC hygiene, and stock `@modelcontextprotocol/sdk` `Client` interop over built binaries.

### D34. On-demand record-and-replay real-internet verification

- **Decided (2026-11-27):** Verification captures secret-redacted wire-level cassettes (I7) across four curated categories of live samples (HTML article/Readability & Markdown/docs, public JSON & compressed/redirected/non-ASCII UTF-8, real refusal cases like 404/binary/SSRF, and live public YouTube transcripts) and replays them offline against unmodified built binaries via a local HTTPS `CONNECT` replay proxy preserving `I1`–`I7` across `cli`, `mcp-stdio`, and `mcp-http`. Offline replay enforces exact byte-for-byte parity across all three **Form Factors** with every sample strictly required, whereas separate on-demand live verification (outside default `bun test`/PR CI) checks resilient output checks and success/refusal consistency, never overwrites an existing valid cassette on failure, and emits a verification report (JSON + human summary, exiting `1` on any failure). In live mode, optional samples are classified as `skipped_env` (exit `0`) only when fetching itself fails due to environment or rate-limiting; if fetching succeeds and an output check fails, the cell marks `fail` and exits `1`.

### D36. Static landing page on GitHub Pages (`fetch.zach.dev`)

- **Decided (2026-11-28):** Fetch MCP includes a static package landing page and `llms.txt` docset authored in `site/` (keeping `docs/journeys/` reserved for DD artifacts) and deployed automatically to GitHub Pages at `fetch.zach.dev` via GitHub Actions. It is strictly static documentation and adds no runtime endpoints, assets, or dependencies to the published `mcp-fetch-server` npm package (D3).

## Undecided Questions

*(None — all open questions have been resolved.)*

### Resolved questions

Pointers only, so an old reference to a U# still leads somewhere. The decision says what was decided.

| # | Resolved by |
|---|---|
