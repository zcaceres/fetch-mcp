# Fetch Web Content: Plan

How the journey is built, slice by slice. What it must do is in its [acceptance criteria](acceptance-criteria.md);
decisions (D#) and questions (U#) are in [`REQUIREMENTS.md`](../../../REQUIREMENTS.md).

## Sources

The designs, flows, tickets and documents behind this journey, from its design session.

- [`REQUIREMENTS.md`](../../../REQUIREMENTS.md): system terminology, D1–D18, I1–I6.
- [src/fetching/](../../../src/fetching/), [src/integrations/origin/](../../../src/integrations/origin/), [src/integrations/dns/](../../../src/integrations/dns/), [src/cli.ts](../../../src/cli.ts): Functional DDD web-fetching implementation and real CLI wiring.

## Shape

An **Agent** or **CLI User** submits a **Fetch Request** naming a **Target URL**, a web **Format** (`html`, `markdown`,
`readable`, `text`, or `json`), optional custom headers, and optional Window bounds (`startIndex`, `maxLength`). The
domain core parses and validates the request (blocking disallowed schemes, local/reserved hosts, and CR/LF headers),
resolves and validates public DNS records on direct connections, retrieves a single-attempt **Raw Response** through
the origin port (following up to 10 validated redirects, stripping sensitive headers across origins, decompressing
supported encodings, and enforcing byte caps and timeouts), transforms the response into **Rendered Output** (rejecting
binary Content-Types and non-2xx statuses), and computes a **Windowed Excerpt** (sliced text only) to return to the
actor.

## Contexts, verbs and queries

Where this journey lives in the code. Each noun is a type in the context's `nouns.ts`. Each verb is a function in its
`verbs.ts`, and each derived noun a function in its `queries.ts`, each with a harness command of the same name.

| Context | Nouns | Verbs | Queries | Harness commands |
|---|---|---|---|---|
| `src/fetching/` | `TargetUrl`, `WebFormat`, `Window`, `FetchRequest`, `WireResponse`, `RawResponse`, `RenderedOutput`, `WindowedExcerpt`, `FetchError` | `prepareFetch`, `validateResolvedIps`, `validateRedirectHop`, `validateWireResponseSize`, `decodeResponseBody`, `evaluateResponse` | `normalizeHostname`, `isIpLiteral`, `isReservedIp`, `isBinaryContentType`, `stripCrossOriginHeaders`, `windowedExcerpt` | `fetch <format> <url> [--start-index N] [--max-length N] [--header K:V]` |

## External systems

Every system outside ours is mocked in `src/integrations/<system>/`; world commands make it do what the journey needs.

| System | What we need from it | World commands |
|---|---|---|
| origin (`src/integrations/origin/`) | HTTP(S) `GET` responses (status, headers, redirects, compressed/oversized/corrupted bodies, network errors, `30s` timeouts) | `origin serve`, `origin header`, `origin compress`, `origin repeat`, `origin corrupt`, `origin redirect`, `origin fail`, `origin timeout`, `origin last-headers`, `origin last-pinned`, `origin attempts` |
| dns (`src/integrations/dns/`) | Hostname-to-IP resolution for direct connections | `dns set <host> <ip...>`, `dns empty <host>`, `dns fail <host> <reason...>` |

## Slices

*(All planned slices for `fetch-web-content` are complete; no open slices queued. See [runbook.md](runbook.md) and `scenarios/fetch-web-content/` for verification coverage.)*

## Deferred

- Non-UTF-8 charset transcoding (e.g. `ISO-8859-1`, `Shift_JIS` via `Content-Type` charset parameter): out of scope for this journey; responses are decoded as UTF-8 (D17).
- Content-Type negotiation / automatic Format inference: actors explicitly select Format (D4, D12).
- Custom Markdown/Turndown options (e.g. LaTeX preservation, link style flags): deferred until user demand warrants additional request options.
- Proxy routing (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`, SOCKS, `--proxy`) and Operator env limit configuration (`DEFAULT_LIMIT`, `MAX_RESPONSE_BYTES`): owned by the `proxy-and-limits` journey.
- MCP stdio tool schemas and server dispatch (`fetch_html`, `fetch_text`, etc.): owned by the `mcp-interface` journey.
