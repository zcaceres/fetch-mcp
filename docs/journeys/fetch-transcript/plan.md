# Fetch Transcript: Plan

How the journey is built, slice by slice. What it must do is in its [acceptance criteria](acceptance-criteria.md);
decisions (D#) and questions (U#) are in [`REQUIREMENTS.md`](../../../REQUIREMENTS.md).

## Sources

The designs, flows, tickets and documents behind this journey, from its design session.

- [`REQUIREMENTS.md`](../../../REQUIREMENTS.md): system terminology, D3, D4, D7–D9, D12, D14, D15, D18–D22, I1–I3, I5.
- [src/transcript/](../../../src/transcript/), [src/integrations/ytdlp/](../../../src/integrations/ytdlp/), [src/transcript/fixtures.test.ts](../../../src/transcript/fixtures.test.ts): Functional DDD transcript implementation, real `yt-dlp` client, and real caption XML fixtures.
- GitHub PR `#48`: `yt-dlp` `--` end-of-options sentinel defense-in-depth context.

## Shape

An **Agent** or **CLI User** submits a **Fetch Request** for a YouTube video **Target URL** with an optional caption
language code (`lang`, default `"en"`), optional custom headers, and optional **Window** bounds. The `src/transcript/`
context validates the URL scheme, YouTube host allowlist (`I3`), safe `lang` pattern, Window bounds, and header
hygiene before any I/O. It invokes `yt-dlp` first when available (`--write-sub`, `--write-auto-sub`, `--sub-format srv1`,
`--skip-download`, `--`, `30s` timeout); if `yt-dlp` is unavailable or fails, it falls back to direct extraction by
fetching the watch page HTML and selected caption track XML through a `FetchPagePort` (wired by callers to
`src/fetching/execute.ts` so full SSRF, DNS pinning, and `MAX_RESPONSE_BYTES` rules hold without contexts importing
each other). Caption tracks match `lang` case-insensitively by exact code then regional prefix, failing explicitly
with available codes if absent (`D20`). `srv1`/`srv3` XML is parsed with entity decoding (`D21`), failing on empty
XML (`D22`), formatted into a **Transcript**, and sliced into a **Windowed Excerpt** (`D15`).

## Contexts, verbs and queries

Where this journey lives in the code. Contexts never import each other; callers (harness, CLI, MCP server) link
`src/transcript/` to `src/fetching/` via `FetchPagePort`.

| Context | Nouns | Verbs | Queries | Harness commands |
|---|---|---|---|---|
| `src/transcript/` | `TargetUrl`, `LanguageCode`, `Window`, `CaptionTrack`, `FetchRequest`, `Transcript`, `WindowedExcerpt`, `TranscriptError` | `prepareFetchTranscript`, `extractCaptionTracks`, `selectCaptionTrack`, `buildTranscript` | `isAllowedYouTubeHost`, `decodeHtmlEntities`, `parseCaptionXml`, `buildYtDlpArgs`, `stripCrossOriginHeaders`, `windowedExcerpt` | `fetch-transcript <url> [--lang <code>] [--start-index N] [--max-length N] [--header K:V]` |

## External systems

Every system outside ours is mocked in `src/integrations/<system>/`; world commands make it do what the journey needs.

| System | What we need from it | World commands |
|---|---|---|
| ytdlp (`src/integrations/ytdlp/`) | Optional local `yt-dlp` subprocess (`isAvailable`, `downloadSubtitles`) | `ytdlp available <true\|false>`, `ytdlp serve <url> <lang> <xml...>`, `ytdlp empty <url>`, `ytdlp fail <url> <reason...>`, `ytdlp timeout <url>`, `ytdlp last-args` |
| origin (`src/integrations/origin/`) | YouTube watch page HTML and caption track XML (via `FetchPagePort` → `executeFetch`) | Reuses `origin serve`, `origin header`, `origin fail`, etc. from `fetch-web-content` |
| dns (`src/integrations/dns/`) | Hostname resolution for YouTube hosts in direct extraction | Reuses `dns set`, `dns empty`, `dns fail` from `fetch-web-content` |

## Slices

*(All planned slices for `fetch-transcript` are complete; no open slices queued. See [runbook.md](runbook.md) and `scenarios/fetch-transcript/` for verification coverage.)*

## Deferred

- Auto-translated captions via YouTube `tlang` parameter: out of scope for now.
- Alternative transcript output formats (plain text without timestamps, SRT/VTT): Transcript always uses `[Transcript language: ...]` + `[m:ss] ...`.
- Non-YouTube video platforms (Vimeo, Twitch, etc.): allowlisted YouTube hosts only (`I3`).
- Proxy routing for `yt-dlp` and direct YouTube fetches: owned by the `proxy-and-limits` journey.
- MCP `fetch_transcript` tool schema and server dispatch: owned by the `mcp-interface` journey.
