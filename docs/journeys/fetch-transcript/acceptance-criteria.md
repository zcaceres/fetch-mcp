# Fetch Transcript: Acceptance Criteria

An **Agent** or **CLI User** submits a **Transcript Request** for a YouTube video **Target URL** with an optional
**Language Code** (`lang`, default `"en"`), optional custom headers, and optional **Window**, and receives a
**Windowed Excerpt** of the **Transcript** or a typed domain error. Built slice by slice, starting in the harness and
wiring into real `yt-dlp` and the CLI ([plan](plan.md)).

Rules that hold whichever journey is involved, and the decisions (D#), questions (U#) and invariants (I#) cited here,
are in [`REQUIREMENTS.md`](../../../REQUIREMENTS.md). These criteria say what **Agent** and **CLI User** can do and
see; they cite rules rather than restate them.

Each criterion is one or more Gherkin scenarios tagged with its id (`@FT-1`) and the decisions, questions and
invariants it cites. Scenarios that share an id make up one criterion.

## Steps

1. **Submit Transcript Request.** Actor supplies a YouTube Target URL, optional Language Code, optional custom headers, and optional Window.
2. **Validate YouTube Target URL & Language Code.** System enforces YouTube host allowlisting, SSRF rules, and safe Language Code validation before any subprocess or network call.
3. **Retrieve Caption XML.** System tries local `yt-dlp` first when available on `PATH`, falling back to direct YouTube watch-page and caption-track XML extraction without swallowing validation or SSRF errors.
4. **Parse & Format Transcript.** System parses `srv1`/`srv3` XML, decodes HTML entities, and formats the Transcript with its language header and timestamps.
5. **Slice Windowed Excerpt.** System slices the Transcript into a Windowed Excerpt and delivers it (or a typed error) to the actor.

## 1. Submit Transcript Request

```gherkin
@FT-1 @D14 @D18 @I3
Scenario: Malformed Target URL, invalid Window bounds, invalid Language Code, or CR/LF headers are refused before any I/O
  Given an Agent or CLI User submits a Transcript Request with a malformed URL, negative startIndex/maxLength, invalid Language Code, or CR/LF header
  When they fetch transcript
  Then the request is refused with a typed validation error before invoking yt-dlp or making any network call
```

## 2. Validate YouTube Target URL & Language Code

```gherkin
@FT-2 @D8 @I1 @I3
Scenario: Non-YouTube hosts and disallowed schemes are blocked before connecting
  Given an Agent or CLI User submits a Transcript Request for "https://example.com/video" or "file:///tmp/video"
  When they fetch transcript
  Then the request is refused as a blocked Target URL without falling back

@FT-2 @D8 @I2 @I3
Scenario: Allowlisted YouTube hosts are accepted and validated against DNS SSRF rules
  Given an Agent or CLI User submits a Transcript Request for an allowlisted YouTube host
  When DNS resolves to a reserved IP or fails
  Then the request is refused as a blocked Target URL before connecting
```

## 3. Retrieve Caption XML

```gherkin
@FT-3 @D7 @D9 @D21 @I3
Scenario: Available yt-dlp subprocess is used first with manual and auto-generated subtitles enabled
  Given yt-dlp is available on PATH and produces an srv1 subtitle file for the requested video and lang
  When the actor runs fetch transcript
  Then yt-dlp is invoked with manual and auto-generated subtitle flags and the `--` end-of-options sentinel within the subprocess timeout
  And the actor receives the formatted Transcript without scraping the watch page

@FT-4 @D7 @D14 @I3
Scenario: Unavailable or failing yt-dlp falls back cleanly to direct extraction without swallowing validation errors
  Given yt-dlp is unavailable on PATH, exits with an error, or produces no subtitle file
  When the actor runs fetch transcript for a valid YouTube Target URL
  Then the system falls back to direct watch-page and caption-XML extraction
  And input validation or SSRF errors are never swallowed into fallback

@FT-5 @D7 @D8 @D9 @D14 @I1 @I2 @I4 @I5
Scenario: Direct extraction fetches watch page and caption track under full SSRF, cross-origin header stripping, and byte-cap guards
  Given yt-dlp is unavailable and YouTube serves a watch page containing ytInitialPlayerResponse and a public Caption Track URL
  When the actor runs fetch transcript
  Then both the watch page and Caption Track URL (with fmt=srv1 appended if missing) are fetched through full SSRF, DNS pinning, cross-origin sensitive header stripping, and MAX_RESPONSE_BYTES enforcement

@FT-5 @D14
Scenario: Missing ytInitialPlayerResponse or missing caption tracks fails explicitly
  Given the watch page omits ytInitialPlayerResponse or lists zero Caption Tracks
  When the actor runs fetch transcript via direct extraction
  Then the actor receives a typed error

@FT-6 @D20
Scenario: Caption Track selection prefers exact case-insensitive match then regional prefix
  Given a video has Caption Tracks "en-US" and "de"
  When the actor runs fetch transcript with lang "en"
  Then the "en-US" Caption Track is selected via regional prefix match

@FT-6 @D14 @D20
Scenario: Missing requested caption language fails explicitly listing available language codes
  Given a video has Caption Tracks "en-US" and "de"
  When the actor runs fetch transcript with lang "fr"
  Then the actor receives a typed error listing available language codes "en-US, de"
```

## 4. Parse & Format Transcript

```gherkin
@FT-7 @D21
Scenario: srv1 and srv3 XML captions are parsed with timestamps, inline tags stripped, and entities decoded
  Given caption XML in srv1 (<text start>) or srv3 (<p t>) format containing inline tags, blank lines, named entities, numeric entities, and double-encoded entities
  When the Transcript is formatted
  Then the Transcript starts with "[Transcript language: <code> — <name>]\n\n" followed by "[m:ss] <text>" lines with tags stripped, blank captions skipped, and entities decoded

@FT-8 @D14 @D22
Scenario: Empty or unrecognized caption XML fails explicitly
  Given fetched caption XML produces zero non-empty caption lines
  When the Transcript is formatted
  Then the actor receives a typed parse error
```

## 5. Slice Windowed Excerpt

```gherkin
@FT-9 @D9 @D15
Scenario: Transcript is sliced into a Windowed Excerpt with sliced text only
  Given a formatted Transcript
  When the actor runs fetch transcript with startIndex and maxLength (or maxLength 0 for unlimited)
  Then the actor receives the exact sliced text with no appended footer

@FT-9 @D14 @D15
Scenario: Transcript Windowed Excerpt is empty when startIndex is at or beyond length
  Given a formatted Transcript
  When the actor runs fetch transcript with startIndex at or beyond the Transcript length
  Then the actor receives an empty Windowed Excerpt ""

@FT-10 @D1 @D6 @D12
Scenario: CLI User fetches a YouTube transcript via mcp-fetch transcript
  Given a valid YouTube Target URL
  When the CLI User runs `mcp-fetch transcript <url> --lang en --start-index 0 --max-length 200`
  Then the Windowed Excerpt is written to stdout and the process exits with code 0

@FT-10 @D12 @D14
Scenario: CLI User receives typed transcript errors on stderr
  Given an invalid or failing Transcript Request
  When the CLI User runs `mcp-fetch transcript <url>`
  Then the typed error message is written to stderr and the process exits with code 1
```
