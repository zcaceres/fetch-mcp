# Fetch Web Content: Acceptance Criteria

An **Agent** or **CLI User** submits a **Web Fetch Request** for a public HTTP(S) **Target URL** in a web **Format**
(`html`, `markdown`, `readable`, `text`, or `json`) and receives a **Windowed Excerpt** or a typed domain error.
Built slice by slice, starting in the harness and wiring into the real HTTP transport and CLI ([plan](plan.md)).

Rules that hold whichever journey is involved, and the decisions (D#), questions (U#) and invariants (I#) cited here,
are in [`REQUIREMENTS.md`](../../../REQUIREMENTS.md). These criteria say what **Agent** and **CLI User** can do and
see; they cite rules rather than restate them.

Each criterion is one or more Gherkin scenarios tagged with its id (`@FW-1`) and the decisions, questions and
invariants it cites. Scenarios that share an id make up one criterion.

## Steps

1. **Submit Web Fetch Request.** Actor submits a Web Fetch Request with a Target URL, Format, optional custom headers, and optional Window bounds.
2. **Validate Target URL & Resolve Host.** System enforces SSRF rules on the Target URL and resolves and pins public DNS records on direct connections.
3. **Retrieve Raw Response.** System performs a single-attempt HTTP(S) `GET`, following validated redirects, decompressing supported encodings, enforcing byte and timeout limits, and checking status and Content-Type.
4. **Render Format.** System transforms the Raw Response into Rendered Output for the requested Format.
5. **Slice Windowed Excerpt.** System slices Rendered Output into a Windowed Excerpt and delivers it (or a typed error) to the actor.

## 1. Submit Web Fetch Request

```gherkin
@FW-1 @D14
Scenario: Malformed Target URL is rejected before any network call
  Given an Agent or CLI User submits a Web Fetch Request with Target URL "not-a-url" and Format "html"
  When they fetch
  Then the Web Fetch Request is refused with a typed validation error

@FW-1 @D14
Scenario: Invalid Window bounds or unsupported Format are rejected before any network call
  Given an Agent or CLI User submits a Web Fetch Request with a negative startIndex or negative maxLength or unknown Format
  When they fetch
  Then the Web Fetch Request is refused with a typed validation error

@FW-2 @D18
Scenario: Default User-Agent and Accept-Encoding are applied only when caller does not supply them
  Given a public Remote Origin Server records incoming request headers for "https://example.com/"
  When the actor runs fetch for "https://example.com/" in Format "html" with custom header "user-agent: CustomBot/1.0"
  Then the origin receives "CustomBot/1.0" without a duplicate default User-Agent header
  And the origin receives the default Accept-Encoding header

@FW-2 @D14 @D18
Scenario: Custom headers with CR/LF, invalid HTTP token names, or invalid value characters are rejected
  Given an Agent or CLI User submits a Web Fetch Request with a header containing CR/LF, a non-token name, or invalid value characters
  When they fetch
  Then the Web Fetch Request is refused with a typed validation error before connecting
```

## 2. Validate Target URL & Resolve Host

```gherkin
@FW-3 @D8 @I1
Scenario: Disallowed URL schemes are blocked before connecting
  Given an Agent or CLI User submits a Web Fetch Request for "file:///etc/passwd" or "ftp://example.com/data"
  When they fetch
  Then the Web Fetch Request is refused as a blocked Target URL

@FW-3 @D8 @I1
Scenario: Localhost and IANA-reserved IPv4/IPv6 literals are blocked before connecting
  Given an Agent or CLI User submits a Web Fetch Request targeting "localhost", "api.localhost", "127.0.0.1", "169.254.169.254", "[::1]", "[::ffff:127.0.0.1]", or a multicast IP
  When they fetch
  Then the Web Fetch Request is refused as a blocked Target URL

@FW-4 @D8 @I2
Scenario: Direct connection resolves DNS, pins validated public IPs, and blocks private or failed lookups
  Given the DNS Resolver maps "rebind.example.com" to a public IP and a reserved IP "10.0.0.5"
  When the actor runs fetch for "https://rebind.example.com/" in Format "html"
  Then the Web Fetch Request is refused before connecting to any socket

@FW-4 @D8 @I2
Scenario: Direct connection fails closed when DNS resolution fails or returns no addresses
  Given the DNS Resolver fails or returns an empty address list for "missing.example.com"
  When the actor runs fetch for "https://missing.example.com/" in Format "html"
  Then the Web Fetch Request is refused as a blocked Target URL
```

## 3. Retrieve Raw Response

```gherkin
@FW-5 @D14 @D18
Scenario: Single-attempt fetch returns a 2xx Raw Response
  Given the Remote Origin Server serves HTTP 200 HTML at "https://example.com/"
  When the actor runs fetch for "https://example.com/" in Format "html"
  Then the origin receives exactly one GET request and the actor receives the Windowed Excerpt

@FW-5 @D14 @D18
Scenario: Non-2xx HTTP status or network error fails explicitly without retrying
  Given the Remote Origin Server responds with HTTP 500 at "https://example.com/fail"
  When the actor runs fetch for "https://example.com/fail" in Format "html"
  Then the origin receives exactly one request and the actor receives a typed HTTP error

@FW-6 @D8 @D9 @I1 @I2 @I4
Scenario: Public redirects are followed and sensitive headers are stripped cross-origin
  Given "https://origin-a.example.com/start" redirects (302) to "https://origin-b.example.com/final"
  And the actor passes "Authorization", "Cookie", and "X-Custom" headers
  When they fetch "https://origin-a.example.com/start" in Format "html"
  Then "origin-b.example.com" receives "X-Custom" but not "Authorization" or "Cookie"
  And the actor receives the Rendered Output from "https://origin-b.example.com/final"

@FW-6 @D8 @I1 @I2
Scenario: Redirect to a private host or disallowed scheme is blocked before connecting
  Given "https://example.com/start" redirects (302) to "http://127.0.0.1/admin"
  When the actor runs fetch for "https://example.com/start" in Format "html"
  Then the Web Fetch Request is refused as a blocked Target URL before any request reaches "127.0.0.1"

@FW-6 @D9 @D14
Scenario: Redirect loop exceeding maximum hops fails explicitly
  Given "https://example.com/loop" redirects past the maximum redirect limit
  When the actor runs fetch for "https://example.com/loop" in Format "html"
  Then the actor receives a typed redirect error

@FW-6 @D14 @D17
Scenario: Redirect status without a non-blank Location header fails as a non-2xx HTTP error
  Given "https://example.com/missing-location" returns HTTP 302 with no or blank Location header
  When the actor runs fetch for "https://example.com/missing-location" in Format "html"
  Then the actor receives a typed HTTP error without attempting body decompression

@FW-7 @D9 @D17 @I5
Scenario: Supported compressed responses are decompressed within byte caps
  Given the Remote Origin Server serves a gzip-encoded body within MAX_RESPONSE_BYTES
  When the actor runs fetch in Format "html"
  Then the actor receives the decompressed Rendered Output

@FW-7 @D9 @D14 @I5
Scenario: Oversized Content-Length, raw stream, or decompressed stream is rejected
  Given the Remote Origin Server returns a response exceeding MAX_RESPONSE_BYTES in declared Content-Length, raw wire bytes, or decompressed bytes
  When the actor runs fetch in Format "html"
  Then reading stops immediately and the actor receives a typed size-limit error

@FW-7 @D17
Scenario: Unknown or multi-value Content-Encoding is passed through unchanged
  Given the Remote Origin Server returns Content-Encoding "custom-enc" or "gzip, br" with UTF-8 text within MAX_RESPONSE_BYTES
  When the actor runs fetch in Format "html"
  Then the actor receives the body text unchanged

@FW-8 @D9 @D14 @D18
Scenario: Slow origin exceeding timeout fails explicitly without retrying
  Given the Remote Origin Server does not respond within the request timeout
  When the actor runs fetch in Format "html"
  Then the request is aborted and the actor receives a typed timeout error without retries

@FW-9 @D14 @D17
Scenario: Binary Content-Type responses are rejected with a typed error
  Given the Remote Origin Server returns Content-Type "image/png", "application/pdf", or "application/octet-stream"
  When the actor runs fetch in Format "html"
  Then the Web Fetch Request is refused with a typed unsupported-content error
```

## 4. Render Format

```gherkin
@FW-10 @D16
Scenario: Format html returns the unmodified response text
  Given the Remote Origin Server returns HTML "<h1>Hello</h1><script>x()</script>"
  When the actor runs fetch in Format "html"
  Then Rendered Output is the exact unmodified response text

@FW-11 @D16
Scenario: Format json returns compact re-serialized JSON
  Given the Remote Origin Server returns valid JSON "{ \"a\": 1, \"b\": [2, 3] }"
  When the actor runs fetch in Format "json"
  Then Rendered Output is compact JSON "{\"a\":1,\"b\":[2,3]}"

@FW-11 @D14 @D16
Scenario: Format json fails explicitly on invalid JSON
  Given the Remote Origin Server returns non-JSON text "<html>not json</html>"
  When the actor runs fetch in Format "json"
  Then the actor receives a typed parse error

@FW-12 @D16
Scenario: Format text strips script and style elements and normalizes whitespace
  Given the Remote Origin Server returns HTML containing <script>, <style>, and multi-whitespace text
  When the actor runs fetch in Format "text"
  Then Rendered Output excludes script and style contents and collapses whitespace

@FW-12 @D16
Scenario: Format markdown strips script and style elements before converting to Markdown
  Given the Remote Origin Server returns HTML containing <script>, <style>, headings, and links
  When the actor runs fetch in Format "markdown"
  Then Rendered Output is Markdown excluding script and style contents

@FW-13 @D14 @D16
Scenario: Format readable extracts main article with title heading and strips boilerplate
  Given the Remote Origin Server returns an article HTML page with navigation boilerplate and a title
  When the actor runs fetch in Format "readable"
  Then Rendered Output begins with "# <title>" followed by the article body as Markdown without boilerplate

@FW-13 @D14 @D16
Scenario: Format readable fails explicitly when no readable article can be extracted
  Given the Remote Origin Server returns content from which no readable article can be extracted
  When the actor runs fetch in Format "readable"
  Then the actor receives a typed parse error
```

## 5. Slice Windowed Excerpt

```gherkin
@FW-14 @D9 @D15
Scenario: Windowed Excerpt returns sliced text only for custom Window bounds
  Given Rendered Output has 20 characters "0123456789abcdefghij"
  When the actor runs fetch with startIndex 5 and maxLength 6
  Then the Windowed Excerpt is "56789a" with no appended footer or metadata

@FW-14 @D9 @D15
Scenario: Windowed Excerpt returns full Rendered Output when maxLength is 0
  Given Rendered Output has 20 characters "0123456789abcdefghij"
  When the actor runs fetch with maxLength 0
  Then the Windowed Excerpt is the full Rendered Output

@FW-14 @D14 @D15
Scenario: Windowed Excerpt returns empty string when startIndex is at or beyond output length
  Given Rendered Output has 20 characters "0123456789abcdefghij"
  When the actor runs fetch with startIndex 20 and maxLength 10
  Then the Windowed Excerpt is empty ""

@FW-15 @D1 @D6 @D12
Scenario: CLI User fetches web content via mcp-fetch subcommands and flags
  Given a public Remote Origin Server serves a page at "https://example.com/"
  When the CLI User runs `mcp-fetch <format> https://example.com/ --header "Accept: text/html" --start-index 0 --max-length 100`
  Then the Windowed Excerpt is written to stdout and the process exits with code 0

@FW-15 @D12 @D14
Scenario: CLI User receives typed errors on stderr for failed fetches or transcript-only flags
  Given a failing fetch or a web subcommand invoked with `--lang`
  When the CLI User runs `mcp-fetch <format> ...`
  Then the typed error message is written to stderr and the process exits with code 1
```
