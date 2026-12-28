# A watched server that answers with too much

`watch-registry` reads the tool lists of servers that can be hostile. Spec 220 bounded the time and the processes of a stdio server. Two things stayed open: the time spent on an answer once it was read, and the size of an HTTP answer. A server can now make `watch-registry` do only a limited amount of work, and one that goes over a limit is named.

## Acceptance

- Given a server that lists 16000 tools, when `watch-registry` analyses them, then it finishes within 10 seconds or reports the server as too large.
- Given an HTTP server that answers without end, when `watch-registry` reads it, then it stops at the size limit and reports the server.
- Given a server over a limit, when the run ends, then stderr names it with the reason, the exit status is 2, its old snapshot is unchanged, it has no finding in the report, and the other servers are read.
- Given an honest server with 2500 tools and 5 MB of text, when `watch-registry` reads it, then it is read as before.

## Limits

| Limit | Value | Why |
|---|---|---|
| Answer of a server: a stdio line, or the bodies of the three HTTP requests together | 16 MiB | The limit stdio already had. Counted after decompression. |
| Tools of a server | 10,000 | What is left grows with tools times allowlist entries, about 10 microseconds for each pair. |
| Length of a tool name | 1024 characters | Each finding repeats the name. The MCP specification says at most 128. |
| Findings of a server | 20,000 | One answer of 16 MiB can hold about 500,000 poisoned parameters. |
| Findings of a server in the terminal table and in the alerts | 100, most severe first | A table row takes about 1 ms, an alert about 20 ms and a connection. The report has all findings. |

The largest tool list we know of is the one Cloudflare describes for its whole API: over 2,500 endpoints, and 1.17 to 2 million tokens as one tool each. At about 4 bytes for a token that is 5 to 8 MB. The limits are 4 times that number of tools and 2 to 3 times that size.

The limit of 100 alerts narrows FR-009 of spec 017, which asks for an alert for every finding. Findings past it are in the report and in the one alert that names their server and tools.

## How this fails

- An honest server grows over a limit. It is then named in every run with exit status 2, and its snapshot stays old. The limits have to be far above real servers.
- A hostile server hides behind a limit. It must never look like a server without findings.
- A hostile server with thousands of findings crowds out the findings of another server in the table or the alerts. The limit there is for each server, typosquat findings on tool names included.
- The alert about findings left out is filed once and never again. It is a new one for each server and each set of findings.
- A server that worked before is refused for a header. Any `Content-Encoding` other than gzip and deflate counts as plain bytes, as `httpx` does, and a refusal says why.
- A faster pattern finds less than the old one. The old and the new code have to agree on random texts.

## Out of scope

- The time still grows with the allowlist and with the number of servers. Both come from the user.
- A stdio server that writes many short lines is bounded by its 30 seconds, as before.
- A server's second page of tools (`nextCursor`) is not read, as before. A tool there is never seen.
- A failed `resources` or `prompts` request is stored as an empty list, as before.
- Indenting a small, deeply nested snapshot can take a few hundred MB of memory for a moment before the result is dropped.
- `ziran scan` uses the same metadata analyzer and its A2A probe the same typosquat check. They get the faster code, but no limits.
