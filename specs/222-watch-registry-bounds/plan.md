# Plan

Profile first, then remove the work that is quadratic for no reason, then limit what stays.

Four steps were slower than their input needs. All four keep their results:

- `MCPMetadataAnalyzer` copied the set of all tool names for each tool. It now looks the name up.
- Patterns of the form `\s+.{0,30}\s+` tried every split of a run of spaces. A description of 1 KB could keep the analyzer busy for more than 20 seconds. `_gap` writes the same pattern with possessive quantifiers (Python 3.11).
- The typosquat check computed the full edit distance for each pair, although only 0, 1 and 2 matter. `_close_distance` stops at 2.
- The indentation of a snapshot is hundreds of times larger than a deeply nested schema. A snapshot over 1 MiB, or one that would grow more than 8 times, is now written without it.

The HTTP body is read from the raw stream and decompressed with a limit on the output. `httpx` would decompress each chunk in full, and once for each encoding the server lists, before the size could be counted. The request therefore asks for gzip only. Deflate is still read, with and without its zlib header, any other encoding counts as plain bytes, and an answer compressed more than once is refused.

`watch()` analyses a server inside the block that already handles one that cannot be read, so its findings and its snapshot are kept or dropped together. The names it returns carry the reason in parentheses. Its return type is unchanged. `DriftFinding.source` holds the watched server of a typosquat finding on a tool's name, for grouping only: it is left out of every serialised finding.

## Assumptions

- A server over a limit is reported like an unreachable one, with exit status 2. A wish for its own status would overturn this.
- One snapshot format without indentation for all sizes would be simpler, but people compare small snapshots in git. A snapshot store that nobody reads by eye would overturn this.
- 100 alerts for one server in a run are enough, with one more that names what is missing. A consumer that needs every finding should read the report.
