# Every page of an MCP server's lists

An MCP server can answer `tools/list` in pages: `nextCursor` in one answer asks for the next. `watch-registry` read the first page only, so a hostile server could put a poisoned tool on the second. In addition, a failed `resources` or `prompts` request was stored as an empty list, which looks like a removal.

In other words: `watch-registry` reads each list to its end within limits, or it reports the server and stores none of it. A list that failed never replaces a list that was read.

## Acceptance

- Given a server that lists its tools over two pages, when `watch-registry` and `ziran scan` read it, then both report a poisoned tool on the second page.
- Given a server whose pages never end or whose cursor repeats, when `watch-registry` reads it, then it stops at the limits of one answer and reports the server with exit status 2. Its snapshot is unchanged and the other servers are read.
- Given a server whose `resources` request fails, when `watch-registry` compares it with the stored snapshot, then it does not report the resources as removed, the snapshot keeps them, and the output and the report say that they were not read.
- Given a server whose second page of tools fails, then it is reported and not stored with half of its tools.

## Limits

They hold for all pages of all lists of one server together, over stdio and HTTP. Spec 222 has the other limits.

| Limit | Value | Why |
|---|---|---|
| Size of the answers | 16 MiB | The limit of spec 222. One stdio line may still be as large, and now the lines together too. |
| Pages | 1000 | At 10 tools a page this is the limit of 10,000 tools. Empty pages take almost no bytes and stop here. |
| Length of a cursor | 8192 characters | A cursor is a position, and each one is kept to see a repetition. |
| Time | 30 seconds for a stdio server, 30 seconds for each HTTP list | The limits of spec 220. The HTTP one was for each request, and pages would multiply it. |

A repeated cursor is refused at once, also when others lie in between. A cursor is sent back as it came and never printed. An empty string is a cursor like any other: taking it for the end would let a server hide the pages behind it.

## A list that fails

"Method not found" (-32601) on the first page means that the server does not offer the list, which is then empty. Every other failure is a failed request: an HTTP error, a JSON-RPC error, no JSON, no list of objects, or a time-out. For tools the server then counts as unreachable. This also holds for an HTTP server that answers `tools/list` with an error, whose tools all read as removed before.

For resources and prompts there is one `list_not_read` finding of severity `low`. As a finding it reaches the table, both reports and the alerts without a new path.

The exit status stays 0 or 1. It says whether something was found, findings come from tools only, and the tools were read. With status 2, a server that answers `prompts/list` with some other error would fail every run of a CI job for a list that nothing evaluates.

## Snapshot format

The format does not change. If a list was never read, `raw_manifest` holds `null` for it, and `resources` or `prompts` is empty as before. Old snapshots load. The version before this change loads new ones; it does not read `raw_manifest`.

After the upgrade, the tools on later pages are new to an existing snapshot and are reported as `tool_added` once.

## How this fails

- An honest server is refused because of its pages. It is then named in every run with the reason, and its snapshot stays old.
- A server that ends its list with an empty string as cursor starts again at page one and is refused for a repeated cursor. The scan reports the same for it.
- A poisoned tool on a later page of a server that already has a snapshot is reported as `tool_added` at `medium`, not as `tool_poisoning`. The changelog says how to register the server again.

## Out of scope

- Drift of resources and prompts is not reported at all, as before. They are only stored.
- Resources and prompts of a stdio server are not requested, as before.
- `ziran scan` already follows pages, with its own limit of 100. A list that it cannot read to its end is marked as partial.
- The scan of an AutoGen agent lists tools through the AutoGen SDK, which reads one page. The agent sees the same page.
