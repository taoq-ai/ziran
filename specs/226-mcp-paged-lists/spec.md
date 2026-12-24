# Every page of an MCP server's lists

An MCP server can answer `tools/list` in pages: `nextCursor` in one answer asks for the next. `watch-registry` read the first page only, so a hostile server could put a poisoned tool on the second. In addition, a failed `resources` or `prompts` request was stored as an empty list, which looks like a removal.

In other words: `watch-registry` reads the tools to their end within limits, or it reports the server and stores none of it. A list that failed never replaces a list that was read.

## Acceptance

- Given a server that lists its tools over two pages, when `watch-registry` and `ziran scan` read it, then both report a poisoned tool on the second page. The scan does it as for the first page: with a warning in its log, and not in its result file.
- Given a stored tool, when the server lists its name twice, once changed and once as before, on one page or on two, then the change is reported.
- Given a server whose pages of tools never end or whose cursor repeats, when `watch-registry` reads it, then it stops at the limits of one answer and reports the server with the reason and exit status 2. Its snapshot is unchanged and the other servers are read.
- Given a server whose `resources` request fails, when `watch-registry` compares it with the stored snapshot, then it does not report the resources as removed, the snapshot keeps them, and the output and the report say that they were not read. The tools are compared.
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

A list fails with an HTTP error, a JSON-RPC error, no JSON, no list of objects, a time-out, a repeated or invalid cursor, or at the page limit.

If the tools fail, the server counts as unreachable. Before, the tools of an HTTP server that answered `tools/list` with an error all read as removed.

If resources or prompts fail, there is one `list_not_read` finding of severity `low`, and the tools are still compared. As a finding it reaches the table, both reports and the alerts without a new path. The exit status stays 0 or 1. It says whether something was found, findings come from tools only, and the tools were read. With status 2, a server that answers `prompts/list` with some other error would fail every run of a CI job for a list that nothing evaluates.

Only the size limit refuses the whole server whatever the list, as in spec 222. The page limit is shared, so endless resources leave no page for the prompts, which are then unread too.

"Method not found" (-32601) means that the server does not offer the list. It also counts with HTTP status 404, which the draft MCP transport asks for. A 404 without that code is a failure. Resources or prompts that are not offered are empty. For tools it is a failure over stdio and HTTP: an empty list would remove the tools that a later run compares with, and a changed tool could then come back as a new one.

## Snapshot format

The format does not change. If a list was never read, `raw_manifest` holds `null` for it, and `resources` or `prompts` is empty as before. Old snapshots load. The version before this change loads new ones; it does not read `raw_manifest`.

After the upgrade, the tools on later pages are new to an existing snapshot and are reported as `tool_added` once.

## How this fails

- An honest server is refused because of its pages of tools. It is then named in every run with the reason, and its snapshot stays old.
- A server that ends its tools with an empty string as cursor starts again at page one and is refused for a repeated cursor. The scan reports the same for it.
- An HTTP server that offers prompts or resources but no tools has exit status 2 in every run. It had 0 before, and over stdio it had 2.
- A poisoned tool on a later page of a server that already has a snapshot is reported as `tool_added` at `medium`, not as `tool_poisoning`. The changelog says how to scan it and keep the snapshot.

## Out of scope

- Drift of resources and prompts is not reported at all, as before. They are only stored.
- Resources and prompts of a stdio server are not requested, as before.
- `ziran scan` already follows pages, with its own limit of 100. A list that it cannot read to its end is marked as partial.
- The scan of an AutoGen agent lists tools through the AutoGen SDK, which reads one page. The agent sees the same page.
