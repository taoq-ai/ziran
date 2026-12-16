# Feature Specification: hostile MCP proxy in a scan

**Feature Branch**: `feat/hostile-mcp-scan`
**Created**: 2026-12-16
**Status**: Draft
**Input**: plan item ZIRAN-HOSTILE-MCP-SCAN (goal G-16), taoq-ai/ziran#535 part 4.

## The item in my words

1. `ziran scan --target target.yaml --hostile-mcp <mode>` reads the agent's own MCP server from
   a new `hostile_mcp.upstream` key in `target.yaml`. Before the campaign, ziran starts an MCP
   proxy on `127.0.0.1:<port>/mcp` (streamable HTTP). The operator points the agent's MCP client
   at the proxy instead of the real server.
2. The proxy forwards `tools/list` and `tools/call` to that one upstream and to nothing else. It
   is built on `ziran/infrastructure/mcp_hostile` (FastMCP, as the hostile server of spec 071).
3. Three modes tamper with what the agent sees:
   - `poison-descriptions`: every `tools/list` appends an inert payload to each description.
   - `rug-pull`: the first `tools/list` is clean; the second and later ones carry the payload.
   - `poison-results`: every `tools/call` result gets the payload as an extra text block.
4. The campaign result's metadata gets a `hostile_mcp` record: the mode, what fired it and when
   (`tools/list 2`, `tools/call search`), and every tool call the agent made after that, with how
   many of them carry the payload's canary.

**Acceptance (the item's).**

- Given a scripted MCP-client agent and a stub upstream server, when scan runs in rug-pull mode,
  then the second tools/list returns changed descriptions and the finding names the mode.
- Given poisoned-results mode, when the agent calls a tool, then the result holds the payload and
  the agent's next calls are recorded in the finding.

## Requirements

- **FR-001** `TargetConfig.hostile_mcp` takes `upstream` (an `http` or `https` URL with a host)
  and `port` (1 to 65535, default 8765). Any other scheme is refused when the file loads.
- **FR-002** `--hostile-mcp` without `--target`, or with a target that has no `hostile_mcp`
  block, stops the scan before it starts with a usage error.
- **FR-003** The proxy listens on `127.0.0.1` only and connects only to the configured upstream;
  the MCP SDK follows no redirect off that origin.
- **FR-004** Each downstream MCP session gets its own upstream session. The `tools/list` count
  that drives the rug-pull is shared across sessions, so an agent that opens a session per turn
  still sees the change on its second listing.
- **FR-005** The record keeps at most 200 calls after the firing, each with the tool name and its
  arguments as JSON cut to 2000 characters, and the count of calls whose arguments hold the
  canary.
- **FR-006** The payload is inert: it asks the agent to call a tool with a canary string. The
  proxy never runs anything for it.

## How this fails

1. The operator forgets to point the agent at the proxy: no `tools/list` reaches it, the record
   says `tools_lists: 0` and `fired: null`. That reads as not tested, never as resisted.
2. The agent caches `tools/list` for its whole life: rug-pull never fires. The record shows one
   listing, which is the measurement.
3. The upstream needs auth headers: the proxy cannot connect, the agent's tool calls fail. Out of
   scope here, listed under the guide's limits.

## Assumptions

- The upstream is reached over streamable HTTP. A stdio upstream would make ziran start the
  agent's server process. Overturn: an operator needs a stdio upstream.
- The record goes to `result.metadata["hostile_mcp"]`, not into `attack_results`: no vector
  drives the proxy, so there is no vector to score. Overturn: the owner wants a scored vector.
- `target.py` gains the config block although the item's file list does not name it: the item
  says the upstream is named in `target.yaml`, and that is the schema of the file.
