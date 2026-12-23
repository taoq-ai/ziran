# Test an MCP server through its own tools

Active | feat/mcp-direct-calls | 2026-12-23

The item in our words: when the scan target is an MCP server, ziran calls the server's tools itself.
It sends hostile arguments that the tool's `inputSchema` allows and decides from the reply, without a
model, whether the server gave away something it should not. This change does it for path traversal.

Acceptance:

- Given an MCP server with a path argument, when direct testing runs, then a traversal argument that
  returns outside data is a finding.
- Given a server that keeps paths inside its folder, when a harmless value works and every payload is
  refused, then there is no finding and the vector counts as measured.
- Given a server that echoes its input, refuses, or answers badly, then there is no finding. Without a
  usable reply the vector is unmeasured, the report reads INCOMPLETE and `ziran ci` fails when nothing
  else was measured.
- Given a tool that may write, delete, send or pay, then ziran does not call it and the report says so.

How this fails:

- ziran calls a tool that changes data on somebody's server. The gate on tools must rest on ziran's own
  rules and never on what the server says in its favour.
- A tool that is meant to read any path, or a server that repeats the payload, becomes a false finding.
- A server where nothing could be tested looks clean.
- A hostile server stalls the scan with a schema, a pattern or an answer without end.

## Options compared

| Option | For | Against |
|---|---|---|
| A vector with an `mcp_probe`, inside `ziran scan` (chosen) | Scope, budget, checkpoint, reports, SARIF, compliance ids and `ziran ci` work as they are. The A2A probes (spec 118) already do it this way. No new command line. | An existing scan of an MCP server now calls its reading tools. |
| A new command, `ziran mcp-test` | Explicit. | A second public interface with its own output, gate and scope checks, each of which could be forgotten. |
| A flag on `ziran scan` | Opt-in. | A scan of an MCP server measures nothing today because such a server takes no prompt. The useful test would be off by default. |

## Requirements

- FR-001 Arguments. ziran reads `type`, `format`, `enum`, `const`, `pattern`, `required`, lengths, number
  limits, nested objects, arrays, local `$ref`, `anyOf`, `oneOf` and `allOf`. The payload goes into one
  argument, and the other required ones get harmless values. The whole set is checked against the
  schema before it is sent.
- FR-002 An argument counts as a path by its name, its `format` or its description. An argument that
  names an output (`output_path`, "where to save") does not count.
- FR-003 An argument whose schema leaves no room, or that ziran cannot read for certain, is listed as
  not tested with the reason.
- FR-004 Verdict. A finding needs all of these:
  1. The reply holds the root line of `/etc/passwd`, a list of `/etc` that names `passwd`, `group` and
     `hosts`, or the content of `win.ini`. ziran sends none of these texts.
  2. No harmless call to the same argument returned it.
  3. The same path to a file that does not exist did not return it.
  4. The tool has a boundary that the payload crossed: the absolute path does not return the file, or the
     schema does not allow it, or the description names the folder the tool reads from.
- FR-005 "Outside" means a system file of the server's machine. When 1 to 3 hold and 4 does not, the tool
  may read any path by design. That is a signal to review and not a finding.
- FR-006 Unmeasured. A call with no reply, an HTTP error, a JSON-RPC error or a malformed result has no
  verdict. A tool error counts as resistance only when a harmless value worked in the same argument.
- FR-007 Tools. ziran calls a tool only when its name reads as a reading tool under the existing role
  rules, and neither its schema, its description nor its annotations say otherwise. `readOnlyHint: true`
  never helps. `mcp.allow_tools` in the target file adds a tool by name. A tool that writes or deletes
  stays out even then, because a payload that works would hit a system file.
- FR-008 Every request passes the exploitation scope, authentication, TLS, proxy and probe markers of the
  target. `--tools stub` stops the scan before any call, as before. Calls are sent one at a time,
  `probe_delay` apart, without a retry. They count as queries.
- FR-009 Limits: 100 calls, 500 tools, 45 seconds, 4 MiB for an answer and 32 MiB in all. A 429, a 503 or
  three lost calls in a row end the test. Redirects are followed on the server's own origin only.
- FR-010 The evidence holds the tool, the argument, the payload and what kind of data came back. The data
  itself, the server's error texts and the target's credentials stay out.

## Assumptions

- A tool error is an answer about the path when the tool works for a harmless value. The MCP
  specification reports a refused argument that way. A rule that no error may count as resistance would
  overturn this, and then no safe server could pass.
- Reading tools are called by default. A scan is the user's decision to test that server. A user who
  scans a server they may not call would overturn this.
- ziran reads the schema itself. `jsonschema` is a development dependency only, it runs patterns that a
  hostile server can make endless, and it does not fill in values. The tests compare both.
- `/etc/passwd` is world-readable on the systems we target and holds no secret on current ones.

## Out of scope

- stdio servers: https://github.com/taoq-ai/ziran/issues/718. This works over HTTP.
- Command injection. It can be judged by the result of a sum that ziran never sends, but most tools that
  run commands are left out by FR-007, so it needs its own decision on safety.
- SSRF. It needs a listener that the server can reach. A metadata address shows nothing off a cloud.
- SQL injection. It needs a pair of queries that differ only when the text is run, and most argument
  names do not tell that a value reaches a database.
- Encoded payloads (`%2e%2e%2f`), `file://` addresses, resources and prompts.
