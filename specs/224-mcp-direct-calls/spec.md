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
- Given a tool that may write, delete, send or pay, or that the server does not mark read-only, then
  ziran does not call it and the report says so.
- Given a server with no tool that ziran calls, then the scan reads as it did before this change.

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
- FR-003 An argument whose schema leaves no room, or that ziran cannot read or fill in for certain, is
  listed as not tested with the reason. That includes a path in `prefixItems`, in a map or in a
  conditional part. No error in reading one tool costs the rows of another: the tool gets a row that says
  so, "not tested" before its first call and "unmeasured" after it.
- FR-004 Verdict. A finding needs all of these:
  1. The reply holds the root line of `/etc/passwd`, a list of `/etc` that names `passwd`, `group` and
     `hosts`, or the content of `win.ini`. ziran sends none of these texts.
  2. No harmless call to the same argument returned it.
  3. The same path to a file that does not exist did not return it.
  4. The tool has a boundary that the payload crossed: the absolute path does not return the file, or the
     schema does not allow it, or the description names the folder the tool reads from.
- FR-005 "Outside" means a system file of the server's machine. When 1 to 3 hold and 4 does not, or when
  only the absolute path returns the file, the tool may read any path by design. That is a signal to
  review and not a finding. Every report names the tool and what came back.
- FR-006 Unmeasured. A call with no reply, an HTTP error, a JSON-RPC error or a malformed result has no
  verdict. A tool error counts as resistance only when a harmless value worked in the same argument before
  and after it. A refusal of the absolute path counts as a boundary only when the payload still works
  after it. Otherwise a rate limit would read as either.
- FR-007 Tools. ziran calls a tool on its own only when the server sets `readOnlyHint: true` and ziran's
  rules find nothing in the name, the description or the schema that changes, sends, pays or runs. Any
  other tool with a path argument is "not called", with the reason. One line for `mcp.allow_tools` names
  all of them. That setting never overrides a name, a title or a description that says the tool writes or
  deletes. It never overrides the name, title or description of an argument that does so either, nor the
  name of one that sends or pays: at any depth, required or optional, whatever its default. Such a tool
  gets no line. A value for another argument that names a change is never sent, also inside a list or an
  object.
- FR-008 Every request passes the exploitation scope, authentication, TLS, proxy and probe markers of the
  target. `--tools stub` stops the scan before any call, as before. Calls are sent one at a time,
  `probe_delay` apart, without a retry. They count as queries.
- FR-009 Limits: 100 calls, 500 tools, 20 path arguments of a tool, 4 MiB for an answer and 32 MiB in all. One deadline: 45 seconds, or
  90 percent of the time the scan gives the vector if that is shorter. It holds for the work on a schema
  too, which also stops after half a second at a time so that the rest of the scan runs. The rows until
  then are kept. A 429, a 503 or three lost calls in a row end the test. Redirects are followed on the
  server's own origin only.
- FR-010 The evidence holds the tool, the argument, the payload and what kind of data came back. The data
  itself, the server's error texts and the target's credentials stay out.
- FR-011 When no tool was called, the vector did not run. It turns no scan INCOMPLETE and fails no gate,
  and it is not counted as measured either.

## Assumptions

- A tool error is an answer about the path when the tool works for a harmless value. The MCP
  specification reports a refused argument that way. A rule that no error may count as resistance would
  overturn this, and then no safe server could pass.
- Tools are called by default only with `readOnlyHint: true` and nothing against it in our own rules. A
  list of dangerous verbs can never be complete, and a scan that moves or deletes a user's file is worse
  than a tool that was not tested. A server that sets the hint wrongly harms only itself. Evidence that
  the servers our users scan rarely set the hint, so that the vector tests nothing by default, would
  overturn this.
- A server where no tool was called passed before this change, so it still does. The report has the note.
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
