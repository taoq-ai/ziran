# Plan

`application/mcp_direct/` follows `application/a2a_probe/`: a vector with a probe and no prompt.

| File | Holds |
|---|---|
| `domain/interfaces/mcp_wire.py` | The port: list the tools, call one, close. |
| `infrastructure/adapters/protocols/mcp_wire.py` | The port over HTTP. It builds its client through the adapter, so the scope guard and the credentials apply, and reuses `MCPProtocolHandler` for both protocol eras. It has an MCP session of its own. |
| `application/mcp_direct/safety.py` | Which tools and arguments may be used. It uses `tool_roles` and `summarize_tool`. |
| `application/mcp_direct/schema.py` | Finds string arguments, fills in the rest, checks the whole. |
| `application/mcp_direct/probe.py` | Calls, limits, verdict and the report line. |

`MCPProtocolHandler` gets `_post`, the one place that sends a request, so that the wire can bound the
answer, and `call_tool`, which returns the raw result.

The schema reader raises for a keyword it does not know. It runs a pattern only when it has no group
and at most three repetitions, on at most 128 characters. Each step checks the deadline. A `$ref` and the
parts of `allOf`, `anyOf` and `oneOf` are merged with what stands beside them by
`domain/schema_projection.intersect`.

The scan passes the end of its own time to the probe, as it does for the control replay.

What was not tested reaches every report through the existing warnings. The tool names in it are cut to
plain characters, because the GitHub summary prints warnings as they are. The HTML report now labels an
unmeasured vector "Unmeasured" and no longer "Blocked".

Rollback: revert the merge commit. Nothing is stored in a new format. A target file with an `mcp` block
stays valid, because older versions ignore it.
