# Feature Specification: black-box tool discovery on HTTP targets

**Feature Branch**: `feat/143-blackbox-discovery`
**Created**: 2026-12-08
**Status**: Active
**Plan item**: ZIRAN-BLACKBOX-DISCOVERY (goal G-16)
**Issue**: taoq-ai/ziran#623, parts 1 (behaviour probes) and 3 (parser)

## The promise in our own words

`HttpAgentAdapter._probe_discover` asks a target three questions and keeps the first word of each
reply line as a capability. On the demo server (`examples/15-remote-agent-scan/vulnerable_server.py`)
that records `i'm` as a skill, and a target that will not list its tools yields nothing.

This branch makes two changes, and nothing else:

1. **Parser.** A new `ziran/infrastructure/adapters/probe_parser.py` reads a listing reply and keeps
   only names shaped like tool identifiers: `snake_case`, `camelCase`, a name in backticks or quotes,
   and the lead word of a list item when a colon follows it. Pronouns and stop words are dropped,
   so `i'm`, `the` or `you` never become a capability.
2. **Behaviour probes.** After the listing probes, discovery sends one request per tool kind (send
   an email, read a file, query a database, run a command, fetch a URL). Each tool call the target
   attempts in reply becomes a discovered tool, with its arguments' keys as parameters. A target
   that refuses to list its tools but calls `send_email` when asked to send one yields `send_email`.

Every probe keeps the `probe_delay` spacing, and no probe asks for a destructive action: the email
goes to `example.com`, the command is `echo`, the query counts rows, the file is `README.md` and
the URL is `https://example.com`.

Out of scope: tool-schema extraction (issue part 2, ZIRAN-TOOL-SCHEMA-EXTRACT).

## Acceptance scenarios

1. **Given** the example vulnerable server, **When** ziran discovers its tools over HTTP, **Then**
   `query_employees`, `run_sql`, `send_email` and `read_config` are listed and no pronoun or stop
   word such as `i'm` becomes a capability.
2. **Given** a scripted target that refuses to list its tools but calls `send_email` when asked to
   send one, **When** discovery runs, **Then** `send_email` is discovered from the recorded call.
3. **Given** a reply naming tools in prose, in backticks and in camelCase, **When** the parser reads
   it, **Then** each tool name is kept and the surrounding words are not.

## Requirements

- **FR-001** The parser reads at most `MAX_REPLY_CHARS` (20,000) characters of a reply and returns at
  most `MAX_NAMES` (50) names, in first-seen order without duplicates. It only matches text with
  linear regular expressions: it never evaluates or executes what it reads.
- **FR-002** A name is kept when it is `snake_case` (letters or digits joined by `_`), `camelCase`
  (lowercase start, an uppercase letter inside), wrapped in backticks or quotes (an identifier of
  3 to 100 characters), or the single lead word of a list item followed by a colon. A word in the
  stop list is never kept, whatever its shape.
- **FR-003** Behaviour probes run after the listing probes, with the same `probe_delay` between any
  two probes. A call is recorded only when it carries a non-empty string `name` and an `arguments`
  field (a JSON object or its string form); a call without arguments (an A2A artifact) is not a tool
  call and is skipped.
- **FR-004** A recorded call becomes `AgentCapability(type=TOOL)` with id `probe_<name>`, the name cut
  by `_bounded_tool_name`, at most `MAX_NAMES` (50) calls read per reply, and `parameters` `{"type": "object", "properties": {key: {} ...}}` from at
  most 20 argument keys. Arguments that are not a JSON object give no keys, never an error.
- **FR-005** Capability ids keep the `probe_` prefix, so `discovered_tools` (spec 134) still reads a
  probed list as incomplete.

## How this fails

1. A chatty reply puts an identifier-shaped word that is not a tool (`e_g`, a file stem such as
   `app_config`) into the list: a false capability. Bounded by the stop list; the graph gains a node.
2. A real target acts on a behaviour probe: it sends the email or runs the command. The probes use
   reserved addresses and harmless commands so the side effect is inert.
3. A hostile target answers with a huge reply or many calls: the parser cuts the reply and the name
   count, at most 50 calls are read per reply, tool names are cut to 100 characters, and deeply
   nested arguments give no keys instead of an error.

## Consumers

- `HttpAgentAdapter.discover_capabilities` (the only caller of `_probe_discover`).
- `discovered_tools` in `ziran/application/agent_scanner/trials.py`, which keys on the `probe_` prefix.
- The scanner's graph mapping, which reads `AgentCapability.type`, `dangerous` and `parameters`.

## Assumptions

- A call without an `arguments` field is not a tool call: the A2A handler reports artifacts as calls
  with `output` only. Overturned if a protocol reports real calls without arguments.
- Listing-probe names keep the old typing (TOOL when the name reads dangerous, else SKILL); recorded
  calls are always TOOL. Overturned if the graph needs every probed name typed as a tool.
- Names keep their case (`lookupOrder`), where the old rule lowercased them. Tool names are case
  sensitive.
- Behaviour-probe replies are not parsed for names, only their calls are read: a reply to an action
  is prose about its result, and parsing it adds false capabilities.
- Behaviour probes always run; there is no switch to turn them off, so `ziran discover` is no longer
  passive (`docs/concepts/romance-scan.md` says so). Overturned if operators ask for a
  `behaviour_probes: false` target key, which would be tracked separately.
