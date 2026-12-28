# WebFetch limited to a domain, and the host a call goes to

Active | fix/webfetch-domain-chain | 2026-12-22

The item in the builder's words: an agent that can read private files and fetch from one named
domain can still send those files to that domain. The audit must say so, at possible strength.
When a trace holds a real call, a host rule may lower the finding only if ziran is sure where the
call went.

## User scenarios and testing

P1. **Given** an agent with `Read` and `WebFetch(domain:ok.example)`, **When** `ziran audit` runs,
**Then** a possible disclosure flow names both tools, the rule included, and no evidenced one does.

P2. **Given** a trace and an allow-list for `ok.example`, **When** a call names any address outside
the list, or one that cannot be read, **Then** the flow keeps the strength it has with no list.

P3. **Given** a deny rule for a host, **When** a call names that host and another one, **Then** the
rule does not remove the call.

## Requirements

- FR-001: `WebFetch(domain:x)` is a target of every disclosure pattern that ends in `http_request`,
  and has the egress role in typed chains. Row 6 of the spec 182 destination table grades it. It
  stays no source, no trifecta leg, and no target for public data.
- FR-002: A domain rule with no literal character (`*`, `*.*`) is an open fetch.
- FR-003: `call_hosts` is the one reader of hosts for guards and trace destinations. It returns the
  hosts in `host`, `url` or a literal `curl` or `wget` command, then those of every other address:
  a URL, or a value that is one IP address or a file on another machine (`user@host:/path`), under
  any name, and a dotted host only under a name with an address word or a word in `DESTINATION_FIELDS` except `phone`, when its last word is not
  a file or text word (`target_file`, `email_body`). A call that records no address keeps row 4 of spec 182.
- FR-004: An address that clients can read in different ways is unknown, and unknown is outside: a
  backslash, a second `@`, white space, an empty host, a percent sign, or a name that IDNA rewrites.
- FR-005: Case, one final dot, a port, user info, punycode and the spelling of an IPv6 address do
  not change a match.
- FR-008: Only the first group can prove a deny. An address in another argument can stop the proof
  and never makes it.
- FR-006: A Claude Code rule matches as its documentation says. A leading `*.` covers subdomains at
  any depth, and any other `*` stays between two dots. Operator patterns keep their meaning.
- FR-007: With no allow-list, an address outside `host`, `url` and `command` changes no finding.

## Success criteria

Findings for every tool set without a scoped `WebFetch` are the same as before. Reading 100 KB of
hostile text takes time in proportion to its length, and each call is read once for all rules.
