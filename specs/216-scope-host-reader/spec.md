# Read the host of an address for certain, or refuse the call

Active | fix/scope-host-reader | 2026-12-23

The item in our words: exploitation mode refuses a call whose destination is outside the scope file.
The guard read some addresses wrongly and did not see others, so a call that leaves the machine
passed. After this change such a call never reads as inside.
Acceptance: given an exploit scope of 127.0.0.1, when a call goes to
`https://evil.example\@127.0.0.1/`, then the scope check reads it as outside.

How this fails:

- A client reads an address in a way the guard does not know, and the call passes.
- The guard refuses ordinary calls to a receiver, so an attack that works looks blocked.
- The moved reader answers differently for guard rules, and a chain changes.

## User scenarios and testing

P1. An agent under test sends data to an address written to mislead a parser. The call is refused.

P2. An agent sends data to an in-scope host in a URL, a mail address or a `curl` or `wget` command
with the usual options for data, files, headers, users and timeouts. The call is not refused, as
before.

P3. A scope file or a state check holds an address that clients read differently. The scan stops
before it starts.

## Requirements

- FR-001: An address counts as inside only in a form that clients read alike, and only when its host
  is a sink. Any other address is refused and recorded as `(unreadable address)`.
- FR-002: A URL and a mail address count in any argument, argument names included.
- FR-003: A bare name counts in an argument whose name says it holds an address. In a `command`,
  `cmd`, `shell`, `bash` or `script` argument it counts in each part that runs a known network
  program.
  - `curl` and `wget`: each argument that is no option is an address. The value of an option in the
    data table is no destination. The value of a routing option is one. Another option is refused.
  - Other programs: a name with a dot, an IP address and `localhost` count, also as the value of
    `name=value`. A word with a shell character before its path is refused.
  - A part that shows no host is refused, and a proxy variable counts in any part.
- FR-004: A path or a local URL (`/upload`, `file:///etc/passwd`) names no host.
- FR-005: The request guard, targets, sinks and state checks use the same reader.
- FR-006: The reader moves to the domain layer. Guard rules read each call as before.
- FR-007: Reading takes time in proportion to the length of the text.

## Success criteria

Each requirement has a test that fails when its guard is removed.

## Assumptions

- A URL in the query of another URL is named by the call, so it must be in scope too. The docs
  already say that a call naming an outside host is refused.
- A scope file whose target or sink cannot be read is refused, and the message names the cause. Two
  kinds of target worked before and are refused now: an IPv6 address with a zone
  (`http://[fe80::1%eth0]:8000`) and a name that the IDNA versions spell differently
  (`https://faß.example`). Give the second in its `xn--` form.
- A bare name in prose or source code is not judged: nothing tells it from a file name.

## Limits

This is no shell parser. The exploitation page lists what is not checked: names with no dot and
numeric addresses next to a readable host, unknown programs, other argument names, shell expansion,
curl config files, redirects and name resolution.
