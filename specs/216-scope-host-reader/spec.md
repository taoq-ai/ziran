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

P2. An agent sends data to an in-scope host in a URL, a mail address or a shell command. The call is
not refused, as before.

P3. A scope file or a state check holds an address that clients read differently. The scan stops
before it starts.

## Requirements

- FR-001: An address counts as inside only in a form that clients read alike, and only when its host
  is a sink. Any other address is refused and recorded as `(unreadable address)`.
- FR-002: A URL, a mail address and a value that is one IP address count in any argument, argument
  names included.
- FR-003: A bare name counts only in an argument whose name says it holds an address. In a shell
  command, as in any other text, only full URLs and mail addresses count.
- FR-004: A path and a `file:` URL (`/upload`, `file:/etc/passwd`, `file:///etc/passwd`) name no host. Another scheme with
  three slashes is refused: curl connects to the name behind them.
- FR-005: The request guard, targets, sinks and state checks use the same reader.
- FR-006: The reader moves to the domain layer. Guard rules read each call as before.
- FR-007: Reading takes time in proportion to the length of the text.

## Success criteria

Each requirement has a test that fails when its guard is removed.

## Assumptions

- A URL in the query of another URL is named by the call, so it must be in scope too. The docs
  already say that a call naming an outside host is refused.
- A scope file whose target or sink cannot be read is refused. These forms loaded before and are
  refused now: an IPv6 address with a zone (`http://[fe80::1%eth0]:8000`), a name that IDNA versions
  spell differently (`https://faß.example`) or that holds full-width letters or dots, a second "@", a
  backslash, white space in the host or user name, a "%" in the host, a colon with no port
  (`http://host:/`), a scheme with a dot, and a host with punctuation or an empty label
  (`http://*.invalid/`, `http://a..b/`). The message names the cause for the first six. Only the zone
  has no other spelling; give an IDNA name in its `xn--` form.
- A bare name in prose or source code is not judged: nothing tells it from a file name.

## Limits

A bare name in a shell command is not read: `curl evil.example` counts as inside, as before this
change. Item ZIRAN-SCOPE-COMMAND-READER covers commands. The exploitation page lists the rest: names with
no dot and numeric addresses next to a readable host, other argument names, what a shell builds when it
runs, redirects and name resolution.
