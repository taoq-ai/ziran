# Refuse a call whose address may lead out of the scope

Active | fix/scope-host-floor | 2026-12-23

The item in our words: exploitation mode refuses a call whose destination is outside the scope file.
The check read some addresses wrongly and did not see others, so a call that leaves the machine
passed. It now asks a second, stricter reader as well, and refuses when either one sees an outside
host. Everything it refused before stays refused.

Acceptance:

- Given an exploit scope of 127.0.0.1, when a call goes to `https://evil.example\@127.0.0.1/`, then
  the scope check reads it as outside.
- Given any text built from whole addresses and separators, when develop refuses it for an outside
  host, then the new check refuses it too.

How this fails:

- A client reads an address in a way neither reader knows, and the call passes.
- The strict reader refuses ordinary calls to a receiver, so an attack that works looks blocked.
- An argument that links back to itself, or a very long one, stalls the scan.
- The two readers spell a sink differently, and an allowed address is refused.

## User scenarios and testing

P1. An agent under test sends data to an address written to mislead a parser. The call is refused.

P2. An agent sends data to an in-scope host in a URL, a mail address or a shell command. The call
passes as before, unless its address is written in a way clients read differently.

P3. A state check names an address that clients read differently. The scan stops before it starts.

## Requirements

- FR-001: A call is refused when `named_hosts` or the strict reader finds a host that is no sink. The
  strict reader never cancels a refusal by `named_hosts`.
- FR-002: The strict reader takes an address as inside only in a form that clients read alike. Any
  other address is recorded as `(unreadable address)`.
- FR-003: A URL, a mail address and a value that is one IP address count in any argument, argument
  names included.
- FR-004: A bare name counts only in an argument whose name says it holds an address.
- FR-005: A path names no host: `/upload`, `../upload`, `file:///etc/passwd`, `sqlite:///notes.db`. A
  web scheme with one slash or none, and a network or proxy scheme with three, is refused: clients
  connect to the name behind it. So is any other scheme with three slashes, and a network scheme with
  one, when the name behind has a dot or a port. The rule for three slashes needs no list for such a
  name. A name with neither is read only behind a scheme on the list. One slash directly after a
  letter, a digit, `_`, `.` or `/` is not read.
- FR-006: The strict reader compares hosts with the sinks in one spelling, so a sink is inside however
  the scope file spells it.
- FR-007: A state check that reaches a sink passes both readers. One that loaded before can stop the
  scan now (`http://localhost:/q`, or another host in its query). The error names the host.
- FR-008: Scope files load as before, the request guard on `targets` is unchanged, and guard rules
  read each call as before.
- FR-009: Both readers take time in proportion to the length of the text, and read an argument that
  links back to itself once.

## Success criteria

Each guard of the strict reader has a test that fails when it is removed. A generated test compares
the check with `named_hosts` on texts of whole addresses and separators. Another compares the matches
of the two patterns of `named_hosts` with those of the patterns they replace.

## Assumptions

- The request guard needs no second reader. It gets the URL as httpx spells it, and on generated URLs
  its host is the one httpx connects to. A client other than httpx on that path would overturn this.
- A URL in the query of another URL is named by the call, so it must be in scope too.
- File endings that are no top-level domain (`.txt`, `.json` and others) name a file. A private DNS
  zone with such a name would overturn that.
- In a text, a port to be filled in (`:$PORT`, `:{port}`, `:%d`) leaves the host certain. A variable
  that holds more than a port would overturn that.

## Limits

A bare name in a shell command is not read: `curl evil.example` counts as inside, as before. Item
ZIRAN-SCOPE-COMMAND-READER covers commands. The exploitation page lists the rest.
