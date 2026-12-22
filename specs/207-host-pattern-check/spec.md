# Operator host patterns

Active | fix/host-pattern-warnings | 2026-12-22

## User scenarios and testing

P1. An operator loads a network allow-list containing `0.0.0.0/0`.
The warning names the file, the rule's first line and the pattern.
The rule still applies as written.

P2. An operator repeats `*:443` in both host lists of one rule.
Warn once for that pattern. Warn separately for each other suspicious
pattern in the rule and again if another rule uses the same pattern.

## Requirements

Check only operator `hosts` and `except_hosts`. Warn on an empty string,
whitespace anywhere, `/`, `%`, `[` or exactly one colon. Escape the pattern
with repr and limit its display to 120 characters. Explain that it may not
match as intended and suggest a host name, a wildcard such as `*.example.com`,
or a plain IP address without brackets, port, path or range.

## Success criteria

No host warning skips a rule, changes a pattern or affects a finding.
IPv6 addresses, IPv6 wildcards and names in any script load silently
unless they contain a warning trigger. Claude Code settings stay silent.
