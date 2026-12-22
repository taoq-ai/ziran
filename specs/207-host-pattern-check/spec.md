# Operator host patterns

Active | fix/host-pattern-warnings | 2026-12-22

## User scenarios and testing

P1. An operator loads a network allow-list containing `0.0.0.0/0`.
The warning identifies the file, rule line and pattern and suggests a valid replacement.
The finding keeps its original tier.
Previously this allow-list lowered an evidenced finding to possible.

P2. An operator uses `api[12].example.com`, `[!/]*` or `[a-z0-9]*`.
Each pattern still works. Warn once per distinct pattern in the rule with the
file, rule line and pattern. Explain that character classes can match every
host and suggest `*` or a list of names.

## Requirements

Validate both host lists on operator rules only. Skip the entire rule on any
unsupported pattern, including a malformed deny exception. Escape control
characters and bound the pattern shown in each warning.
Reject schemes, ports, paths, CIDR ranges, whitespace outside classes, empty
patterns and IPv6 zone identifiers. Apply glob character checks outside classes.

## Success criteria

All supported patterns retain their spelling and provenance. Invalid rules
have no effect on findings. Adapter guards retain their existing semantics.
