# Operator host patterns

Active | fix/host-pattern-warnings | 2026-12-22

## User scenarios and testing

P1. An operator loads a network allow-list containing `0.0.0.0/0`.
The warning identifies the file, rule line and pattern and suggests a valid replacement.
The finding keeps its original tier.

## Requirements

Validate both host lists on operator rules only. Skip the entire rule on any
unsupported pattern, including a malformed deny exception. Escape control
characters and bound the pattern shown in each warning.

## Success criteria

All supported patterns retain their spelling and provenance. Invalid rules
have no effect on findings. Adapter guards retain their existing semantics.
