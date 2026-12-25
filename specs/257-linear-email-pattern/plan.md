# Implementation plan

Branch `fix/linear-email-pattern` implements [the spec](spec.md).

## Technical context

Use Python 3.11+ standard regular expressions in the application detectors. Test
the existing consumers with pytest before changing a pattern. Compare counts
and substitutions against the previous expressions and time each response
pattern under a process deadline. Keep scoring and benchmarks unchanged.

## Constitution check

Before and after design, dependencies stay within the application layer.
No new interface, storage, I/O or package is needed. Run lint, format, strict
type checks and the non-integration suite.
