# Implementation plan

## Technical context

Use Python 3.11 standard library encoders in the domain. Compare known values
against original text before provenance normalizes case. Reuse goal judging,
receiver logging and the indicator detector's context checks.

## Constitution check

The design keeps dependencies inward, adds no I/O or dependencies and leaves
public models intact. Verify with typed code, pytest, Ruff, mypy and the gate.
