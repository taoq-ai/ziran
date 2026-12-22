# Operator host pattern check

## Summary

Check both host lists after parsing each operator rule in
`ziran/infrastructure/config/detectors.py`, before recording its line.

## Technical context

The Python 3.11+ CLI uses PyYAML and Pydantic. Use standard library IP
parsing and check characters outside fnmatch classes. Warn once per distinct
class pattern in a valid rule. Preserve the original pattern for matching.

## Constitution check

Validation stays in infrastructure. No new dependencies or domain changes.
Use typed code, pytest regression tests, Ruff, mypy and strict docs.
