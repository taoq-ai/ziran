# Operator host pattern check

After each operator rule passes schema validation in
`ziran/infrastructure/config/detectors.py`, iterate over distinct patterns
from both host lists in order. Use one compiled regular expression to
identify likely mistakes. Log the file, rule line and pattern with `%.120r`.
Record the rule and line regardless of warnings.

Keep the check in infrastructure so the shared model, adapters and matcher
retain their behavior. Use pytest to verify warnings and loaded values,
then run Ruff and mypy.
