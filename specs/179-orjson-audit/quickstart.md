# Verify the acceptance

Run `uv run pytest tests/unit/test_risk_acceptances.py`. A missing, extra, or
duplicate suppression fails the drift check. Advancing UTC past a revisit
date fails the deadline check. Run the dependency export and pip-audit
steps from the `dependency-audit` CI job to verify the locked dependencies.
