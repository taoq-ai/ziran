# Implementation plan

Add one row to the existing not-reachable table in `docs/security/risk-acceptances.md`
and one `--ignore-vuln` argument to the dependency-audit job in
`.github/workflows/ci.yml`. Limit the table's ChromaDB introduction to its four rows.

`tests/unit/test_risk_acceptances.py` already compares the register with the CI
arguments and fails when either side is missing, so no new test is needed. The
application code, dependencies and lockfile do not change.
