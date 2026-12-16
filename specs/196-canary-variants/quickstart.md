# Verification

Run `uv run pytest tests/unit/test_canary_variants.py` and compare
`benchmarks/detection_regression.py --base-result` against a detection accuracy
result from the parent commit on the same fixtures.
