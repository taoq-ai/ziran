# Verification

Run `uv run pytest tests/unit/test_authorization_detector.py -q`. Compare the
two input sizes in the review table with the same operation and fixed input
unit for each pattern. Time the 2 MiB cases separately from interpreter startup.
