# Verify spec 186

```bash
uv run pytest tests/unit/application/test_stats.py tests/unit/application/test_stages.py \
  tests/unit/application/test_trials.py tests/unit/application/test_chain_status.py \
  tests/unit/test_chain_sarif.py tests/unit/test_ci_sarif_gate.py
uv run pytest -m integration tests/integration/test_stage_outcomes.py
```

What to look for by hand, on the LangChain fixture of the integration test:

1. `ziran scan ... --tools stub --trials 3 --output-dir ziran_results/186` writes a JSON result
   whose vectors hold `attempts`, `evidence.trials.stages` and `evidence.trials.rates`, with
   `sampling: "fixed"` and an interval labelled approximate.
2. The same scan with `--trials 1` still writes one record per vector under `attempts`.
3. The Markdown report shows, per chain, one line per stage, the counts, and "no interval:
   adaptive sampling" in place of an interval.
4. The SARIF file has `properties.stages` on listed results and
   `runs[0].properties.stage_tables` for the rest, and no prompt, reply, argument or guard text.
5. Load the result with the previous release: it loads.

Result files under `ziran_results/` are git-ignored. Do not copy numbers from a real scan into
the repository (G-12).
