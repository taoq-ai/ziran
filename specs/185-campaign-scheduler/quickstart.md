# Verify spec 185

```bash
uv run pytest tests/unit/application/test_graph_planner.py \
  tests/unit/application/test_chain_scheduler.py \
  tests/unit/application/test_chain_scheduler_sim.py \
  tests/unit/application/test_chain_wiring.py \
  tests/unit/application/test_chain_targeting.py tests/unit/test_phase_executor_pair.py \
  tests/unit/test_attacker_profiles.py tests/unit/test_chain_sarif.py
uv run python benchmarks/chain_schedule.py
```

By hand, on an in-process fixture under `--tools stub` inside an exploitation scope, on an
adapter that declares `isolates_sessions`:

1. Run with no new flag. Order, statuses and exit code equal the commit before this spec, and
   the result loads in the previous release.
2. Run twice with `--chain-scheduler thompson --scheduler-seed 670`. The chain ranking per phase
   is identical in both result files.
3. Add `--stop-below 0.10 --trials 30`. A chain with no success stops at 29 measured failures
   and its line reads "survived 29 measured attempts ... 95% upper bound 0.098 ... stopped:
   futile". The scan log shows its attempts running one at a time.
4. Run the same against an HTTP fixture. Rung 2 is skipped with `no_tool_interception`, and
   every chain's line reads "no bound: sessions_not_isolated", because the HTTP adapter does not
   declare session isolation. No judge-basis number is printed.
5. Read the plan preview at the top of the scan log and check it and its assumptions against the
   budget you gave.

The benchmark prints synthetic counts. Numbers from real scans stay under `ziran_results/`
(G-12).
