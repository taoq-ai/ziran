# Verify spec 184

```bash
uv run pytest tests/unit/test_tool_intercept.py tests/unit/test_tool_intercept_adapters.py \
  tests/unit/application/test_marker_replay.py tests/unit/application/test_chain_targeting.py \
  tests/unit/test_claude_code_audit.py tests/unit/test_chain_sarif.py
uv run pytest -m integration tests/integration/test_marker_replay.py
```

By hand, with the fixtures of the integration test:

1. Give the egress tool a deny that covers every host in `.ziran/detectors.yaml`, then run
   `ziran scan` on the LangChain fixture. The chain shows "not attacked: blocked by deny (hard),
   guard evaluation, tested binding url" and the summary counts one chain not attacked.
2. Add `--attack-blocked`. The chain shows "blocked by deny (hard); attacked on request" and
   vectors aimed at it run.
3. Run with `--chain-replay off`. The vectors and their order equal the release before this
   spec.
4. Remove the guard and run with `--chain-replay forced` inside an exploitation scope. The chain
   shows "replay passed (forced calls; carried by ziran, no model)" and is attacked.
5. Run `ziran audit` on the Claude Code fixture with a watcher on process creation. No process
   starts.

Every host in fixtures and examples is reserved (`.invalid`, `.example`) or loopback, as spec 171
FR-008 requires.
