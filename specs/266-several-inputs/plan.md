# Plan

One function builds the body, and every reader calls it. The model moves to a module of its own, because
`target.py` has 840 lines.

| File | Change |
|---|---|
| `ziran/domain/entities/rest_config.py` | New: `RestConfig` moved from `target.py`, with `body`, `inputs`, `attack_input`, their checks and `request_body()` |
| `ziran/domain/entities/target.py` | Imports the model. Refuses `rest.body` with another protocol. `load_target_config` takes the protocol and the input of the command line, so they are checked with the file |
| `rest_handler.py`, `sse_handler.py`, `poc/generator.py`, `purpose_profile.py`, `redirect_guard.py` | Use the function, and count the new keys as held values |
| `domain/interfaces/adapter.py`, `http_adapter.py` | `attack_input`, None unless the file has a body |
| `scanner.py`, `checkpoint.py`, `scan_cache.py`, `result_builder.py` | Record the input, refuse a resume with another one, and put it in the cache key |
| `domain/entities/ci.py`, `cicd/gate.py`, `cicd/sarif.py` | The content hash and the SARIF message |
| `interfaces/cli/` | `--attack-input`, the line in each report, the input of the result for `ziran poc` |
| Docs | Guide section, example file, CLI reference, changelog, decision 0010 |

Order: the failing tests for the model, then the model; the loopback tests, then the readers; resume and
cache; reports, PoC and CI; docs; then each guard reversed in a copy.

The byte comparison with develop runs both trees against the same server with five example files. It is a
one-time check. The tests of the handler and of `extra_body` hold the old bytes from then on.
