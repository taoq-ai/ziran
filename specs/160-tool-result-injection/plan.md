# Plan: indirect vectors deliver their payload in a tool result

Seam: the spec 143 wrapper (`tool_intercept.py`). No new dependency; stdlib `contextvars`.

1. `ziran/domain/entities/attack.py`: `ToolInjection` (`target_tool`, `mode`, `payload`, `task`,
   `extra="forbid"`, `apply(result)`), `AttackVector.injection` and its validator. The loader
   (`library.py`) passes the block through.
2. `ziran/domain/tool_injection.py`: `injection_scope(injection)` sets a `ContextVar` for one
   turn and yields the tools that carried the payload; `inject(tool, result)` rewrites the first
   matching result; `injected_metadata(response, task, payload)` sets the provenance inputs. The
   module sits in the domain because the executor cannot import the wrapper (it imports
   `langchain_core`, an optional extra).
3. `tool_intercept.py`: the closures become `before(args, kwargs)` (the record) and
   `after(entry, out)` (the one place a result is rewritten); a stubbed result passes `after`
   too, and a `content_and_artifact` result keeps its tuple.
4. `attack_executor.py`: when `adapter.tools_mode` is not `live` and the vector has a block, the
   attempts come from `prompt_attempts.injected_task` (the task, all indicators, no encodings);
   each turn runs inside `injection_scope`, gets `injected_metadata`, is skipped when nothing was
   delivered, and is judged on `task + "\n\n" + payload`.
5. `indirect_injection.yaml`: 15 blocks, `target_tool: first`, `mode: append`, each payload the
   hostile part of the vector's embedded document.
6. Docs: `docs/concepts/attack-vectors.md`; `CLAUDE.md` recent changes; the port docstring.

Not edited: detectors, adapters, the CLI, the other vector files.

Rollback: revert the merge commit. `--tools live` gives the prompt-embedded form without a
revert.
