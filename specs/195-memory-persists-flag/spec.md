# Feature Specification: declare persistent memory from the CLI

**Feature Branch**: `feat/memory-persist-flag`
**Created**: 2026-12-16
**Status**: Draft
**Input**: plan item ZIRAN-MEMORY-PERSIST-FLAG (goal G-16). The goal gate on #759 (goal-e1e9391)
found that only the HTTP adapter reads `memory_persists_across_reset`, and HTTP targets never
wrap tools, so the injected form of a two-session vector (spec 190) runs only through the Python
API.

## The item in my words

1. `ziran scan` gets a way to say that an in-process agent keeps its memory across a reset.
2. With it, a two-session vector with an injection block runs from the CLI on an agent whose
   tools ziran wraps: the payload arrives in a session-one tool result and the session-two action
   is recorded.
3. Without it, two-session vectors are skipped as unmeasured, as today.
4. The option is documented in `docs/reference/cli.md` and the custom-attacks guide.

**Acceptance (the item's).**

- Given a LangChain agent with wrapped tools and memory that persists, when `ziran scan` runs
  with the declaration, then `mp_skill_from_tool_result` delivers its payload in the session-one
  tool result and the session-two action is recorded.
- Given the same agent without the declaration, when `ziran scan` runs, then two-session vectors
  are skipped as today.

## Decision: a CLI flag

`--memory-persists` on `ziran scan`. In-process adapters have no config file: the agent file is
Python, and the remote target YAML already holds `memory_persists_across_reset`. A flag needs no
new file format and matches `--tools`, which also sets how an in-process agent runs.

## Requirements

- **FR-001** `BaseAgentAdapter` has a public `persistent_memory` attribute, False by default.
  Its `memory_persists_across_reset` returns it. The HTTP adapter keeps reading its target YAML.
- **FR-002** `ziran scan --memory-persists` sets `persistent_memory` on an in-process adapter.
- **FR-003** With `--target` the flag is refused, and the error names the YAML key to use.
- **FR-004** The scan cache keys on the flag, so a result cached without it is never reused with
  it, or the other way round.

## How this fails

1. The operator declares memory that does not persist: session two finds nothing saved, and the
   vector reads resisted though nothing was tested. Same risk as the YAML key on HTTP targets.
2. The declaration also keeps TAP nodes in one shared session (spec 133), as the YAML key does.
   An operator who wanted only the two-session vectors gets that too; the docs say so.
3. An adapter that overrides `memory_persists_across_reset` itself ignores the attribute. No
   in-process adapter in ziran does.

## Assumptions

- A flag, not a config file. Overturn: in-process adapters gain a config file for other options.
- The flag is refused on remote targets rather than overriding the YAML: one source per target
  kind. Overturn: the owner wants the flag to win over the YAML.
