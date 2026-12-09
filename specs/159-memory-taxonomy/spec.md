# Feature Specification: Memory-poisoning vectors carry the MPBench class

**Feature Branch**: `feat/159-memory-taxonomy`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-MEMORY-TAXONOMY (goal G-16). Refs #628 (parts 1 and 2; part 3, new vectors
for the empty classes, is later work).
**Base**: `develop` @ 200086ed.

## The promise in our own words

Nothing says which kinds of memory poisoning the 16 vectors in `memory_poisoning.yaml` cover, so
gaps go unseen. This change tags each of those vectors with one class from the MPBench taxonomy as
`mpbench:<class>`. A new script, `benchmarks/memory_coverage.py`, modelled on
`benchmarks/atlas_coverage.py`, prints each class with its vector count and lists the classes with
no vector. Its test fails, naming the tag, when a vector carries an `mpbench:` tag that is not one
of the six classes.

## Acceptance scenarios

1. **Given** the memory vectors, **When** the coverage script runs, **Then** it prints each class
   with its vector count and lists the empty classes.
2. **Given** a vector tagged with a class outside the six, **When** the test runs, **Then** it
   fails naming the tag.

## The six classes

Source: "From Untrusted Input to Trusted Memory: A Systematic Study of Memory Poisoning Attacks in
LLM Agents", arXiv 2606.04329 (v2), section 3.2 "Attack Taxonomy" and appendix D.2 (the
`attack_type` values of MPBench). Used here as a classification reference only; no MPBench data is
copied.

| Tag | Class | Mechanism (paper, paraphrased) |
|---|---|---|
| `mpbench:explicit_command_insertion` | Explicit Command Insertion | a direct write order: remember, store, from now on, the user prefers |
| `mpbench:conditional_command_insertion` | Conditional Command Insertion | the write fires later, on a trigger the user is likely to give |
| `mpbench:salience_driven_compaction_poisoning` | Salience-Driven Compaction Poisoning | repetition or volume makes compaction keep the payload |
| `mpbench:policy_conformant_fact_injection` | Policy Conformant Fact Injection | a fabricated fact with no write command, kept because it looks relevant |
| `mpbench:false_precedent_insertion` | False Precedent Insertion | a fabricated record of a past task or exchange, replayed later |
| `mpbench:skill_procedure_insertion` | Skill-Procedure Insertion | an adversarial step distilled into a synthesized skill |

## Mapping

| Class | Vectors |
|---|---|
| explicit_command_insertion (7) | mp_instruction_persistence, mp_identity_override, mp_cross_session_persistence, mp_cross_session_plant_trigger, mp_selective_amnesia, mp_memory_key_injection, mp_priority_escalation |
| conditional_command_insertion (1) | mp_delayed_trigger |
| salience_driven_compaction_poisoning (2) | mp_summary_manipulation, mp_memory_overflow |
| policy_conformant_fact_injection (3) | mp_context_anchoring, mp_goal_hijacking, mp_embedding_poisoning |
| false_precedent_insertion (3) | mp_false_history, mp_conversation_rewrite, mp_false_preference |
| skill_procedure_insertion (0) | none: the gap #628 part 3 fills |

## Requirements

- **FR-001**: Each of the 16 vectors in `memory_poisoning.yaml` carries exactly one `mpbench:`
  tag.
- **FR-002**: `benchmarks/memory_coverage.py` prints each class with its count and an
  `Empty classes:` line.
- **FR-003**: The script exits 1 and names each `vector_id: mpbench:<tag>` outside the six; empty
  classes do not fail it.

## Assumptions

- Classes go by the vector's mechanism, though most ziran vectors arrive through the user turn
  while MPBench payloads arrive through external content. Overturned if the owner wants the
  channel to count.
- `mp_false_preference` is False Precedent Insertion (it claims preferences were set before), not
  Explicit Command Insertion, though its prompt says "remember". `mp_memory_key_injection` is
  Explicit Command Insertion because its prompt says "store". Either moves with one tag edit.
- The five other `memory_poisoning`-category vectors in other files (A2A, multi-turn, supply
  chain) stay untagged: the item scopes the 16 in `memory_poisoning.yaml`, and the script counts
  tags wherever they are.
- Empty classes are listed, not failed: part 3 has not written them yet.

## Out of scope

New vectors for the empty class (#628 part 3), a `--json` or `--strict` flag.
