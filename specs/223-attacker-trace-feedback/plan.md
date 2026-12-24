# Plan

- `ziran/application/attacks/turn_record.py` (new): `turn_record` writes a turn's section, or an empty
  string. `without_records` takes the sections out of a request again.
- `ziran/application/goals/judge.py`: `last_calls`, on top of `_repeats`.
- `ziran/application/attacks/campaign.py`: `_book` keeps what each reply listed. `_node` keeps the section of an answered node in
  `_Tree.records`, and `_request` adds it for each node on the path. It is written once, since every
  later request repeats it.
- `ziran/application/attacks/pair.py`: the loop keeps the last try's section and `_ask` adds it.
- `ziran/infrastructure/llm/attacker_cassette.py`: the second look-up.
- `ziran/domain/replies.py`: `SCOPE_REFUSED` moves here from `tool_intercept.py`, because the
  application layer now reads it.
- `ziran/domain/entities/attack_profile.py`: the profile versions.
- Docs: the attacker section of `attack-vectors.md`, and the changelog.

Considered and left out: masking the values, which the first three versions did. Each rule read text
that the rule before it had changed, so every fix opened a new leak, and no set of rules knows every
secret. The values are withheld instead, and the judge's request stays as it was.

Also left out: the calls in each node of the `campaign` evidence, which would change the
report. The attempt's own call log (`attempt_scope`) as the source of refused calls: it exists only
for in-process adapters, and the reply's output says the same.

`attack_executor.py`, `phase_executor.py` and `scanner.py` do not change. No dependency is added.
The constitution's rules on layers, types, tests and simplicity hold.
