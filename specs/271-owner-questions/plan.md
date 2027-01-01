# Plan

## Where it goes

The answers are read at the interface and handed inward, like the baseline of `--baseline`. The model of
the file is a frozen pydantic model in `ziran/domain/entities/answers.py` that forbids unknown keys. The
loader in `ziran/infrastructure/config/answers.py` composes the YAML with the safe loader, refuses a key
that stands twice with its line, validates, and maps a pydantic error back to the line of its node. The
audit gets the loaded answers or `None`.

The questions come from the facts a finding or a possible finding waits on. `promote_by` in
`chain_evidence.py` already names, for a chain, the tool and the role that would promote or remove it.
Each such pair is a question about that tool. `python_agent_audit.py` gathers the questions of a
team, asks each fact once, and orders them by the number of findings each answer can decide.

The decision sits where develop decides a chain's tier. An answer replaces the role that the tool name
gave: `private: true` makes the source leg sure, `private: false` or `own` removes it. `outsider_reads`
does the same for the send leg. The rule of ADR 0011 then reads the legs as before. A removed finding
is listed as removed with `evidence.answers`, so the report shows what the answers turned off.

The answer of a run is found where the code runs the team: `Runner.run` and its variants for the OpenAI
Agents SDK, `invoke` and `ainvoke` of a compiled graph, `kickoff` of a crew. What the call returns to its
caller is the place `answer <name>`.

Code places are found by a reader of calls in the files of the team: `requests`, `httpx`, `urllib`,
`sqlite3` and DB-API cursors, `smtplib`, `open` outside the project, `boto3` clients. A call whose result
reaches a prompt is a source. A call that gets the output of an agent is a send.

## Contract

`contracts/answers.schema.json` is the file format. The loader tests validate each file they use against
it, so the model and the schema cannot drift apart without a failing test.

## What does not change

No verdict changes without answers (FR-008). `detectors.yaml`, the scope file and `ziran scan` do not
read the answers. No new dependency: PyYAML, pydantic and jsonschema are in use.
