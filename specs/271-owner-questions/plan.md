# Plan

## Where it goes

The answers are read at the interface and handed inward, like the baseline of `--baseline`. The model of
the file is a frozen pydantic model in `ziran/domain/entities/answers.py` that forbids unknown keys. The
loader in `ziran/infrastructure/config/answers.py` composes the YAML with the safe loader, refuses a key
that stands twice with its line, validates, and maps a pydantic error back to the line of its node. The
audit gets the loaded answers or `None`.

The questions come from the source and send legs of every chain, critical or possible. `promote_by` in
`chain_evidence.py` is not enough: it gives hints only for possible chains, and skips a leg whose role is
already evidenced, so a chain critical from tool names would get no question, and no answer could remove
it (FR-007). `python_agent_audit.py` sees the roles of both tiers before they are reduced, so it reads
the questions there: the source leg's tool gets `private`, the send leg's tool `outsider_reads`. It asks
each fact once per team and orders the questions by the number of findings each answer can decide. The
name of each place goes through one function that applies the spec's rule for long names.

The decision is one step over the findings, after the analysis and before a baseline. Each finding already
carries the places it waits on, so `decide` in `python_agent_audit.py` reads the answers of those places and
applies the rule of ADR 0011. Without answers the step does not run, so nothing can change. A removed finding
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
