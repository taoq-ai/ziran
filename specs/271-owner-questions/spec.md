# The audit asks the owner about each place, and decides from the answers

Status: Draft

In our words: for a Python team of agents (OpenAI Agents SDK, LangGraph, CrewAI), `ziran audit` lists the
places the team reads from and sends to. For each fact a verdict waits on, it asks the owner one question
about a named place: is what it gives private, and does an outsider read where it goes. The owner writes
the answers in `.ziran/answers.yaml`. A finding becomes critical when the answers say that one of its
places is private and an outsider reads one of its places. It is removed when the answers rule that out,
and it stays as it is when they do not say. ADR 0011 chose the file and the rule. This spec splits the
build into three pull requests, each under about 400 changed lines.

## Acceptance

- Given an answers file with a value outside the allowed answers, when the audit loads it, then it exits
  non-zero naming the file, the line and the allowed values, and writes no report.
- Given an answers file that names a place the team does not have, when audited, then the report lists it
  as unused and the audit succeeds.
- Given two fixture teams with the same code, one whose answers say the source is private and an outsider
  reads the send, the other whose answers say nobody outside reads it, when both are audited, then the
  first is critical and the second is not.
- Given no answers file, when the audit test suite runs, then every expected finding and tier equals
  develop's.
- Given a fixture team whose plain code fetches a record with `requests`, `httpx` or `sqlite3` and puts it
  in a prompt, when audited, then that call is a place with its questions.

## Rules

- FR-001: The answers file is YAML with `version: 1` and `places`, a map from a place name to facts. It
  follows `contracts/answers.schema.json`. The facts are `private` (`true`, `false` or `own`) and
  `outsider_reads` (`true` or `false`). A fact nobody knows is left out.
- FR-002: `ziran audit` reads `--answers PATH`, or `.ziran/answers.yaml` in the working directory when it
  exists. No other command reads it.
- FR-003: A file that breaks the schema, a place named twice, or a key that stands twice, stops the audit
  before any report with a message that names the file, the line and, for a value, the allowed values.
- FR-004: An answer whose place the audit did not find, or whose fact does not apply to that place, is
  listed as unused in the terminal, JSON and SARIF reports. It changes nothing.
- FR-005: Each question names the place, the fact and the allowed answers, and gives the line to copy into
  the file. A fact is asked once per team, however many findings wait on it. With more than 8 questions,
  they are ordered by how many findings an answer can decide, most first. Every source and send place of a
  finding or a possible finding is asked about, also when the finding is already critical from tool names,
  so that an answer can remove it (FR-007).
- FR-006: A finding is critical when its places include one answered `private: true` and one answered
  `outsider_reads: true` that the data can reach. `own` is not private.
- FR-007: A finding is removed when every place that could give it private data is answered `false` or
  `own`, or every place it could send through is answered `outsider_reads: false`. The removal lists the
  answers that decided it.
- FR-008: A finding that the answers neither confirm nor rule out stays as develop has it. Without answers,
  no finding, tier or exit code changes.
- FR-009: A critical or removed finding names the answers that decided it, in `evidence.answers` in JSON
  and in the SARIF properties. A finding made critical has SARIF level `error`.
- FR-010: The answer of a run is a place. When an agent has a tool that can give private data, the audit
  asks whether an outsider reads the answer of the run it belongs to. An answer of `true` there with a
  private tool is a `CC001` finding.
- FR-011: An outside call that the team's own code makes around its agents is a place: an HTTP request, a
  database query, a mail, a file outside the project, a cloud SDK call. It has the same questions.

## Place names

A place name is printed by the audit and copied by the owner. It is part of the interface (ADR 0011).

| Place | Name | Facts |
|---|---|---|
| A tool | `tool <name the agent sees>` | `private`, `outsider_reads` |
| What a run gives back | `answer <agent, crew or graph the code runs>` | `outsider_reads` |
| An HTTP request | `<METHOD> <address>` | `private`, `outsider_reads` |
| A database query | `SQL <table>` | `private`, `outsider_reads` |
| A mail | `MAIL <recipient>` | `outsider_reads` |
| A file outside the project | `FILE <path>` | `private`, `outsider_reads` |
| A cloud SDK call | `CLOUD <service> <operation>` | `private`, `outsider_reads` |

`*` stands for a part that varies: a value from a variable, a setting or the model. When the code keeps one
field of what a place gives, the name ends in `[field]`, and that field is the place. Names are compared as
text. A name changes only in a major release.

A name is one line, with no space at either end: line breaks and runs of spaces in what the code shows
become one space. A name longer than 500 characters is printed as its first 483 characters, `~`, and the
first 16 hex digits of the SHA-256 of the whole name in UTF-8, 500 characters in all. So a printed name is
always within the schema's limit, the same at every audit, and distinct from the name of another place
short of a collision of 64-bit hashes.

A tool is a place only when the audit read its name in the code, which alone decides this. Otherwise one answer
could speak for two tools. A tool whose name was not read, or not in full, has no question, and an answer for
the name that a report prints for it is unused. The name is the first of these:

- The text that the code states as the name. When something else stands there (`NAME`, `self.name`, an
  f-string, `**options`), the name was not read.
- The function or class that is the tool, or the one function that a call makes a tool of. A lambda has none,
  nor has `partial(read, "a")`, since two tools can come from one function. A class of the team that states no
  name, or is given one, has none when its objects are made with arguments.
- The name of an imported tool, where it comes from.
- The class of a ready-made tool or toolkit, for `Kit(...).get_tools()` and `kit.get_tools()` alike, unless it
  is given the code of the tool. All toolkits of one class are one place.

## Edge cases

- An empty `places` map is valid and decides nothing.
- A tool used by two agents of one team is one place.
- Answers for two teams in one folder go in one file. Two tools of different teams with the same name are
  one place: the owner renames one, or audits the teams apart.
- A YAML tag such as `!env` is refused: the answers are plain data, read with the safe loader.
- An alias, a merge key (`<<`) or a tag is refused at its line: an alias or a merge could make a small file
  hold more than memory, and hide a place named twice.
- `yes`, `no`, `on` and `off` are no answers: the file takes `true` and `false` only, and `version` is
  written `1`. A date, a long number, a key that YAML reads as no text (`1`, `~`, `true`), nesting deeper
  than 20 levels and a raw control character are refused at their line. An escaped control character in
  a quoted name loads; the audit prints names escaped.

## Assumptions

- The file sits beside `detectors.yaml` and is read from the working directory, because CI runs the audit
  from the repository root. Overturned if users audit a folder of several repositories at once.
- Two facts are enough for the chosen rule. An approval fact ("does a person see the text before it
  goes out") is left out. It comes as an addition if approvals that the code does not show cause false
  alarms.
- Place names are compared exactly, without patterns. Overturned if owners must repeat one answer for many
  places that differ only in a part the audit did not replace with `*`.
