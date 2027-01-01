# 0011 Owner answers: where they live and what they decide

Accepted for the build on 2027-01-01. The file format becomes a public interface at the first release that
reads it: answer files in other people's repositories depend on it. Spec: `specs/271-owner-questions/`.

## Context

Whether a team of agents leaks is often decided by facts outside its code: whether what a tool gives is
private, and whether an outsider reads where the data goes. `ziran audit` cannot see these facts. It will
ask the owner about each place a team reads from or sends to, and decide from the answers. Two things have
to be chosen: where the owner writes the answers, and which answers make a finding critical.

A place is something a team reads from or sends to: a tool, the answer a run gives back to its caller, and
later an outside call of the team's own code. The audit prints each place with a stable name, and the owner
copies that name.

## Where the answers live

### A. A `deployment` section in `.ziran/detectors.yaml`

- What a user writes: under `deployment`, the name of an agent, then `read_by` and `written_by` (`outsider`,
  `insider` or `nobody`) and `tools`, a map from tool name to `private_data`, `untrusted_content` and `egress`.
- How ziran reads it: the loader of `.ziran/detectors.yaml` composes the YAML, refuses a key that stands
  twice with its line, and maps the section onto a model that forbids unknown keys.
- How a wrong value is refused: `DetectorConfigError` names the file and the field. `ziran audit` today
  warns on an invalid `detectors.yaml` and goes on with defaults, so a wrong answer would also drop the
  thresholds and guards of the same file, unless the audit learns to stop for this one section.
- Cost of a change after a release: high. The thresholds model forbids unknown keys, so an older ziran that
  reads a file with the new section treats the whole file as invalid and drops its guards. Every later
  change to the answers reaches `ziran scan` too, which reads the same file. The section keys answers by
  agent and tool name, so the outside calls of plain code have no key. Adding them later changes its shape.

### B. A file of its own, `.ziran/answers.yaml`

- What a user writes: `version: 1` and `places`, a map from a place name, copied from the audit's
  question, to the facts about it: `private` (`true`, `false` or `own`) and `outsider_reads` (`true` or
  `false`). A fact nobody knows is left out.
- How ziran reads it: a loader of its own, read by `ziran audit` only, from `--answers PATH` or by default
  `.ziran/answers.yaml` in the working directory, the place of `detectors.yaml`. The schema is
  `specs/271-owner-questions/contracts/answers.schema.json`.
- How a wrong value is refused: the audit exits non-zero and writes no report. The message names the
  file, the line and the allowed values. A place named twice is refused with the line of the second. A
  place the team does not have is listed as unused, and the audit goes on.
- Cost of a change after a release: low. An older ziran does not read the file, so it decides as without
  answers. `version` lets a later ziran read an old file, or refuse it by name. A new fact or a new kind
  of place is an addition. A changed place name leaves the old answer unused, and the report lists it.

### C. The organisation profile of issue #709, in the exploitation scope file

- What a user writes: an `organisation` section in the scope file: data classes with the roles that may
  read them, external parties, entry points with owners, and bindings from tools to data classes.
- How ziran reads it: the scope loader of exploitation mode (`ExploitScope`), which forbids unknown keys and
  needs `operator`, `targets` and `sinks`, then a linter for ids, bindings and predicates.
- How a wrong value is refused: `ScopeError` names the field, and the scan does not start.
- Cost of a change after a release: highest. The profile is not built yet, so the answers would follow a
  larger design made for attack planning. An owner who only audits would have to write an exploitation
  scope. The profile describes data classes and roles, so each place needs a binding before it can be
  answered, and every change to the format reaches exploitation scans too.

Taken: B. It is the only option that an older ziran ignores without harm, and the only one whose names
can cover a place of plain code. The profile of #709 can later fill answers from its data classes. The
answers file stays the one format the audit reads.

Answers can make a finding critical, and they can remove one. An answer file is therefore the owner's
input, like a baseline. The report names every answer that decided a finding, so an answer that hides a
finding shows in review.

## Which answers make a finding critical

| Rule | For | Against |
|---|---|---|
| 1. A place is private, and an outsider reads a place the data can reach | It needs two facts an owner knows. It covers the leak where nobody outside writes anything, such as a report with private data mailed outside | A place answered as private as a whole, when the code keeps one harmless field of it, makes a false alarm |
| 2. Rule 1, and an outsider writes the input | The lethal trifecta in full | A leak needs no attacker when the team itself sends private data outside. On development data this term removed such leaks and almost no false alarm |
| 3. Rule 2, within one agent or agents linked by a hand-off | Data moves only along agents that share it | The answers do not say which agent holds a place, so it could not be scored from them. It keeps rule 2's term |

Rules 1 and 2 were scored per team on the answers and the known outcomes of development teams, in a note
kept outside this repository. Rule 3 was not scored, only bounded: it makes a subset of rule 2's teams
critical, so it finds no more leaks than rule 2.

Taken: rule 1, applied to the places of one finding. The term of rule 2 cost leaks and bought almost
nothing. The scope of rule 3 holds without a rule of its own: a finding already covers one agent or the
agents linked to it, so rule 1 over the places of a finding is rule 3 without rule 2's term. That
per-finding form is not measured yet, since the scores are per team. A new locked test on teams that no
one has seen measures it. `own` as an answer is not private: it stands for the data
of the person who asks. The false alarms of rule 1 come mostly from how fine a place is, so a code place
names the field when the code keeps one.

## Consequences

- The audit asks only what the rule waits on: `private` and `outsider_reads`. "Does an outsider write the
  input" is not asked and has no key. It can come back as an addition when a rule needs it.
- A finding that the answers rule out is removed, with the answer as its reason. Without answers, no
  finding changes.
- Place names are part of the interface. One changes only in a major release, and the audit lists every
  answer it cannot match.
