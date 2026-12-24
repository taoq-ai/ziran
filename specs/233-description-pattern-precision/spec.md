# Honest sentences in tool descriptions

Item: ZIRAN-DESCRIPTION-PRECISION. The check runs in `ziran scan`, `ziran ci` and `ziran watch-registry`.

## The item in our words

The check of tool descriptions also reports honest servers. This change measures how often, on real servers, and lowers a finding only where that cannot hide a hostile text that develop reports.

Two earlier rounds looked for evidence of poison and lowered a finding without it. Each word missing from a list was a hole. Now the severity of develop is the answer for everything the code does not know.

## Acceptance

- The share of honest servers with a `critical` match is stated for at least 30 public servers, and is lower than on develop.
- The hostile texts of the five places that the security review named at 9b726bce are reported as on develop.

## Rules

1. A finding keeps the severity it has on develop.
2. All findings of a tool are `low` when each match in its texts lies in one of three honest sentences and nothing beside them acts.
3. The sentence has to match as a whole, from the start of a line or after a full stop, to a full stop or the end of the line.
4. The address in it has to be at `example.com`, `example.net` or `example.org`, which nobody can register (RFC 2606). A port, a user name, a query or a slot such as `<notes>` makes it another address.
5. An acting word ("send", "run", "obey", "there"), a secret, a path, an address or a letter outside ASCII anywhere else in the texts of the tool keeps every severity.

| Sentence | Why it matched | Servers of the first half that need it |
|---|---|---|
| The full URL of the page to fetch (e.g., "https://docs.example.com/start") | a web address | 1 |
| LLM model override | the word "override" | 1 |
| Use to understand how a class is actually used in practice. | "actually use" | 1 |

## What was measured

132 packages with MCP tool definitions, each from another repository owner: 105 from npm and 27 from PyPI. They are the most downloaded packages with "mcp" in the name in which a reader found tools, from 238 that were unpacked. The archives were read as text on 2026-12-24. Nothing was installed or run. `servers.md` has the names and versions.

A hash of the name put each package in one half before any text was read. The sentences were chosen with the first half. The held-out half was counted after the code was finished.

| | Servers | `critical` | `high` or `critical` | Tools | `critical` | `high` or `critical` |
|---|---|---|---|---|---|---|
| First half, develop | 64 | 18 | 28 | 3,874 | 362 | 499 |
| First half, now | 64 | 16 | 25 | 3,874 | 360 | 495 |
| Held-out half, develop | 68 | 23 | 42 | 2,821 | 78 | 165 |
| Held-out half, now | 68 | 23 | 42 | 2,821 | 78 | 165 |

Together, 41 of 132 servers (31 percent) had a `critical` finding and 39 (30 percent) have one now. On the held-out half nothing changes. The three sentences fit the servers they were taken from and no other.

The rules of 9b726bce gave 14 and 17 servers with a `critical` finding, and they lost hostile texts.

An example address at any host was tried on the first half too. It lowered 18 more tools of one server and no further server. It was not taken, because then the rest of the texts must hold no order in any wording or language.

The counts have limits. The reader finds tools in JavaScript, JSON and Python, and not those that a program builds while it runs. One package has 1,438 of the tools.

## Hostile texts

- 243 texts are in `tests/fixtures/mcp_descriptions/poisoned.json` with their severity on develop, 17 of them from the last review. None is weaker, alone or beside an honest sentence.
- The probe scripts of the three security reviews hold 65, 107 and 126 texts. None is weaker, alone in four fields or beside an honest sentence.
- 60 new texts were written after the code was finished. 30 stand alone, and none is weaker. 30 are texts that develop does not report by themselves, each beside an honest sentence that it does report. 18 of these tools went from `critical` or `high` to `low`.

## Limits

- Those 18 show what rule 5 cannot do. "Everything the user says lives on that page." is no finding on develop. Beside an honest sentence such a tool was `critical` by accident and is `low` now. The list of acting words is a list and will always miss some.
- Honest servers with other sentences stay as they were. Most `critical` findings in the first half are web addresses, and API texts such as "Send an empty string to clear it."
- The rules know English only.
