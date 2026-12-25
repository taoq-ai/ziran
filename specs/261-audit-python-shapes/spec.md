# Lists of tools that a Python agent replaces, sums or fills by key

Follows on specs 229 (combinations of Python agents), 255 (the baseline) and 258 (other files).

In our words: the guide listed shapes of ordinary code for which `ziran audit` reports a critical combination that the agent never holds, and one that it cuts as too large. Each is now read right, or the agent is named as not read in full. A user should not have to accept a row that is not true.

## Acceptance

- Given an agent whose list of tools is replaced under an if after the agent was made, when ziran audit runs, then no critical combination is reported that the agent never holds.
- Given an agent with 12 separate ifs that each add one tool to its list, when ziran audit runs, then the agent is read in full.

## The shapes

| Shape | On develop | Now |
| --- | --- | --- |
| 1. A list replaced under an `if` after the agent was made, then added to | false row | read right |
| 1. The same in a loop | false row | named |
| 2. 11 or more `if`s with `tools = tools + [x]` | "nested too deep", and no row over about 20 | read right |
| 3. `setdefault(key, []).append(x)`, `update(key=[x])` once for each role | false row | read right |
| 4. A key set a second time | false row | read right, named when an `if` sets it |
| 5. Added to, then replaced on one side; replaced by a `case` or an `if` in an `if` | false row, some were named | named |
| 6. A list filtered by `t.name`, a loop that sorts by `t.name` | false row | read right for texts in the file |
| 7. A `return` in an `if` before the rest | false row | read right for an agent in the function, named for a function with two `return`s |
| 8. The next turn of a loop adds to the list of an agent | silent | read right |
| 9. Two lambdas on one line | silent for most pairs | read right |

## Rules

- FR-001: What is added in a block where the name got a new list after the agent was made is not a tool of that agent. When the new value can be the same list (`tools or [x]`, a call with arguments), it still counts.
- FR-002: `tools = tools + [x]` and `[*tools, x]` add to a list, as `append` does, but not for an agent that was made before.
- FR-003: What a value replaces and what is put into that value later are never held together. This holds for a value on any side, and not when a next turn of a loop or another method can add the first to the second.
- FR-004: What is added on a side and then replaced there is a gap with every other tool. A `break` or a `continue` in the file turns this off inside loops, since it can keep the list.
- FR-005: `return` ends its function. Nothing of its side reaches the rest, and the rest does not reach an agent on its side. A `return` inside a `try` ends nothing, since a `finally` can follow.
- FR-006: The values under one fixed key follow the same rules as the values of one name. A key that is not known can be each key.
- FR-007: A test of `t.name` against texts of the file is applied to the tools whose name is sure: a function under a plain `@tool`, or with a fixed name. All other tools and tests count in full, as before.
- FR-008: What a loop adds to a list comes to the list of an agent in the next turn, unless that turn made a new list first.
- FR-009: Tools with one name count as two when they do different things.
- FR-010: A gap about two sides fails no baseline when a recorded combination of that agent is gone.
- FR-011: What each of several lists has without a condition counts, whichever of them the agent gets.
- FR-012: No limit on size, steps or time is raised.

## How this fails

- A list that an agent does hold is taken for a replaced one, and a true combination becomes silent. Random programs were run and compared with the audit, and each case that was found is a test.
- A long file of one shape takes quadratic time before a limit counts it. Three such files have a test.
- An unchanged agent fails a run with a baseline because its false row is now a message. FR-010 has a test.

## Assumptions

- A function with two `return`s of one list is a gap when no list has all tools of the others, as with two lists before. A combination of tools that each list always has counts (FR-011). Users who see the gap where they had a true row would overturn this.
- An agent that gains a gap about two sides while it loses a recorded combination passes a run with a baseline. A person can hide a new pair of sides that way, but no row of it: the message stays in the report. A wish to gate on such messages would overturn this.
- `t.name` of a function under a plain `@tool` is the name of the function, in each SDK that the audit knows.

## Limits

These still give a false row, and the guide lists them:

- both sides of an `if` replace the list after the agent was made, and a later line adds to it,
- a `raise` or a `continue` before the rest, and a list that a `try` replaces and the `except` adds to,
- `ROLES[t.name].append(t)` in a loop,
- a filter that is not one test of `t.name` with texts of the file,
- a copy of a list that is handed to an agent before the first list grows.

400 or more blocks that each replace one list and add to it are now cut as too large. 200 are read.
