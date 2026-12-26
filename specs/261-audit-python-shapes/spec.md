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
| 6. A list filtered by `t.name`, a loop that sorts by `t.name` | false row | false row, left out of this change |
| 7. A `return` in an `if` before the rest | false row | read right, named for a function that returns two different lists |
| 8. The next turn of a loop adds to the list of an agent | silent | read right |
| 9. Two lambdas on one line | silent for most pairs | read right |

## Rules

- FR-001: What is added in a block where the name got a new list after the agent was made is not a tool of that agent. When the new value can be the same list (`tools or [x]`, a call with arguments), it still counts.
- FR-002: `tools = tools + [x]` and `[*tools, x]` add to a list, as `append` does, but not for an agent that was made before.
- FR-003: What a value replaces and what is put into that value later are never held together. This holds for a value on any side, and not when a next turn of a loop or another method can add the first to the second.
- FR-004: What is added on a side and then replaced there is a gap with every other tool. A `break` or a `continue` on that side turns this off inside loops, since it can keep the list.
- FR-005: `return` ends its function. Nothing of its side reaches the rest, and the rest does not reach an agent on its side. In a loop, what an earlier turn added does reach an agent on its side, and what a later turn adds before its `return` reaches the agent of an earlier turn, unless each turn makes a new list. A `return` ends nothing when a `break` or a `continue` can come first, on its side or in the body of the loop, nor inside a `try` or a `with suppress(...)`.
- FR-006: The values under one key follow the same rules as the values of one name. Two uses are one key when they are the same text, number, constant or enum member, or the same variable that was not set in between. Two variables of one unpacking are two keys. A call is a new key each time. Two keys are apart only when the code shows that they differ, else what stands under the other key is a gap with the rest. A member of a class is known when its class body gives it one constant or `auto()`, and the class is defined once and no assignment sets it later. Two constants or members from a file that is not followed count as two keys. So do members that are equal only because something outside the class body changes a value: a base with its own `__new__` or `_generate_next_value_`, a metaclass, `__init_subclass__`, `setattr`, an assigned `__eq__`, a `:=` in the class body, or another class under the name `Enum`. Two `auto()` members of a `StrEnum` whose names differ only in case count as two as well.
- FR-007: Taken out. A test of `t.name` is not read, so a filtered list counts in full, as before. See "Why shape 6 is out".
- FR-008: What a loop adds to a list comes to the list of an agent in the next turn, unless that turn made a new list first.
- FR-009: Two lambdas on one line count as two tools. Two functions with one name, such as those of a `try` and its `except`, still count as one.
- FR-010: A gap about two sides of the agent's own list fails no baseline when a recorded combination of that agent is gone. A gap in the body of a tool, or any other gap, still does.
- FR-011: Several `return`s that are all made from one list are read as the sides of an `if`: the list or dict itself, a sum with it, a copy or a filter of it, or a call that gets it. A helper that two `return`s call does not make them one list. An early `return` of the list while it is empty is no gap when the function fills that same list.
- FR-012: No limit on size, steps or time is raised.
- FR-013: An agent that holds a combination in some run, and has a row for it on develop, is never silent here. Its row becomes a message only when the code does not show that the row is true. Held for the 183,024 loop programs of a grid, and for the 62,001 programs of a grid of dict keys. A small part of each is a test. The known exceptions are the keys that FR-006 counts as two although they can be equal.

## Why shape 6 is out

The first version read a filter by `t.name`. It made agents silent that hold the combination: `t.name in "a,b"` tests a part of a text, and `EXCLUDED.discard(...)` changes the names after they were set. Neither is seen without following each use of the names. A false row that a user can see is better than a combination that nobody sees, and no acceptance line needs this shape.

## How this fails

- A list that an agent does hold is taken for a replaced one, and a true combination becomes silent. Random programs were run and compared with the audit, and each case that was found is a test.
- A long file of one shape takes quadratic time before a limit counts it. Three such files have a test.
- An unchanged agent fails a run with a baseline because its false row is now a message. FR-010 has a test.

## Assumptions

- `ROLES[role]` beside another key that can be the same one is a gap, where develop added up all keys and gave a row. Users who see the gap where they had a true row would overturn this.
- An agent that gains a gap about two sides while it loses a recorded combination passes a run with a baseline. A person can hide a new pair of sides that way, but no row of it: the message stays in the report. A wish to gate on such messages would overturn this.
- `with suppress(...)` is the one context manager that is taken to hold back an error. Another common one would be added to it.

## Limits

These still give a false row, and the guide lists them:

- both sides of an `if` replace the list after the agent was made, and a later line adds to it,
- a `raise`, a `break` or a `continue` before the rest, and code after them that never runs,
- a list that is replaced or returned inside a `try` or a `with suppress(...)`,
- an agent in a loop with the list of the turn before, when the turn ends with a new list and a sum,
- two keys that can be the same one, when the list of one of them has all the tools,
- `ROLES[t.name].append(t)` in a loop,
- a list that is filtered or sorted by the names of the tools,
- a copy of a list that is handed to an agent before the first list grows.

400 or more blocks that each replace one list and add to it are now cut as too large. 200 are read.
