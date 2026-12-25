# Guards of one agent, follow-ups

The item in our words: a guard that names one agent changes the findings of that agent and no others, and an operator can see when such a guard, or the split it causes, had no effect. This follows on `specs/181-handoff-edges/`.

## Acceptance

- Given a 30-agent ring with shared tools and one agent-scoped guard, when the chain search runs, then rows are split only between owner pairs whose guards differ and no foreign guard is listed.
- Given a guard whose agent is not in the graph, when a scan or audit runs, then a warning names that agent and no finding is hidden.
- Given two agents where one holds `tool_send_*` that needs permission, when the chain search runs, then the other agent's `send_email` carries no approval guard.
- Given a graph capped only by owner splitting, when the status is printed, then the message names the cap and does not say 0 findings left out.

## The split

A cycle or a chain over graph edges names tools, and several agents can hold them. Two pairs of owners are in one group when the same agents' guards read the same tools of the chain, counting the network tool behind a code tool's egress. Each group is one row. The member with the strongest proof stands for it, so the tier is the one the strongest single row had.

`evidence.scope`, and with it the chain key and the suppression, says what the group shares. A `*` is an end that its pairs do not share:

| Group | Scope |
|---|---|
| one pair | the pair, as before |
| several pairs without a guard that counts for the group | `*\|*` |
| several guarded pairs with one source or sink owner | that owner and a `*`, such as `*\|w3` |
| several guarded pairs that share neither, or whose scope another group has | split into its pairs, as before |

An agent whose name is a star is written `%2A`, in the scope and in the chain key, so it is never read as a group.

Two edges of one cycle can give rows with the same tools, type and scope, and only one of them is kept. A `*\|*` row never lists an agent's guard, so the pairs without a guard keep a row that shows none. Any other scope with a star belongs to the first group that takes it, for all edges of one analysis: a later group with other guards is split into its pairs.

A suppression saved for one pair, or for the finding without a scope, matches no group. The finding then shows again.

A guard without an agent on the network tool behind a code tool counts for each sink owner that relies on that tool, because another owner can rely on another one.

## The warning

One line per agent, as plain text. A scan knows the agents in its graph. An audit knows the session, the agents, the skills, the agent types of forked skills and the agents in Python files. It applies guards to Claude Code definitions only. A trace analysis knows the agents of its sessions. The guard stays in the evidence and still applies to nothing.

## The approval guard

A tool id is literal, so it is escaped. The guard names the agent when the topology gives the tool one holder. The flag belongs to the tool, so a tool of several agents asks in each of them and the guard names none.

## How this fails

- A merged row hides the evidenced pair behind a possible one. A test holds a group with both.
- A saved suppression hides a pair it was not saved for. A group's scope holds a star, which no earlier scope has. Tests run `ziran ci` with a suppressions file on the rows with and without the grouping.
- A guarded row of another edge replaces the row of pairs without a guard. A property test on generated cycles checks each pair.
- The import reads adapter guards before the structure, as before, and stores them after it. An adapter whose guards fail still gets its approval guards.

## Out of scope

- A middle tool that neither end holds is still read with its first holder's guards.
- "0 findings left out" stays for the other limits, such as the cycle limit.
