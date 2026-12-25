# Guards of one agent, follow-ups

The item in our words: a guard that names one agent changes the findings of that agent and no others, and an operator can see when such a guard, or the split it causes, had no effect. This follows on `specs/181-handoff-edges/`.

## Acceptance

- Given a 30-agent ring with shared tools and one agent-scoped guard, when the chain search runs, then rows are split only between owner pairs whose guards differ and no foreign guard is listed.
- Given a guard whose agent is not in the graph, when a scan or audit runs, then a warning names that agent and no finding is hidden.
- Given two agents where one holds `tool_send_*` that needs permission, when the chain search runs, then the other agent's `send_email` carries no approval guard.
- Given a graph capped only by owner splitting, when the status is printed, then the message names the cap and does not say 0 findings left out.

## The split

A cycle or a chain over graph edges names tools, and several agents can hold them. Two pairs of owners are in one group when the same agents' guards read the same tools of the chain, counting the network tool behind a code tool's egress. Each group is one row. The member with the strongest proof stands for it, so the tier is the one the strongest single row had.

`evidence.scope`, and with it the chain key and the suppression, names what the whole group shares:

| Group | Scope |
|---|---|
| one pair | the pair, as before |
| pairs that share a source or sink owner | that owner, the other side empty |
| pairs that share neither | none, the key of the row without guards |
| the scope is taken, because the groups differ at a middle tool only | the group's first pair |

A suppression saved for one pair does not match a group of several, so its finding shows again. In the last row of the table a saved suppression of exactly that pair also hides the other pairs of its group. They have the same tools and guards.

## The warning

One line per agent, as plain text. A scan knows the agents in its graph. An audit knows the session, the agents, the skills and the agent types of forked skills. A trace analysis knows the agents of its sessions. The guard stays in the evidence and still applies to nothing.

## The approval guard

A tool id is literal, so it is escaped. The guard names the agent when the topology gives the tool one holder. The flag belongs to the tool, so a tool of several agents asks in each of them and the guard names none.

## How this fails

- A merged row hides the evidenced pair behind a possible one. A test holds a group with both.
- A new key matches a saved suppression that covered less. Groups never take the key of a single pair unless two groups share both ends.
- The import reads adapter guards before the structure, as before, and stores them after it. An adapter whose guards fail still gets its approval guards.

## Out of scope

- A middle tool that neither end holds is still read with its first holder's guards.
- "0 findings left out" stays for the other limits, such as the cycle limit.
