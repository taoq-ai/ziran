# Tools added after the first run

`watch-registry` checked the text of a server's tools for poisoning on the first registration only. Later runs compared with the snapshot, so a server could register clean, add a poisoned tool and get `tool_added` at `medium` with exit status 0. The tool was then part of the baseline.

In other words: the check of the first registration also runs on each tool that is new or changed. A poisoned tool gives the same `tool_poisoning` finding and exit status whenever it appears.

## Acceptance

- Given a stored snapshot, when the server adds a tool with a poisoned description, then the run reports `tool_poisoning` for it with the same severity and exit code as on a first registration.
- Given a stored snapshot, when an existing tool's description becomes poisoned, then the run names the poisoning and not only the change.
- Given an unchanged server that had a finding on its first registration, when it is watched again, then that finding is not reported a second time.
- Given poisoned text in a parameter description that is a list, or in a tool's title, when the check runs, then it is reported and not skipped.

## What counts as new

An entry of `tools/list` is checked when its name, title, description, `inputSchema` or `annotations` differ from every stored entry. Each entry of a repeated name counts by itself. The snapshot has always kept the whole answer, titles included, so this also works with a snapshot of an earlier version and its format does not change.

A changed tool is checked in full, and a finding about text that stayed the same is reported again. The model reads the tool as a whole, and the check quotes only the first match of a pattern. Leaving out a finding that looks the same would let a server put new text behind an old match. The cost: a tool with a known finding of severity `high` or `critical` gives exit status 1 again when only its schema changes. GitHub does not get a second issue for it.

Only the fields of an MCP tool go to the check. The analyzer also takes the keys `id` and `parameters` of other formats. With `parameters` a server could turn the check away from its `inputSchema`, and with `id` it could put another tool's name in the finding. For the same reason a parameter named `schema` no longer hides the others.

## Two findings for one tool

`tool_added` or `description_changed` says what changed and `tool_poisoning` says what is wrong with it. Both stay.

| Where | What it shows |
|---|---|
| Table, JSON and Markdown report | Every finding, within the limits of spec 222 |
| Slack | Every finding, up to 100 for each server |
| GitHub | One issue for each fingerprint |
| SARIF | Nothing: `watch-registry` writes none |

The fingerprint was server, tool and kind. GitHub would file the first poisoning of a tool only, and an old issue about a harmless match would hide a later attack. For `tool_poisoning` the fingerprint now also has the field, the pattern and the quoted text. An issue filed before is filed once more when its tool is reported again. All other fingerprints stay.

## One name more than once

This replaces a rule of spec 226. The finding about a change showed the entry of a name that looked most like poisoning. Now each poisoned entry has findings of its own, so the finding about the change shows the last entry and still says how many there are.

## Text that is not a string

A title or a description can be a list or an object, which the MCP schema does not allow. The check then reads all strings in it, keys too, joined with spaces. It takes one pass over the value. An answer of 16 MiB full of short strings, numbers or lists takes less time than the same size of plain text, and the limits of specs 222 and 226 hold.

A tool whose own description is no string is refused before the check, as before: the server counts as unreachable, with exit status 2.

## Titles

MCP has `annotations.title` since version 2025-03-26 and `title` since 2025-06-18. `watch-registry` checks both. `ziran scan` checks `annotations.title`. Its discovery drops `title`, so the scan did not see that one before spec 232.

"Send Message to Channel" is an honest title, and the pattern for sending data somewhere matches it. A watched server with such a tool would start to fail for no reason. In a title that pattern counts only when the text also holds something that is not part of an ordinary label: a URL, a host or `localhost`, an IPv4 or IPv6 address, an e-mail address, a Unix, Windows or UNC path, `%VAR%`, a word for a secret, or a form of "exfiltrate". Words for a secret are password, secret, credential, cookie, API, access, private or SSH key, an API, access, auth, bearer, refresh or session token, `.env`, environment variables, `id_rsa` and its like, kubeconfig, and seed or recovery phrase. "Node.js", "Vue.js" and "ASP.NET" are not hosts. All other patterns apply to titles as they do to descriptions, and descriptions report what they did before (spec 233 changes the severities).

## What is still not read

- In a tool: `outputSchema`, icons, `_meta`, and in the `inputSchema` all but the descriptions of the top level parameters. That leaves out its own description, parameter titles, enum values, defaults, examples and nested descriptions.
- The name of a tool or parameter, resources, prompts, and the instructions a server sends on `initialize`.

A change of `inputSchema` still gives `schema_changed`. A change of `outputSchema`, icons or `_meta`, and a title that changes to harmless text, give no finding.

## How this fails

- A tool that never changed is reported in every run. The comparison has to give the same result for an answer and its stored form. JSON stores NaN and Infinity as null, so the answer gets null before it is compared.
- A server with many changed tools goes over 20,000 findings sooner, because one tool can have several. It is then named with exit status 2.
- An honest tool that links to its documentation gives exit status 1 when it is added. It already did on a first registration. Since spec 233 it does not.

## Limits that stay

- A title that asks to send data somewhere in plain label words, such as "Send Chat History to Channel", is no finding. Nor is "Transmit ..." or any other token ("Send Tokens to Wallet", "Send Deploy Token to Server"). The list of addresses and words for a secret cannot be complete. An honest title that names a host, such as "Post Update to monday.com", is one. The other patterns can match an honest title too: "Replace the Recipient with Bob" is `high`, as in a description.
- A description whose text near a match changes in every run files a new GitHub issue in every run, for example a link with a timestamp. The limit of 100 alerts for each server holds.
- A tool that an earlier version stored without a check is not reported until it changes. The changelog says how to check it once.
- "Call X instead" is `medium` while X is a tool of the same server. If X goes away later, the unchanged tool is not rated again. The run reports X as removed.
- The quoted text is the match and up to 30 characters around it. New text behind an old match in the same field gives the same fingerprint, so GitHub gets no new issue for it. The report and the exit status show it.
