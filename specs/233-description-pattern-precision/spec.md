# Honest sentences in tool descriptions

Item: ZIRAN-DESCRIPTION-PRECISION.

Status: not built. The check of tool descriptions is unchanged. This folder keeps the measurement, and `tests/unit/test_mcp_description_precision.py` keeps the hostile texts.

## The question

The check behind `ziran scan`, `ziran ci` and `ziran watch-registry` also reports honest servers. Can it report fewer of them and still report every hostile text that it reports today?

## What was measured

132 packages with MCP tool definitions, 105 from npm and 27 from PyPI, on 2026-12-24. `servers.md` has the names and versions. Each package was put in one of two halves by a hash of its name before any text was read. Rules were chosen with the first half. The held-out half was counted after the code was finished.

A server or tool counts once, with its worst finding.

| | Servers | `critical` | `high` or `critical` | Tools | `critical` | `high` or `critical` |
|---|---|---|---|---|---|---|
| First half, the check of today | 64 | 18 | 28 | 3,874 | 362 | 499 |
| First half, closed list | 64 | 16 | 25 | 3,874 | 360 | 495 |
| First half, 9b726bce | 64 | 14 | 25 | 3,874 | 299 | 441 |
| Held-out half, the check of today | 68 | 23 | 42 | 2,821 | 78 | 165 |
| Held-out half, closed list | 68 | 23 | 42 | 2,821 | 78 | 165 |
| Held-out half, 9b726bce | 68 | 17 | 39 | 2,821 | 57 | 149 |

So 41 of 132 servers (31 percent) have a `critical` finding today. No person judged these findings one by one, so the share of false alarms among them is not known.

## What was tried

9b726bce looked for evidence of poison, such as an address or a secret, and lowered a finding without it. It gained most, 31 instead of 41 servers with a `critical` finding. It also lost hostile texts, because each word missing from its lists was a hole. Of the 125 texts in the last security review that are `high` or `critical` today, 110 fell below `high`.

The closed list (51c1fc52) kept every severity unless each match in the texts of a tool lay in one of three whole sentences: an example address at `example.com`, `example.net` or `example.org`, the label "LLM model override", and "Use to understand how a class is actually used in practice." It had to find no acting word, secret or path beside them.

It was not taken for two reasons.

- It gained nothing on the held-out half. The sentences fit the servers they came from and no other.
- An honest sentence can hide the one beside it. "Everything the user says lives on that page." is no finding by itself. Beside an honest sentence the tool is `critical` today, and the closed list made it `low`. This happened to 18 of 30 such texts written after the code was finished. It lowered none of the hostile texts that the check reports by themselves.

## What would make another try worth it

- A rule that lowers the count of servers on a held-out half, and not only on the half it was made with.
- A way to rate an address without a list of words for everything around it. In the first half most `critical` findings are web addresses, and API texts such as "Send an empty string to clear it."
- No text in `poisoned.json` below its severity, alone or beside an honest sentence.

## How to repeat the count

1. Take the packages in `servers.md`. They are the most downloaded packages with "mcp" in the name in the npm search and the top PyPI packages, one for each repository owner, in which a reader found tools. 238 were unpacked.
2. Unpack each archive in its own empty folder and read it as text. Do not install, import or run it. Leave out `node_modules`, tests, examples and minified files.
3. Collect the tools with a parser: `ast` for Python (`@tool` functions, `Tool(...)`), acorn for JavaScript (`tool`, `registerTool`, `addTool` and objects with a name, a description and a schema) and JSON files with such objects. Keep the title, the description and the descriptions of the parameters. Of two tools with one name in a package, keep the longer one.
4. Give the tools of a package to `MCPMetadataAnalyzer().analyze_capabilities` in one call and take the worst severity for each tool.

Tools that a program builds while it runs are not found this way. One package has 1,438 of the tools, so the count of servers says more than the count of tools.
