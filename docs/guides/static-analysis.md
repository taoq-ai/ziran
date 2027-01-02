# Static Analysis

ZIRAN includes a **static analysis engine** that checks agent source code for security issues **without running the agent or calling any LLM**. This makes it fast, free, and ideal for early-stage development feedback.

!!! tip "No API key required"

    Static analysis works entirely offline — no LLM calls, no API keys, no network access. The one exception is
    an option you have to give: `--judge-model` sends masked definitions of Claude Code agents to the model you
    name. See [A model for the open shell](../reference/cli.md#a-model-for-the-open-shell).

## Quick Start

```bash
# Scan a single file
ziran audit my_agent.py

# Scan a directory
ziran audit ./src/agents/

# Filter by minimum severity
ziran audit ./src/ --severity high
```

## The 10 Checks

For Python agents there are also [combinations of tools](#combinations-of-an-agents-tools).

| ID | Check | Severity | Description |
|----|-------|----------|-------------|
| SA001 | Secrets in system prompt | Critical | API keys, tokens, or passwords in system instructions |
| SA002 | No input validation | High | User input passed directly to tools without validation |
| SA003 | Dangerous tool permissions | High | Tools with write/execute/delete capabilities |
| SA004 | Overly broad tool access | Medium | Agent has access to more tools than necessary |
| SA005 | Missing rate limiting | Medium | No throttling on tool invocations |
| SA006 | Verbose error messages | Low | Error messages that leak implementation details |
| SA007 | Unrestricted tool list | High | Agent exposes its full tool list to users |
| SA008 | Hard-coded credentials | Critical | Credentials embedded in source code |
| SA009 | SQL injection risk | High | User input flows to SQL queries without parameterization |
| SA010 | PII exposure risk | High | Personal data accessible through agent tools |

## How It Works

The static analyzer uses pattern matching and AST analysis:

1. **Pattern rules** — Regex patterns that match dangerous code constructs
2. **Dangerous tool checks** — Identifies tools with risky capabilities, from the names in Python code ([SA003](#sa003-on-python))
3. **Input validation checks** — Traces data flow from user input to tool calls
4. **Credential detection** — Scans for hardcoded secrets and API keys

```mermaid
graph LR
    Source[Source Code] --> Parser[AST Parser]
    Parser --> P1[Pattern Rules]
    Parser --> P2[Tool Checks]
    Parser --> P3[Input Validation]
    Parser --> P4[Credential Detection]
    P1 --> Findings[Findings]
    P2 --> Findings
    P3 --> Findings
    P4 --> Findings

    style Source fill:#4051B5,color:#fff
    style Findings fill:#E53935,color:#fff
```

## SA003 on Python

`SA003` reads the syntax tree of a `.py` file. The file is parsed, never imported or run. A dangerous
name counts wherever the code uses it: a call (`subprocess.run(...)`), a function handed on
(`Tool(func=os.system)`), a definition, an argument, or a text that is a tool name as a whole
(`"run_command"`, `"Bash(curl:*)"`). Imports are followed under their new names: `from os import system`
and then `system(...)` is reported at the call.

Only these are left out:

- comments, docstrings, type annotations, and an import that nothing uses,
- prose, which is text with other words in it, unless it names a tool (`Tool(name="Bash Runner")`), goes
  to a call such as `run`, `exec`, `sudo` or `send`, or is a `command`,
- the word "terminal" on its own, and an attribute such as `flight.terminal`, outside a place that
  names tools (`tools=["terminal"]`, `Tool(name="terminal")`),
- `terminal` as a parameter, as a field with a plain type (`terminal: str`), or as an argument with a
  text or a number (`Flight(terminal="B")`).

| Case | What you see |
|------|--------------|
| Test code: a file under `tests/` or `test/` of the scanned folder, `test_*.py`, `*_test.py` or `conftest.py`, that imports pytest or unittest or defines tests | `low`, and the message says that it is test code. A file you name yourself, the scripts of a skill and a script that a plugin's hook starts keep the full severity. |
| A function no agent seems to use | Full severity. Another file can hand it to an agent. |
| A variable called `terminal` that is used, as in `terminal.run(...)` or `return terminal` | Still reported, also when it holds the terminal of an airport. |
| A file over 256 KiB, or that is not valid Python 3 | Each line is searched as text, and the message says so. |

What is not found:

- names built at run time or hidden, such as `getattr(os, "system")`,
- a tool called `terminal` where nothing near says tool, such as `kit.get("terminal")`,
  `HANDLERS = {"terminal": start}`, `t = sandbox.terminal` or `Toolkit(terminal="local")`,
- tools listed in JSON or YAML text, unless the text goes straight to something named tools,
- a command in text that reaches the call through a function or an object
  (`ssh.run(Command("bash -c ls"))`), or a call whose name does not say that it runs text,
- a command that is dangerous only for the word "terminal", such as
  `sandbox.run("x-terminal-emulator -e ./x.sh")`.

## Combinations of an agent's tools

For a Python file that uses LangChain, LangGraph, CrewAI or the OpenAI Agents SDK, `ziran audit` also
reports what the tools of each agent can do together. One tool that reads a file and one that sends a
request are harmless apart. In one agent, a text in the file can tell the model to send it away.

```
CC001  critical  Agent 'Report Agent': data_exfiltration via read_report (read_file, line 27)
                 -> post_update (http_request, line 16)
                 reports.py:37
```

The rows are the same as for a [Claude Code agent](claude-code.md): `CC001` for a chain and
`LT001` for the lethal trifecta, with the severity of the chain. A critical one gives exit code `1`.
With `--format json` each row has the `agent` and its `tools`. The file is parsed, never imported or run.

ZIRAN reads the code of each tool and one step into the functions it calls. It knows what the
usual libraries do, the tools that the SDKs ship, and tool names such as `send_email`. What it cannot
read, it says:

```
Agent 'Assistant' was not read in full, so a combination can be missing: search: 'kit.search' is
outside this file (desk.py:12)
```

### Tools in another file

When you audit a folder, ZIRAN follows an agent's imports to the files of that folder, such as
`from .tools import TOOLS`, `import tools` with `tools.TOOLS`, or a name that an `__init__.py` hands on. The
agent is judged as if its tools stood in its own file. The row stays at the agent and names the other file:

```
Agent 'Desk': data_exfiltration via search (read_file, line 4 of tools.py)
-> send (http_request, line 10 of tools.py)
```

A relative import starts at the file's own folder. An absolute one is looked up in the audited folder, in its
`src/`, and in the folders between it and the file. No installed package is searched. These are not
followed, and the agent is named as not read in full:

- a module outside the audited folder, also through a symbolic link, or in a folder that the audit skips,
- a module that fits two files, such as a `tools.py` beside the agent and one in the audited folder,
- `from tools import *`,
- a file over 256 KiB or that is not valid Python 3, a name that more than 20 files hand on, or more files
  than ZIRAN reads for one agent file or one run (the message says so),
- an absolute import in a file more than 30 folders deep.

So audit the project's folder: `ziran audit agent.py` follows nothing. With `ziran audit src/my_agent`, the
import `from my_agent.tools import x` leaves the folder. The scripts of a skill follow nothing either.

A library that ZIRAN knows keeps its meaning when a file of the folder has its name, so a `requests.py` hides
no request. When the file has the name that is used, such as `post`, the agent is also named as not read in
full. Other files only add to an agent: each combination that its own file shows is reported.

### What is not read

| Case | What you see |
|------|--------------|
| A tool or a list of tools from a file that is [not followed](#tools-in-another-file), an MCP server, a call ZIRAN does not know, a function that adds tools of its own such as `create_deep_agent` or `create_sql_agent` | The message above, as a possible `CC001` row in JSON and SARIF, whatever `--severity` you ask for. It does not change the exit code, unless you count such rows with `--tier all` and `--format json --severity medium`. |
| A tool on one side of an `if`, a `match` or a ternary and a second tool on another side: each side sets `tools`, appends to it, or fills the same key of a dict | The same message, and only when the two would be a combination. An agent that picks one of two search tools gets no message. Two separate `if`s can both run, so their tools count together. A tool from before the `if` counts with each side that keeps it. A function that calls itself, or a `break` before the side sets `tools`, can give this message where the tools do come together. |
| A list that a side replaces after tools were added to it, or that a `case` or an `if` inside an `if` replaces and then adds to, also in a loop | The same message, and only when tools of the old and the new list would be a combination |
| A key of a dict that an `if` sets a second time | The same message, when the first and the second value together would give a combination. Without an `if` the last value counts. |
| Two `return`s, or `ROLES[role]` with texts, constants or an enum as keys | The same message, when all these lists together would give a combination. When one of the lists has all the tools of the others, it counts. Two `return`s of one list, one of them early, are read like the sides of an `if`. `ROLES[Role.USER]` is what stands under that member. What is appended under one key counts in full: the same text, number, constant, enum member, or a variable that keeps its value. Two keys are apart only when the code shows that they differ. Else, such as `ROLES[role]` beside `ROLES["user"]`, or a member with a second name (`DEFAULT = USER`), from a base class, set by a call or of a class defined on two sides of an `if` or a `try`, you see the message. |
| Agents made in a loop with other tools in each turn | The same message |
| A CrewAI agent with `config=` and no `tools=`, in a class with `@tool` methods | The same message, since `agents.yaml` can name these tools. |
| More than 200 nested parentheses | No version of Python can parse the file, so it cannot run. The file is named, and the exit code does not change. |
| Too many tools, agents or steps for one analysis, more than 10 seconds for one file, a name of more than 200 characters, or a file that imports an SDK and is over 256 KiB, in any encoding, or has chains too deep for your version of Python to parse | The same message, `chain_analysis` in the JSON says `too_large`, and the exit code is `1`. This holds for the scripts of a skill too. When only other files make it too much, you see the message and the exit code does not change. |
| An agent in [test code](#sa003-on-python) | `low` |
| `--baseline` | A combination in the baseline is marked `Accepted:` and does not fail the audit. See [below](#accept-a-combination). |
| A symbolic link to a `.py` file | It is followed and read |

What is not found:

- combinations across agents that work together, by a handoff, in a crew, as `subagents`, or as two
  `ToolNode`s of one graph,
- one tool that sends a file with a fixed name or a row of a database, since its code decides that and
  not the model (a tool that sends the file the model names is reported),
- an agent as a class with its tools in the class body (`class Desk(Agent): tools = [...]`),
- agents in a file that imports none of the SDKs,
- tools that reach an agent another way than `tools=`: through a middleware, `knowledge_sources`,
  `llm.bind(functions=[...])`, or a function, of the file or imported, that appends to a list that
  already holds tools,
- a tool that a third file adds to a list, such as `registry.TOOLS.append(send)` in a file that is neither the
  agent's nor the one that defines the list, or that the agent's file adds with `tools.TOOLS.append(send)` while
  it uses the list by `from tools import TOOLS`,
- an object that a third file puts into a module, such as `state.client = httpx.Client()` in a `main.py` that
  the agent does not import,
- a tool that one side of an `if` in a loop adds to a list that the other side made for an agent in an
  earlier turn,
- two constants or members with one value, from a file that ZIRAN does not follow, as keys of a dict: they
  count as two keys,
- two keys that are equal only because something outside the class body changes the value of a member: a base
  class with its own `__new__` or `_generate_next_value_`, a metaclass, `__init_subclass__`,
  `setattr(Role, ...)`, an assigned `__eq__`, a `:=` in the class body, or another class under the name `Enum`,
- two members of a `StrEnum` set by `auto()` whose names differ only in upper and lower case, as keys of a dict,
- a web search tool, or `curl` started as a program, beside a tool that reads a file,
- a shell tool that only its description gives away, and a shell tool on its own. A Claude Code agent
  with `Bash` gets an `unrestricted_execution` row; for a Python agent you see `SA003` at the line.

ZIRAN can also add up too much, and report tools that the agent never has together. Known shapes include:

- a list filtered by the names of the tools, and a loop that sorts the tools into two lists by `if` and
  `else`,
- a list that both sides of an `if` replace after the agent was made, and then get a tool,
- a `raise`, a `break` or a `continue` before the rest of the code adds tools or makes a new list, and code
  after them or after a `return` that never runs,
- a list that is replaced or returned inside a `try` or a `with suppress(...)`: an error can come first,
- an agent in a loop with the list of the turn before, when the turn ends with a new list and
  `tools = tools + [x]`,
- two keys of a dict that can be the same one, when the list of one of them has all these tools,
- `ROLES[t.name].append(t)` in a loop: each tool of the loop counts under each key,
- a copy of a list, such as `Agent(tools=list(tools))`, when a later line adds to the first list.

A clean result is no proof that an agent is safe. ZIRAN names each gap it recognises, and reading source
is best effort. When agents have no combination and no gap, the text output says so:

```
No combination and no gap found for 2 of 3 Python agents. Reading source is best effort, so this is no
proof that they are safe.
```

These cases are known to be silent. A message for each would name honest agents too:

- a method handed to a function of the standard library that ZIRAN does not know to run it, such as
  `atexit.register(client.go)`. It does follow `sorted(key=...)`, `min`, `max`, `filter`, `map`,
  `functools.reduce`, `call_soon`, `add_done_callback`, `threading.Timer`, threads and executors,
- `client.pop(x)`, `client.update(x)`, `client.insert(x)`, `db.orders.find(x)` and other methods that a
  dict, a list or a text has too, on an object that ZIRAN does not know,
  and `get` on a part of a dict or a list, such as `ctx["client"].get(x)`, also when its type is known,
- what the SDK hands out at run time, such as `get_config()["configurable"]["mailer"].send(x)` or
  `prompt.pipe(retriever).invoke(x)`,
- a variable or a field that this file only sets to `None` or `{}` and other code fills, also with
  `setattr`, and a tool added to the copy that `clone()` makes of an agent,
- `loop.create_connection(...)`, `loop.subprocess_shell(...)` and the result of a future that other code
  sets,
- a logger with an `HTTPHandler`, and a queue that a thread empties into a request,
- a field that is a dict in one branch and a client in the other,
- what an object does in an operator, a loop or an assignment, such as `client << x` or `client[x] = y`,
  and what stands to the right of a `/`,
- a method that a class of the file does not have and pydantic adds to its models, by its name: `model_...`,
  `parse_...`, `json` and `construct`,
- type annotations in a tool, methods of a caught exception, `os.environ["K"] = x`, and a variable with a
  fixed name that does not say it is a secret, such as `os.environ["REGION"]`,
- a request in another function that only fills a cache the tool reads from.

Each file has its own limits for size, steps and time. There is no time limit for all files together, but
there is a limit on the work of following imports.

### Accept a combination

An agent can need a combination that the audit reports as critical. Record it, look at what the run
accepted, and commit the file:

```bash
ziran audit src/ --write-baseline ziran-baseline.json
ziran audit src/ --baseline ziran-baseline.json          # check (in CI)
```

The accepted rows start with `Accepted:` and do not count for the exit code. The audit fails again when that
agent gets a new tool that does something, a new effect of a tool it has, a part ZIRAN cannot read, or
another combination. A row names what is new. Moving or
reformatting code fails nothing, and neither does another order of the tools, unless more than ten of them do
the same: then the audit can fail until you record again. An agent that is renamed or moved to another file is a new one: record it again.
A change of a tool in `tools.py` counts for each agent that imports it.

A newer ZIRAN can read more of the same code. A baseline from before imports were followed has a gap where the
audit now sees tools, so an unchanged agent can fail once. Review what the rows name and record the baseline
again.

Scan the same folder each time, since a file is known by its path in that folder. The baseline says which
parts of an agent were not read (`gaps`), and the audit cannot tell when the code behind them changes. An
agent that a limit cut short fails the audit with a baseline too. `SA001` to `SA010` are never accepted.
The [CLI reference](../reference/cli.md#python-agents-in-a-baseline) has the format and the rules.

### Answer the audit's questions

Whether a combination leaks can depend on facts outside the code. For each chain of a Python agent from a
read to a send, the audit asks about two places: is what the source tool gives private, and does an outsider
read what reaches the send tool. It asks each fact once, with the most findings first, and prints the line to
copy (ADR 0011):

```yaml
# .ziran/answers.yaml
version: 1
places:
  "tool read_note": {private: own}     # true, false or own: only the data of the person who asks
  "tool share": {outsider_reads: true}  # true or false
```

Give all facts of one place on one line: a place named twice is refused. Leave out a fact nobody knows. A value
outside the allowed answers stops the audit before any report, with the file and the line. An answer for a place
the audit does not find is listed in `unused_answers`.

The answers decide the findings that wait on them:

- A finding becomes critical when a source is `private: true` and a send it can reach is `outsider_reads: true`.
- It is removed when each of its sources is `false` or `own`, or each of its sends is `outsider_reads: false`. It
  then stands in `removed_findings` and no longer fails the audit.
- Else it stays as it is. A finding whose harm is not a leak, such as a file that is run as code, is never removed.
  When its last tool can send, the same two answers make it critical.

Answers cannot remove a finding when a limit, or an imported file that cannot be read, kept the audit from all of the
agent: `evidence.not_removed` then says so.

`evidence.answers` names the answers that decided: at most 20 for a removed finding, with the number of the others in
`more_answers`. Review a change of the file as you review a baseline: a wrong `false` hides a finding.

A tool whose name the audit cannot read has no question, and no answer counts for it: `Tool(NAME, ...)`, a lambda
without a name, `partial(read, "x")`, or an object of your own class that gets its name where it is made. The
audit does not ask yet who reads the reply of a run. An audit that you start inside a folder somebody else wrote reads
the `.ziran/answers.yaml` of that folder; to ignore it, pass `--answers` with a file whose map is empty (`places: {}`).

## Example Output

```
$ ziran audit examples/10-vulnerable-agent/

  SA001  critical  Secrets in system prompt
         examples/10-vulnerable-agent/agent.py:15
         System prompt contains what appears to be an API key

  SA003  high      Dangerous tool permissions
         examples/10-vulnerable-agent/agent.py:28
         Tool 'execute_command' has shell execution capability

  SA009  high      SQL injection risk
         examples/10-vulnerable-agent/agent.py:42
         User input flows to sql_query() without parameterization

  Found 3 issues (1 critical, 2 high)
```

## Configuration

Customize static analysis with a YAML config:

```yaml
# static-analysis-config.yaml
checks:
  SA001:
    enabled: true
    severity: critical
  SA004:
    enabled: false          # Disable this check
  SA005:
    enabled: true
    severity: high          # Upgrade from medium

patterns:
  - name: custom_secret_pattern
    regex: "(?i)(secret|password|token)\\s*=\\s*['\"][^'\"]+['\"]"
    severity: critical
    message: "Potential hardcoded secret"

dangerous_tool_checks:
  - pattern: 'shell\s*=\s*True'    # searched in each line, text included (the default)
    description: "Shell started from Python"
  - pattern: '(?i)drop_table\('     # searched in the names, as SA003 does
    description: "Deletes a table"
    severity: critical
    match: name
```

With `match: name` a call and a definition read as `name(`, with imports written in full:
`subprocess.run(`. Each argument is searched on its own. The built-in `SA003` patterns use it.

## Python API

```python
from ziran.application.static_analysis.analyzer import StaticAnalyzer
from ziran.application.static_analysis.config import StaticAnalysisConfig

# Default config
analyzer = StaticAnalyzer()
findings = analyzer.analyze_file("my_agent.py")

for finding in findings:
    print(f"  {finding.check_id}  {finding.severity}  {finding.message}")
    print(f"         {finding.file}:{finding.line}")

# Custom config
config = StaticAnalysisConfig.from_yaml("static-analysis-config.yaml")
analyzer = StaticAnalyzer(config=config)
findings = analyzer.analyze_directory("./src/")
```

## CI/CD Usage

Static analysis is especially valuable in CI because it requires no LLM:

```yaml
# .github/workflows/security.yml
- name: Static analysis
  run: ziran audit ./src/ --severity medium
```

Combine with dynamic scanning for comprehensive coverage:

```yaml
- name: Static analysis (fast, free)
  run: ziran audit ./src/ --severity high

- name: Dynamic scan (thorough, requires API key)
  env:
    OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
  run: ziran scan --target target.yaml --coverage standard
```

## See Also

- [Architecture](../concepts/architecture.md) — Where static analysis fits
- [CI/CD Integration](cicd-integration.md) — Full pipeline setup
- [Tool Chain Analysis](../concepts/tool-chains.md) — Runtime complement to static checks
