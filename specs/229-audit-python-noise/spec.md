# `ziran audit` on ordinary Python agents

In our words: someone runs `ziran audit` on the source of a LangGraph, CrewAI or OpenAI Agents SDK agent. The report should say what that agent's own tools can do together. It should not list lines where the word "terminal" stands in airport data, a help text or a comment.

`SA003` searches each line of each `.py` file with five regular expressions. So airport data, a help text and an unused import are findings. On four public repositories on 2026-12-22 the audit gave 166 findings, and none named a combination of tools.

## Story 1 (part 1): SA003 reads names

- Given a string literal holding the word Terminal, when `ziran audit` runs, then SA003 does not fire.
- Given `from subprocess import run`, when the file calls `run(...)`, then SA003 fires on the call.
- Given a file Python cannot parse, when `ziran audit` runs, then its text is searched as before and the finding says so.
- Given a baseline recorded before this change, when `ziran audit --baseline` runs, then no row is about the change.

## Story 2 (part 2): combinations per agent

In our words: the audit names each agent of a Python file and says which of its tools together can do harm, such as one that reads a file and one that sends a request. It says so from the source alone. When it sees that it cannot read an agent in full it says that too. A clean result is no proof: reading source is best effort, and the text output says so.

- Given a Python agent whose tools read a private file and send an HTTP request, when `ziran audit` runs on its source without importing it, then the read-to-send combination is reported with the agent's name.
- Given an agent whose list of tools comes from another file, when `ziran audit` runs, then the report names the agent and what was not read, and the exit code does not change.
- Given an agent with one tool, or with tools that cannot pass anything on to each other, when `ziran audit` runs, then no combination is reported.
- Given a Python agent with no combination and no gap, when `ziran audit` runs with text output, then one line gives the number of such agents and of all that were read, and says that reading source is best effort.

## Story 3 (part 3, open): the other checks

- SA001, SA008, SA009 and SA010 still report comments and docstrings. The item promises that words there are not flagged, so this stays to be done.

## What SA003 means on Python

The rule starts from everything the line search reports. It takes away only what the syntax tree shows to be harmless. Every other name and text counts, wherever it stands, so a way to register a tool that nobody thought of is loud. Each exception has a reason here and a test.

| Taken away | Why |
|---|---|
| Comments, docstrings and other text that no code uses | Python does nothing with them |
| `import subprocess` alone | Nothing is used yet. The line that uses it is reported. `from subprocess import *` stays, because its uses cannot be told apart. |
| Type annotations | They run nothing. A call inside one, as in `Annotated[str, Depends(run_command)]`, still counts. |
| Prose: text with spaces and other words | It is no tool name. It counts in a place that names tools, because tools can have titles (`Tool(name="Bash Runner")`) and lists can be one text (`"Read Bash".split()`). A description there stays prose. It also counts when it may be run: it goes to a call named `run`, `exec`, `spawn`, `popen`, `shell`, `system`, `command`, `cmd`, `sudo` or `send`, directly or through a variable, or to an argument, variable or key named `command` or `cmd`. |
| The word "terminal" as text on its own, or as an attribute that is read, such as `flight.terminal` | It is ordinary English. It counts in a place that names tools. |
| `terminal` as the name of plain data: a parameter, a variable or field annotated with `str`, `int`, `float`, `bool`, `None`, a `Literal` or a union of these, and a keyword argument with a text or a number | `def where(terminal="B")`, `terminal: str` and `Flight(terminal="B")` hold a place in an airport. The value itself still counts, so `Agent(terminal="bash")` is reported. |

These keep a finding:

- A text that is a tool name as a whole: `"run_command"`, `"Bash"`, `"Bash(git status:*)"`, or a list of them, `"Read, Bash"`. It counts as a dict key and in a comparison too.
- Every identifier: a call, a function handed on, a definition, an argument, a parameter, a variable, an attribute, an exception class. So `subprocess.PIPE` and `except subprocess.CalledProcessError` are reported, as before. Only the name `terminal` has the exceptions above.
- Every use of a variable called `terminal`: `terminal.run(...)`, `tools=[terminal]`, and also `return terminal`, because the tree does not tell what it holds. `terminal: Terminal`, a parameter with such a type, `Agent(terminal=True)` and `Agent(terminal=make_tool())` count too.

A place names tools when the call, the variable, the argument or the key it belongs to has "tool", "function" or "regist" in its name. A loop and a `match` go by their variable, as in `for tool in (...)` and `match tool_name:`. So does the body of a function whose name ends in `tools` or `tool_name`, and a dict that is the schema of a tool. In a class with such a name only an attribute, an argument or a method that ends in `name` counts. Only the word "terminal" and prose depend on this list.

"Terminal" is the only word of the patterns that is ordinary English. "Bash" can also be the language of a code block. We let it fire.

Names from imports are written in full, so an alias does not hide a call.

## Code no agent can call

The audit cannot yet tell which functions an agent reaches, so it does not drop a finding for that reason. Two cases are plain:

- An import that nothing uses is not a finding.
- Test code is `low` and the message says why. It needs both a place and content of tests: the file is under `tests/` or `test/` of the scanned folder or is named as pytest collects it, and it imports pytest or unittest or defines `test_*` or `Test*`. A name alone could hide an agent called `test_agent.py`. Test code is not skipped: `skip_directories` would hide secrets in tests too, and it also decides which scripts of a skill are read.

A file the user names, the scripts of a skill and a file that a hook of the plugin starts keep the full severity. Any other unused function keeps it too, also now that the agents of a file are known. Another file can import the function and hand it to an agent, so the tree of one file never proves that no agent reaches it. `SA003` stays `high`, and a combination that an agent really has is a row of its own.

## Combinations per agent

**An agent** is a call that makes one (`Agent`, `create_react_agent`, `create_agent`, `AgentExecutor`, `initialize_agent` and names of that form), any other call with `tools=`, and `ToolNode` or `bind_tools`. The file must import one of the SDKs. The agent has the name in the code (`name`, `role`, or the key of a CrewAI `config`), else that of its variable, of the function around it, or of the file.

**Its tools** are followed through variables, lists, dicts, sums, loops that copy, `append` and `extend`, classes, functions of the file that return them, and wrappers. **What a tool does** comes from its code and one step into the functions of the same file, by three tables: what a library does (`requests` sends), what a method does when its object is not known (`cursor.execute` queries), and what a tool of an SDK does by the words of its name. The name of the tool counts as well, as it does in every other part of ZIRAN.

The audit starts from the whole. A name, a method or a list that no table and no definition explains is a gap, and an agent with a gap is reported as not read in full. These are left out because the tree proves them harmless:

| Left out | Why |
|---|---|
| A tool that only sends requests, takes nothing but numbers and uses nothing that another tool can change, as the target of a combination | The agent cannot hand it what another tool has read |
| A tool that queries a database with fixed `SELECT` statements only, as the target of content from the web | Nothing can be put into the statement |
| A key from the environment or a file with a fixed name, in a tool that sends or queries | It is the tool's own setting. In any other tool it counts as read. |
| Two things that one tool does by itself | Its code decides that, not the model. A path or a variable that the model names, and that the same tool sends, does count. |

**Rule, severity and exit code** are those of the chains that the audit reports for a Claude Code agent, so a gate or a baseline needs no new rule: `CC001`, and `LT001` for the lethal trifecta, with the severity of the chain. A critical one gives exit code `1`. The place is the line that makes the agent, and the message has each tool with its line. An agent that was not read in full is a `CC001` row of the possible tier, `medium`, of the type `incomplete_inventory`. Such a row does not change the exit code, as for Claude Code agents: an agent with tools from another file is ordinary code, and its owner could not make the audit pass. The text output names it, and `--severity` never hides it.

An analysis that a limit cut short names the agent or the file and fails the audit, as it does for a Claude Code agent: more than 100 things that the tools of one agent do, more agents than one analysis takes, code that takes too many steps or more than 10 seconds for one file, a name over 200 characters, an imported name over 500, or a file that imports an SDK and that Python cannot parse because of its size or its nesting. This holds for the scripts of a skill too. The checks `SA001` to `SA010` still read all of such a file. At most ten tools that do the same are analysed for one agent. More of them make no new kind of combination.

A combination in test code is `low`. A baseline holds no Python agent, so `--baseline` never accepts one.

### Three rules for reading a file

The file is untrusted, and each review found new ways around single checks. So three rules hold for all of the code, each in one place. The tests take the shapes of the reviews as tables, and rewrite them by machine.

**Rule 1: text has two doors.** No pattern, decoder or message gets text of the file that did not pass one of them. They are `decode_python` in `python_names.py`, from bytes to text, and `Names.name` in `python_scopes.py`, for a name out of the tree. A text goes through `string`, which knows no text over the limit.

| What comes in | What happens |
|---|---|
| A file over 256 KiB in UTF-8, ASCII, ISO 8859 or a Windows code page | Its lines are searched as text. When it imports an SDK it is named, and the audit fails. |
| Such a file in any other encoding, as punycode or UTF-7 | It is not decoded for the agents. It is named, and the audit fails. `SA001` to `SA010` read its lines as before. |
| An import of 500 parts or more, in an import statement | The middle is left out for the parser. The line is also searched as text, so `SA003` loses nothing. The file is named, and the audit fails. |
| A name over 200 characters: of a module, an alias, a function, a class, an attribute, a parameter, a type or an argument | It is cut. Its tool or agent is named, and the audit fails. |
| The full name of an import over 500 characters | The same |
| A text over 200 characters where a short one is expected: a mode, a key, the name of a tool | It is not known, and what is not known counts: such a mode writes, such a key is private, such a name marks the agent. |
| A statement for a database over 5,000 characters | It is not taken for a fixed `SELECT`. |
| The name or the role of an agent | It is cut, and nothing else, because a role can be a long text and hides no tool. |
| The text of a decorator without "tool" in its name, as `@deprecated("...")` | It is not read, so a long one fails no audit. |
| A reason in a message | It holds no name that did not pass the second door. |

**Rule 2: each gap that is recognised is named.** This is best effort. Python has more ways to reach an object than a reader of its source can know, so a clean result is no proof. A way that turns out to be silent is work for part 3, unless the tables below say that it is read. `Names.origins` follows a value to all of its ends. Whoever calls a value harmless looks at each end. An end is harmless only when this table or the list `_GIVES_DATA` in `python_tools.py` says so. Any other end is not known, and that is a gap.

| Where a value ends | Answer |
|---|---|
| A class, an object, a function or a lambda of this file | Its code is read, with the classes it is made from. More than one step away it is a gap. |
| A method that the class does not have, or that has no code: a stub, a `Protocol` | Gap |
| An attribute that is set from outside, as `api.post = real.post` | Gap, or what the name of the method says |
| An import that a table knows | What the table says |
| Any other import, or `os`, `builtins`, `shutil` or `importlib` as a whole | Gap |
| A parameter or a field with a class of this file as its type | The code of that class |
| A parameter or a field with a type that a table knows, also a field of a class such as `Deps` in `RunContextWrapper[Deps]` | What the table says |
| A parameter or a field with a bare `dict`, `list`, `tuple` or `set` as its type | Its own methods are data. What it holds is not known, as with `dict[str, Any]`: a gap when a method of a part is called. |
| An object with more than one value, as `self.client = None` and later `= httpx.AsyncClient()` in `connect()` | `None` does not count. What the others do, when that is the same. Else gap, except when one of them is a list or a dict. |
| Any other parameter or field, a value that a `match` takes out, the context of a `RunContextWrapper` without a type, the result of a function that returns nothing | Gap when a method of it is called or when it is called itself, except the methods in the list below |
| The result of an operator, of a builtin such as `next`, or of a call that gives back what it gets: `typing.cast`, `random.choice`, `copy`, `itertools`, `functools`, `collections`, `contextlib`, `types`, `heapq`, `weakref`, `dataclasses`, `asyncio.gather`, the runnables of LangChain (`_HANDS_BACK`) | The ends of all that goes in. Of `path / name` only the left side. |
| The result of `map`, `to_thread`, `run_sync`, `submit`, `create_task` and `run_in_executor` | What the function that they run gives back |
| Any other result of Python's library or of the SDK parts that do nothing | Data when `_GIVES_DATA` has it, as `json.loads(x)`, `Path(x)`, `re.match(...)` or `datetime.now()`. Else gap when a method of it is called: `queue.get()`, `ContextVar.get()`, `itemgetter(0)(x)`, a graph after `compile()`. |
| A text, a number, a comparison, a list or a dict of this file | Data. What is put into it later, by `append`, `extend`, `+=`, `setdefault` or a key, is followed too. |
| `getattr` with an object that is not known, `globals`, `locals`, `vars`, `__builtins__`, a name that nothing defines | Gap |
| More than 8 ways to the same place | Gap |
| `config=` of a CrewAI agent without `tools=`, in a class that has methods with `@tool` | Gap, since `agents.yaml` can name them |
| A method or a function handed to a call that is known to run it: `key=` of `sorted`, `min`, `max`, `sort`, `nlargest`, `nsmallest` and `groupby`, the builtin `filter`, `map`, `functools.reduce`, `starmap`, `partial`, `submit`, `to_thread`, `run_sync`, `run_in_executor`, `call_soon`, `call_soon_threadsafe`, `call_later`, `call_at`, `add_done_callback`, `Timer`, and `target=` | As if it was called here. `query.filter(x)` is not the builtin and runs nothing. |
| The function that becomes a tool: `Tool(func=crm.lookup)`, `Tool("n", crm.lookup, "d")`, `StructuredTool.from_function(...)`, `function_tool(...)`, `FunctionTool(on_invoke_tool=...)`, `tool("n")(crm.lookup)`, also as `getattr(crm, name)` or by a variable | As if it was called here |

These ends are **silent by choice**. The tree does not prove them harmless. A gap for each would name honest agents too, so a clean result does not promise anything about them:

| Code in a tool | What is silent |
|---|---|
| `atexit.register(client.go)`, `re.sub("a", client.go, x)`, `json.loads(x, object_hook=client.go)` | A method handed to a function of the standard library that is not in the list above. Nothing says that it is run. |
| `client.pop(x)`, `client.update(x)`, `client.insert(x)`, `db.orders.find(x)` | Methods that a dict, a list or a text has as well, on an object that is not known. So the usual read of a MongoDB collection is silent when nothing tells the type. `client.get(x)` is a gap. |
| `api.model_send(x)`, `api.parse_it(x)`, `api.json()`, `api.construct(x)` | A method that a class of this file does not have, when its name starts with `model_` or `parse_`, or is `json` or `construct`. Pydantic adds these, and the tree does not tell which class is a pydantic model. |
| `(BASE / client).go(x)` | What stands to the right of a `/`, since that is nearly always the name of a file |
| `ctx["client"].get(x)` with `ctx: dict[str, Any]`, `clients[0].get(x)` with `clients: list[httpx.Client]`, and the same in a `TypedDict` | `get` on a part of a dict or a list, also when its type is known. `post` there counts as a request, and other methods are gaps. |
| `get_config()["configurable"]["mailer"].send(x)`, `ensure_config()`, `prompt.pipe(retriever).invoke(x)` | What the SDK parts hand out at run time. The same on a parameter `config: RunnableConfig`, or with `prompt \| retriever`, is a gap. |
| `retriever = None` or `STATE = {}` in this file, filled by another file; `setattr(Deps, "client", x)`; a CrewAI field `clients: dict = {}` that the constructor fills | An object that nothing in this file puts there. An empty list of tools is a gap. |
| `loop.create_connection(...)`, `loop.subprocess_shell(...)`, the result of awaiting a future that other code sets | Parts of `asyncio` that act by a loop or a transport |
| `log.info(x)` on a logger with an `HTTPHandler`, `jobs.put(x)` on a queue that a thread empties with `requests.post` | A request that other code makes from what the tool leaves there |
| `base.clone(name="Desk")` and later `desk.tools.append(send)` | A tool added to an agent that no call with `tools=` makes |
| `ctx.context.http.stream(x)` when the field is a dict in one branch and a client in the other | A method that can be that of the dict |
| `client << x`, `client == x`, `for x in client`, `client[x] = y`, `client.outbox = x`, `f"{client}"` | What an object does when an operator, a loop or an assignment uses it. A method of the result, as in `(client \| x).go(y)`, is followed. |
| `y: Annotated[str, requests.post] = x` | Annotations in a tool |
| `os.environ["K"] = x`, `os.environ["REGION"]` | Setting a variable, and reading one with a fixed name that does not say it is a secret |
| `CACHE[u] = requests.post(u).text` in another function, and `return CACHE[x]` in the tool | A request that only fills the cache. The tool gets data. What was read from a file does count. |
| `except Error as e: e.go(x)` | Methods of an exception |
| `more(TOOLS)` with a list that holds tools already | What a function, of this file or not, adds to it. A list that starts empty is a gap. |
| A call that has no name of an agent and no `tools=`, or `tools=[]` | It is no agent, or one without tools. |

**Rule 3: a name is what it is bound to where it is used.** `Names.find` knows the scope, the block and the place of each binding.

| Bindings of a name at one place | Answer |
|---|---|
| One, or a later one in the same block or around it | The last one. `{tool.name: tool for tool in tools}` does not change what `@tool` is, because a comprehension has names of its own, and neither does a loop after it. |
| A value that a loop sets further down | It counts, because the next turn sees it. |
| Values in branches, or set by another function, that do not do the same | Gap: "has more than one value". Never all effects together, because a false critical row fails the build of an honest user. |
| Tools on different sides of an `if`, a `match`, a ternary or an `or`: set, appended, or put under one key | Each tool keeps the sides that lead to it. Tools that one run can have together are a combination: from two separate `if`s, or from before the `if` and a side that keeps them. When a combination needs two sides of one `if`, it is no row but the same gap. Without such a combination there is no gap. |
| The same in a loop, a method or a function that can run again after the list was made | Both sides can run, so the tools count together. |
| Lists in several `return`s, or under a key that is not known (`ROLES[role]`, `ROLES.get(role)`, and the keys of `{Role.ADMIN: [send], Role.USER: [read]}`, of which each counts as one of its own) | The one that has all that the others have. When none has, a combination in some of them, or in all of them together, is the same gap. `ROLES["user"]` and `ROLES[Role.USER]` are what stands under that key. |
| Values that do the same, as two HTTP clients | What they do |
| The variable of a loop or a comprehension around the call that makes the agent | Gap: "is another one in each turn of a loop" |
| What is added to a list or a dict | All of it, up to where the name gets a new value, with the sides as above |

Some code is still added up although no run has the tools together. Known shapes include `ROLES.setdefault("reader", []).append(...)`, `ROLES.update(...)` once for each role, a key that is set a second time, a list that is appended to and then replaced on one side of an `if`, a list that a `case` or an `if` inside an `if` replaces and then appends to, a list filtered by the names of the tools, a loop that sorts the tools into two lists by `if` and `else`, and a `return` inside an `if` before the rest of the function adds tools. The guide names them too.

The other way round, a function that calls itself can get the gap where its tools do come together. So can a list that a `break` keeps from being replaced.

### Combinations that are not found

| Code | Why |
|---|---|
| `Agent(tools=[share], handoffs=[reader])`, a `Crew` of two agents, two `ToolNode`s of one graph, and other agents that work together | Each agent is read on its own. |
| `more(TOOLS)`, where `more` appends to the list, and `llm.bind(functions=[...])` | What a function does to a list that it gets is not followed, and `functions=` is not read. |
| A web search tool, or `curl` started as a program, beside a tool that reads a file | The chain analysis has no pattern for these pairs. |
| A shell tool on its own | A Claude Code agent with `Bash` gets an `unrestricted_execution` row. Here `SA003` reports the line. |
| One tool that sends a file with a fixed name or a row of a database | Its code decides that, not the model. |
| `class Desk(Agent): tools = [...]` | No call makes the agent with its tools. |
| An agent in a file that imports no SDK, or tools that a middleware or `knowledge_sources` adds | Nothing in the file says that it is an agent, or has more tools. |
| A shell tool that only its description gives away | Descriptions are not read. The library it uses does count. |

## A file that is not parsed

A syntax error, Python 2, a null byte, nesting too deep for the parser (Python 3.11 gives up at chains of about 1,000 calls, later versions parse 3,000; more than 200 nested parentheses are a syntax error in every version, so such a file is named and fails no audit), more than 256 KiB, aliases that would fill the memory, or any other failure: each line of that file is searched as text, as before this change, and the message says so. This is noisy and never silent, and the other files are not affected. The limit is 256 KiB because Python 3.11 and 3.12 need quadratic time for a long f-string. Files without the suffix `.py` are searched as text as well.

Part 2 loses no row of `SA001` to `SA010`. Over 5,269 files (this repository, the installed SDKs and 692 crafted ones) two kinds of rows differ from `develop`. A small file in punycode is now decoded and read as a tree, so its two `SA003` rows stand at the uses and not at the imports. The line of an import with some 500 parts or more is searched as text too, which gives a row more when a dangerous name stands in it.

## Own patterns

A user's pattern may look for an argument, such as `shell=True`, which no name holds. So the meaning is a field of each check: `match: line`, the default and the meaning until now, or `match: name`. The built-in checks use `name`. Their patterns do not change, because a merged configuration replaces a check by its pattern.

## Who shares the analyzer

| Caller | Effect |
|---|---|
| `ziran audit` on a file or folder | As above |
| Python files of a skill, or started by a hook | The same names, always full severity |
| Baselines | None. A baseline holds the tools and chains of Claude Code agents. Python findings were never in it, and `SA003` on a declared tool does not come from this code. |
| SARIF | The same rule id. The line moves from the import to the use. |
| `--severity` | A finding can become `low` or appear on an alias, so the JSON exit code can change |
| `ziran ci` | None: it reads scan results, not audits |
| Python API | `analyze_file(test_code=...)` and `analyze_directory(commands=...)` are new optional arguments |

## How this fails

- A dangerous tool that the line search found is now silent. The tests hold a table of such lines, from the reviews of this change among others.
- A hostile file makes the parser slow or fills the memory. The size limits hold that, and a file beyond them is searched as text.
- A user's own pattern goes silent. It does not, because its default is the old meaning.
- A combination is missed and the agent reads as clean. So what is recognised as not understood is a gap, the known silent shapes stand in a list, and the output says that a clean result is no proof. The tests hold each shape that was tried, and reach each reading and sending body in 29 other ways.
- An honest agent fails a build. The fixtures hold three agents for each SDK as its documentation writes them, five of them clean.
- A very long name makes a pattern slow or a message huge. Names and texts are cut or refused at the two doors. One test puts a long name in each place and compares the time with a short one, in a process with a limit on its memory.
- A hostile agent uses up the time so that another one is not read. Each agent has its own limit, one of the file is above it, and a cut analysis fails the audit.
- A loop in the reader counts no step. The limit of 10 seconds for a file ends it, and each agent looks at it before anything else.

## Dangerous lines that are silent now

Each of these was reported by the line search. They are in the test table too, as `SILENT`.

| Code | Why |
|---|---|
| `NAME = "terminal"`, `kit.get("terminal")`, `call.name == "terminal"`, `HANDLERS = {"terminal": start}`, `Agent(skills=["terminal"])` | Nothing there says that the word is a tool and not a place in an airport. |
| `t = sandbox.terminal` and then `t.run(x)`, `uses=[self.terminal]` | An attribute that is read is data. What the variable holds later is not followed. |
| `class ToolRegistry: DEFAULT = ["terminal"]` | In a class for tools only names of tools count, or the data of every tool would. |
| `SPEC = json.loads('[{"name": "run_command", ...}]')`, and the same in YAML | The text is not read as JSON or YAML. In `tools=json.loads(...)` it counts. |
| `sandbox.run("x-terminal-emulator ...")` | The word "terminal" is taken out of text that is run, or questions to an agent would count. |
| `return "bash -c ls"` | The way of the text through a function is not followed. |
| `ssh.run(Command("bash -c ls"))` | Text given to an object is taken as its data. Otherwise the instructions of every agent that is run would count. |
| `ssh.put("bash -c ls")`, `python("import subprocess; ...")` | Nothing in these names says that the call runs text. |
| `from kit import run_command` and no more | An import alone. |
| `Toolkit(terminal="local")`, `def f(terminal=True)` | `terminal` with a text, or as a parameter, is taken as data. The use of the parameter in the function counts. |

## Limits that stay

- `getattr(os, "system")` and names built at run time are not found, as before.
- An import counts for the whole file, also where another function uses the same name.
- The path of a module is part of a name, so each use of `from airport.terminal import Gate` is reported.
- Prose handed to an agent, as in `Runner.run(agent, "How do I use bash?")`, is reported. The tree does not tell this `run` from one that starts a program.

## Out of scope

`ziran audit` follows no import into another file of the project. It has no way yet to accept a combination of a Python agent, no time limit over all files together, and it follows a symbolic link to a file. The guide says so.

SA009 (SQL in `execute`), SA007 (`load_tools`), SA006 (`traceback`) and SA002 (one `if not` anywhere counts as validation for all tools) could read calls from the same tree. Their comments and docstrings are part 3, see above.
