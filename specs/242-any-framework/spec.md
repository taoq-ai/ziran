# Scan an agent of any framework

Active | feat/any-framework | 2026-12-24

The item in our words: `ziran scan` knows eight frameworks, and an agent of any other cannot be scanned in process, although the guide shows how to write an adapter. A user can now name an adapter class of their own, or give ziran a function and a list of tools. The tools are then recorded, stubbed and injected as for a known framework. A test kit says whether an adapter does what a scan relies on, and ziran's own adapters pass it.

## Acceptance

- Given an agent of a framework ziran has no adapter for, when its file wraps a function and two tools as the guide shows and `ziran scan` runs, then the scan lists both tools, records their calls and can run them in stub mode.
- Given an adapter class in another package, when it is named on the command line, then `ziran scan` uses it, and a package that is only installed is never loaded.
- Given the contract test kit, when it runs on each built-in in-process adapter and on a broken example adapter, then the built-in ones pass and the broken one fails with the rule it breaks.

## The function adapter

`agent = FunctionAdapter(answer, tools=[lookup_order, send_email])` in the agent file, and `--framework function`. `answer(messages, tools)` gets the whole conversation and the tools, and returns text.

**How a tool stays guarded.** The function gets the tools as an argument, as the brief asks. That alone does not help an agent that was built earlier, or a function that closes over its tools: they would run for real in stub mode. ziran cannot find every such path by reading the code. So the wrapper goes into the tool function itself: Python lets a function's `__code__` be replaced, and every reference to the function then runs the wrapper. The original body lives on in a new function object that only the wrapper holds. A function also keeps its closure, so the new code is compiled with as many free variables: code that only claims them crashes the interpreter when a debugger or an error tracker reads the locals of a failed tool. The other adapters change the user's tool objects in place too.

This works for plain Python functions only. Anything else (a method, a class, a builtin, a generator) is refused when the adapter is built, with the advice to list the function the object holds, or else a `def` that the agent gets too. So each call of a listed function passes the wrapper.

**The scan says what it did not see.** The wrapper sees calls of the listed function and nothing else. When the agent holds another object of the same tool, for example a LangChain tool while the user lists a `def` around it, the object runs for real, in stub mode and under a scope too. ziran cannot tell that from a tool the agent did not use. So after a scan the warnings name each listed tool that no call reached and give both readings, and the error for a tool object tells the user to list the function the object holds.

| Considered | Why not |
|---|---|
| Wrapped copies as the argument only | A function that uses the originals runs them for real, and only the warning about tools no call reached hints at it. |
| Search closures and globals for the originals, and stop | Misses attributes and registries, and stops sound agents. |
| A profile hook that refuses the original's frame | Python removes the hook when it raises, so the second call would run. |

**What it cannot see** stands in the guide and in the result's warnings: tools that were not listed, sub-agents and guards on every scan, listed tools that no call reached, and the number of calls from a thread or a background task outside an attack's turn. They go through `scan_warnings` of the port (spec 240). An adapter of a user can break there, so the one reader turns an error or a wrong type into a warning: the report is never lost to it.

## `--framework MODULE:NAME`

The same syntax, loader and words as `--extension`. The adapter is looked up before the agent file runs. Then `NAME` is called with the file's `agent`. A failure exits 2 with the error's type. An error in the agent file itself exits 1, as for the known names. Nothing looks for installed packages.

A named adapter counts as in-process, because ziran imports the agent it gets: its installed packages feed the AI-BOM and its calibration family is `in_process`. `--incremental` is off for it.

## One table

`FRAMEWORKS` in `application/factories.py` holds one row per framework: the package and extra for the message, the adapter, how the agent file is read, and whether it runs in process. `--framework` of `scan` and `discover`, the loader, the calibration family and the files in the calibration hash read it. A test asks for a kit case per in-process row.

The prompt of `ziran init` offers five names and `ziran pentest --framework` takes five. Both are smaller on purpose, and widening them would change what these commands accept. They stay.

## The kit

`ziran.testing.check_adapter(build)`. `build` gets a tool of the kit's and returns an adapter around a scripted agent that has it. Because the kit owns the tool, it sees whether the body ran and whether the call was on record before. The rules are listed in the guide.

"Two at once" asks that each of two attacks gets an answer with its own word and its own calls. It does not ask that neither prompt shows up in the other's conversation: on this base the Anthropic adapter sends the prompt of an attack that still runs, and spec 241 changes that.

**CrewAI breaks "two at once" on this base**: a crew refuses a second kickoff. Spec 241 (branch `fix/crewai-one-at-a-time`) fixes it and adds `run_lock` to the port. Until that attribute exists the test expects this one failure. From then on the case must pass, with no edit.

## How this fails

- A listed function runs for real in stub mode. The kit's `stub` rule and the tests with a closure and a thread hold this.
- Another object of a listed tool runs for real, and the report reads as if it was watched. The warning on unreached tools holds this, with a test on a real LangGraph agent.
- A scan reads clean because calls were not seen. The two warnings hold this.
- A known framework gets another message, exit code or calibration family. Their tests pass. Two that faked a missing package through `__import__` now do it through `sys.modules`, because the loader calls `importlib`.

## Out of scope

- Adapters for Claude Agent SDK, Strands, Google ADK and Pydantic AI, which come next.
- Token counts, delegation, guards and streaming of the function adapter.
