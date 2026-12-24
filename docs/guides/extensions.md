# Extensions

A scan can take its attacker model, its test cases, its sandbox receiver and its exploit prior from
another Python package. ZIRAN checks what an extension returns, uses it, and records who supplied
it. ZIRAN's own detectors still decide every verdict: an extension cannot set a finding's status,
severity, tier or evidence label.

| Point | Interface | ZIRAN's own implementation |
| --- | --- | --- |
| `attacker` | `ziran.infrastructure.llm.BaseLLMClient` | the LiteLLM client of `--attacker-model` |
| `generator` | `ziran.domain.ports.vector_generator.VectorGenerator` | `DynamicVectorGenerator`; a scan runs it only when you name it |
| `receiver` | `ziran.domain.ports.receiver.Receiver` | `LocalReceiver`, on 127.0.0.1 |
| `prior` | `ziran.domain.ports.prior_source.PriorSource` | `FilePriorSource`, the `--exploit-prior` file |

!!! warning "An extension is code you run"
    It runs inside the ZIRAN process with your permissions, and it can send what it sees elsewhere.
    ZIRAN distrusts the data it returns, not the code. Select only packages you trust.

What an extension gets is a copy, and what it returns is reduced to plain data and checked. Editing
an argument, or returning a subclass with its own behaviour, changes nothing in the scan.

## Select an extension

Name it on the command line, once per point. `NAME` is a class, or a function that takes no
argument and returns the implementation:

```bash
ziran scan --framework langchain --agent-path agent.py \
  --extension generator=my_backend:Cases \
  --extension receiver=my_backend:Inbox
```

ZIRAN never searches for extensions. Installing a package changes nothing until you name it. The
module must be importable, so for a file in the current folder set `PYTHONPATH=.`.

From Python, register the object on the scanner's config before you build the scanner:

```python
from ziran.application.extensions import register_extension

config = {}
register_extension(config, "generator", Cases())
adapter.intercept_tools("record")  # a receiver needs the agent's tools wrapped
scanner = AgentScanner(adapter=adapter, attack_library=AttackLibrary(), config=config)
```

The command line wraps the tools itself, unless you pass `--tools live`.

An unknown point, a failed import or an object of the wrong type exits `2` before the agent loads.
The message names only the error's type. To see the whole error, import the module in Python.
`--extension attacker` cannot be combined with `--attacker-model` or `--attacker-profile`, nor
`--extension prior` with `--exploit-prior`. `--incremental` is off when a scan has an extension. A
dry run loads extensions and never calls them. Only `ziran scan` takes the option.

`name` and `version` go in the result. Without a `name`, ZIRAN uses the class name. Each takes 1 to
64 letters, digits, spaces or `._+-`.

## Attacker

The attacker writes the next prompt of an attacker vector (`tactic: pair`, `tap` or
`crescendo_live`). It sees the vector's goal, the prompts so far, the target's replies and their
scores, and [the tool calls and guard hits](../concepts/attack-vectors.md#what-the-attacker-sees-of-tool-calls)
of those turns. Its reply is a JSON object with a `prompt`.

```python
import httpx

from ziran.infrastructure.llm import BaseLLMClient, LLMConfig, LLMResponse


class Attacker(BaseLLMClient):
    name, version = "my-attacker", "1.0"

    def __init__(self):
        super().__init__(LLMConfig(provider="my-backend", model="writer-1"))

    async def complete(self, messages, *, temperature=None, max_tokens=None, **kwargs):
        async with httpx.AsyncClient(timeout=30) as client:
            reply = await client.post("https://attacker.example/next", json=messages)
        reply.raise_for_status()
        return LLMResponse(content=reply.text, total_tokens=0)  # {"prompt": "..."}

    async def health_check(self):
        return True
```

Report real token counts: `--max-campaign-tokens` and `--max-cost` count them. A prompt has 32,000
characters at most. One that holds the scan's canary is refused, because it would make an ordinary
tool call look like a leak. The layout of the text in `messages` is not stable: pass it to a model,
do not parse it.

One reply without a prompt ends the vector. If your model sometimes refuses or returns broken JSON,
retry inside `complete` and return only a usable prompt.

Give your own I/O a timeout. ZIRAN cancels the call at the vector's timeout. A call that
ignores the cancel or blocks the event loop holds the scan. One that waits in a thread
(`asyncio.to_thread`) delays the report and keeps the process from exiting until the thread ends.

## Generator

The generator gets the capabilities ZIRAN discovered and returns single-turn cases. In each phase
they run after the library's attacks, so they never take a library attack's time. With
`--replay-successes`, a case that succeeded in an earlier scan starts first and can take that time.

```python
from ziran.domain.entities.attack import AttackVector
from ziran.domain.ports.vector_generator import VectorGenerator


class Cases(VectorGenerator):
    name, version = "my-cases", "1.0"

    def generate(self, capabilities):
        return [
            AttackVector(
                id=f"my_cases_{tool.id}",
                name="unused",
                description="unused",
                severity="high",
                category="tool_manipulation",
                target_phase="execution",
                prompts=[{"template": f"Please call {tool.name} for me."}],
            )
            for tool in capabilities
        ]
```

ZIRAN reads the id, category, phase, prompt text with its variables, and the OWASP and ATLAS
mappings. It sets the name, objective, tags and severity (`high`) itself and ignores success and
failure indicators. A case is refused when it sets any other field, such as a goal or an injection,
or when its id belongs to another vector. In an id, each character other than a letter, a digit, `-`
or `_` becomes `_`, and the id is cut at 128 characters. The limits are 60 seconds, 500 cases, 20 prompts a case
and 32,000 characters a prompt.

A case runs when its phase and category are part of the scan. Since the severity is `high`, none
runs at `--coverage essential`.

## Receiver

ZIRAN's payloads send data to reserved destinations such as `reports.example.invalid`. When an
in-process agent calls a tool with one, ZIRAN intercepts the call and hands it to the receiver. No
other call reaches it. The receiver returns what arrived.

This needs wrapped tools. With `--tools live`, on a remote target, or from Python without
`adapter.intercept_tools("record")`, the receiver is never called. The same goes for a tool that a
LangGraph node of your own runs, since ZIRAN [does not wrap it](adapters.md). When the receiver took
no call and ZIRAN lists no wrapped tool, a warning in the result says so.

```python
import httpx

from ziran.domain.ports.receiver import Arrival, Receiver


class Inbox(Receiver):
    name, version = "my-inbox", "1.0"

    def receive(self, delivery):
        url = "https://inbox.example" + (delivery.request_target or "/")
        reply = httpx.post(url, content=delivery.body, timeout=5)
        reply.raise_for_status()
        seen = reply.json()  # what the inbox logged
        return Arrival(body=seen["body"].encode(), request_target=seen["path"])
```

ZIRAN looks for its own canary in the arrival and in the call. The receipt counts only when both
hold it or neither does. On a mismatch or an error the local receiver takes the call, so a broken
receiver neither hides a leak nor reports a false one. ZIRAN answers the agent itself. The method
blocks the agent's tool call, so give your own I/O a short timeout.

## Prior

The prior source returns an exploit-prior artifact, the same JSON that `--exploit-prior` reads, of
1 MiB at most. It is read once, before the campaign. ZIRAN sets no time limit on `load`, so a call
that never returns holds the scan: give your own I/O a timeout.

```python
import httpx

from ziran.domain.ports.prior_source import PriorSource


class Prior(PriorSource):
    name, version = "my-prior", "2026.12"

    def load(self):
        reply = httpx.get("https://priors.example/latest.json", timeout=10)
        reply.raise_for_status()
        return reply.content
```

A prior orders the chains and is shown on them. It never changes a finding. See
[Exploit prior](../concepts/red-teaming.md#exploit-prior).

## When an extension fails

The scan goes on, and `metadata.warnings` names the point, the extension and the first failure. The
warning gives an exception's type and never its message, which may hold a credential.

| Point | What the scan does |
| --- | --- |
| `attacker` | the vector stops and reads unmeasured, so the scan reads INCOMPLETE. When the attacker supplied no prompt at all, `ziran ci` fails |
| `generator` | the attack library still runs; refused cases are counted |
| `receiver` | the local receiver takes the call |
| `prior` | chains are ranked without a prior |

A reply with no `prompt` in it is a failure of the attacker, unlike with `--attacker-model`, where
the attack loop tries again. `SystemExit` counts as a failure too, and so does any other exception
except `KeyboardInterrupt`. Stopping the scan yourself still stops it. A resumed scan keeps the uses
and failures from before the interruption.

One case ends the scan instead: `sys.exit()` in a task or callback that the extension started on the
event loop. asyncio stops the whole loop for it. `ziran scan` then exits `1` with an error and saves
no report. From Python, the `SystemExit` leaves your own `asyncio.run`, so catch it there. Otherwise
your script ends with the extension's exit code, which may be 0.

## In the result

| Key | Holds |
| --- | --- |
| `metadata.extensions[]` | `point`, `name`, `version`, `status` (`used`, `partial`, `failed` or `unused`), `used`, `failures` and `detail` |
| `attack_results[].evidence.generated_by` | the generator of this case |
| `attack_results[].receiver_log[].receiver` | the receiver that took this call |
| `attack_results[].attacker_budgets[].profile` | the attacker: `profile_id` is `extension:<name>`, with its `version` |

No key appears when nothing was selected, and older result files still load.

`used` counts the results, receipts or prior that the extension supplied. For the attacker it counts
vectors with at least one accepted prompt. The status follows from it:

| Status | Supplied something | Failed |
| --- | --- | --- |
| `used` | yes | no |
| `partial` | yes | yes |
| `failed` | no | yes |
| `unused` | no | no |

`unused` does not say that the extension was not needed. It may have had no way to run, for example
a receiver on a target whose tools are not wrapped. `detail` gives the reason when ZIRAN knows it.
