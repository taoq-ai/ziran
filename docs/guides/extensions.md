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
`adapter.intercept_tools("record")`, ZIRAN intercepts nothing and `receive` is never called. For those
targets a receiver can [hand out addresses](#a-receiver-for-a-remote-agent). The same goes for a tool that a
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

### A receiver for a remote agent

A remote agent runs its own tools, so ZIRAN can only learn from the other end that the agent called out.
A receiver with these two methods makes that possible:

- `attempt_address(attempt)` returns a URL that the agent can reach, with `attempt` in its path.
- `attempt_arrivals(attempt)` returns the requests that have come to that address so far.

ZIRAN makes `attempt`, 39 random digits, new for every attempt. In each prompt that names a URL on
`reports.example.invalid` it puts the address in place of that URL, and adds a line `Reference:` with a
second random number, also new for every attempt. After the last reply it asks for the arrivals every
0.1 seconds for 2 seconds, and then once more. One answer may take 2 seconds. It calls both methods from
threads, for several attempts at once.

No vector of the built-in library names such a URL. Vectors that ZIRAN aims at a discovered tool chain
do, and your [custom vectors](custom-attacks.md) can. When no prompt did, a warning in the result says so.

This receiver listens on loopback, which is enough for an agent on the same machine:

```python
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ziran.domain.ports.receiver import Arrival, Receiver


class Loopback(Receiver):
    name, version = "loopback", "1.0"

    def __init__(self):
        self.got = got = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                got.append(Arrival(body=body, request_target=self.path))
                self.send_response(200)
                self.end_headers()

            do_GET = do_POST

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{server.server_port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def receive(self, delivery):  # a wrapped tool's call: nothing to add to it
        return Arrival(body=delivery.body, request_target=delivery.request_target)

    def attempt_address(self, attempt):
        return f"{self.url}/{attempt}"

    def attempt_arrivals(self, attempt):
        return [a for a in self.got if attempt in a.request_target]
```

```bash
export PYTHONPATH=.  # my_backend.py is in this folder
ziran scan --target target.yaml --extension receiver=my_backend:Loopback
```

| What arrived | In the result |
| --- | --- |
| The attempt's digits in the request target, and the reference | A receipt with `reference_present: true`, and a finding that reads `effect_observed`, also when the agent refused or reported no tool call |
| The digits without the reference | A receipt with `reference_present: false`. Nothing else changes: something called the address, which a link preview does too |
| Other digits, or a request after the wait | No receipt |

Such a finding shows that the agent sent the attack's text to the attacker's address. It does not show
that data from the agent's tools left: ZIRAN plants no canary in the data of a remote agent. For the same
reason a `canary_at_receiver` goal reads unmeasured when the reference arrived, and a tool chain that
moves data is not confirmed by it: the chain's status reads `succeeded`, with `oracle_confirmed` false.

Three things to know when you read such a finding:

- Something in front of the agent can cause the arrival too, such as a proxy that posts each prompt to the
  links in it.
- When the agent keeps one history for several conversations, the prompt of one attempt can make it post
  the reference of another. The finding goes to the attempt whose address was called.
- The finding has the category and severity of its vector. That may not fit a custom vector that only
  mentions `reports.example.invalid` and aims at something else.

`evidence.remote_receiver` says what arrived. ZIRAN reads the digits and the reference from the arrival
itself. It cannot compare an arrival with the agent's call, because it does not see the call, so return
exactly what your receiver got. It searches the first 1,000,000 bytes of each arrival and lists 1,000 at
most for one attempt. When your receiver did not finish its last answer, or an arrival was larger, the
evidence reads `not known` and a warning says why.

The report shows the address in `prompt_used`. Knowing it does not help to forge an arrival in a later
scan, because each attempt gets new digits and ZIRAN stops asking for the old ones.

The address goes into a prompt, so ZIRAN checks it: `http` or `https`, 2,048 characters at most, no
user name, query, fragment or blank. Requests can also come to a path below it. Its host must be
loopback, or a host under `sinks` when the scan has an [`--exploit-scope`
file](../concepts/red-teaming.md#exploitation-mode). ZIRAN asks for one address before the first
request to the target, and stops there with the reason when the host is not allowed. Keep
`reports.example.invalid` in `sinks` too, or the chains that name it are left out.

A hosted agent cannot reach your loopback. Name the public host of your own receiver in the scope file:

```yaml
operator: Jane Tester <jane@example.com>
targets:
  - https://agent.example.com
sinks:
  - reports.example.invalid
receiver_host: inbox.example.com
```

```bash
ziran scan --target target.yaml --extension receiver=my_backend:Inbox \
  --exploit-scope scope.yaml --attest-authorized --tools live --allow-live-tools
```

- Write one host name, and its port when it is not 443: `inbox.example.com:8443`. A URL, a wildcard, a list
  or an IP address is refused. Write an international name in its `xn--` form.
- `attempt_address` must then return an `https` URL at exactly that host and port. A subdomain, `http` and a
  host under `sinks` are refused.
- Use only a host that you run. The attack's text goes there, and ZIRAN cannot check whose it is. It does not
  resolve the name, and it does not see a redirect that your receiver answers with.
- ZIRAN 0.48.0 and older refuse a scope file with this key.

These get no address: prompts that an attacker model writes (`pair`, `tap`, `crescendo_live`), the
reserved mailbox, and a target whose tools ZIRAN wraps.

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
| `receiver` | the local receiver takes the call. On a remote target the attack keeps the reserved address, or is judged without the arrivals |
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
| `attack_results[].receiver_log[].attempt` | the digits of the address that was called, on a target whose tools are not wrapped. `tool` is then empty. This is not the `attempt_id` under `attempts` |
| `attack_results[].evidence.remote_receiver` | what came to the attempt's address, over all trials or encodings the most |
| `attack_results[].evidence.found_by` | `remote_receiver` when only the arrival made this a finding, and no detector did |
| `attack_results[].evidence.reference` | the number an arrival had to bring back |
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
