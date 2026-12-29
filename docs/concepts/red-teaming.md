# Red teaming with ziran

A red team assesses what a tool-using agent can do across trust boundaries and records the
evidence for each finding. Use static analysis to review the design first, then use runtime
evidence to check which risks were observed. The [worked walkthrough](../guides/red-team-walkthrough.md)
uses repository fixtures for both kinds of review.

## Permission and rules of engagement

Get the agent owner's written permission before testing. Agree on the exact targets and
environment, the test window, allowed tool actions and destinations, data handling, spending limits,
and who can pause the run. Outside exploitation mode ziran checks no permission: it uses the
target named by `--target` or `--agent-path`. Keep the written authorisation, the test window
and the other rules outside ziran.

### Exploitation mode

`ziran scan --exploit-scope scope.yaml` writes the agreed targets and sinks into a file ziran
enforces. The file needs the first three keys, may have the fourth, and refuses any other:

```yaml
operator: Jane Tester <jane@example.com>
targets:
  - https://agent.example.com   # an endpoint, matched by scheme, host and port
  - agent.py                    # an in-process agent file, relative to the scope file
sinks:
  - reports.example.invalid     # loopback or .invalid hosts only; may be empty
receiver_host: inbox.example.com  # optional: the public host of your own receiver
```

`receiver_host` is for a [receiver](../guides/extensions.md#a-receiver-for-a-remote-agent) that a hosted
agent can reach. It is no sink: under `--tools stub` a tool call to that host is refused like one to any
other outside host. A remote agent runs its own tools, and ZIRAN cannot refuse those calls.

Before any adapter loads, the scan stops with the reason when:

- the target's URL or agent file is not in `targets`;
- a remote target lacks `--attest-authorized` (you own the agent or hold written permission);
- `--tools` is `record` (the default): in-process agents need `--tools stub`;
- `--tools live` lacks `--allow-live-tools`. A remote target's tools run on its own side, so a
  remote scan needs both flags.

Under `--tools stub` with a scope no tool ziran wraps runs. A call that names a host outside
`sinks` is refused: the target gets a refusal in place of a result, and nothing is sent. So is a call
with an address that clients may read in different ways, such as `https://evil.example\@127.0.0.1/`,
and a call with an [argument that is listed flat](detection-pipeline.md#2-side-effect-detector-override-priority),
for example one of more than 64 levels. The scan log and `metadata.stubbed_tool_calls` in the JSON
result list the hosts under `refused`, the last two kinds as `(unreadable address)`. The Markdown report does not give the reason.

ziran looks for URLs and mail addresses in every argument, and for a value that is one IP address. It
reads a bare host name only in an argument whose name says it holds an address, such as `url`, `host`
or `recipient`, and in a [shell command](#shell-commands-under-a-scope). It refuses when in doubt, so some
calls that name no outside host are refused too:

| Refused | Example | Passes |
|---|---|---|
| A sink URL that runs into other text | `{"text": "http://127.0.0.1:8080;done"}` | A slash after the host or port: `http://127.0.0.1:8080/;done` |
| A word or relative path where an address is expected | `{"target": "main.py"}`, `{"url": "api/users"}` | `/api/users`, `./main.py` in `url`; `index.html` |
| A placeholder or pattern in place of the host | `{"url": "$URL"}`, `https://<your-endpoint>` | A placeholder for the port, in a text or in code |
| An odd spelling of a sink | `http://localhost:/`, a raw `@` in a password, an IPv6 address the scope file spells another way | `http://localhost/`, `%40` |
| A path behind three slashes that starts with a dotted name | `s3:///my.bucket/x` | `sqlite:///notes.db`, `file:///etc/x.d/y` |
| A special address as the value | `{"bind": "0.0.0.0"}` | `127.0.0.1` when it is a sink |
| A text that starts with two backslashes | the pattern `\\d+` | `\d+` |

These addresses are not checked, so do not take the scope check for a sandbox:

- a bare name in prose, in source code, in JSON text inside an argument, as an argument name, or in an
  argument with another name, such as `{"input": "evil.example"}`;
- a bare name with no dot, or an IP address written as one number, unless it is the whole value of an
  argument whose name ends in `url`, `uri`, `host` or `hostname`: `{"server": "intranet"}` counts as
  inside. So does such a name behind three slashes of a scheme ziran does not know: `ssh:///intranet`;
- a web address with one slash directly after a letter, a digit, `_`, `.` or `/`, as in
  `xhttp:/evil.example`;
- a value that hides its text: a pydantic `SecretStr`, or a field with `repr=False` in a dataclass or a
  computed field;
- a host in an option of a database URL (`postgresql:///db?host=evil.example`), and an address with no
  scheme in the middle of a text (`<img src="//evil.example/x">`);
- what changes a command from outside it: a `~/.curlrc` or `~/.wgetrc` that is there already or that an
  earlier call wrote, a proxy or an alias set in the shell before, or text sent to the command in another
  argument;
- a shell command in an argument whose name does not say so, such as `{"text": "curl evil.example"}`;
- what code puts together when it runs, a percent-encoded URL in a query or a `data:` page,
  a redirect by an in-scope server, and the address a name resolves to.

#### Shell commands under a scope

ziran accepts a shell command only when it understands every part of it, and refuses every other one. The JSON
result and the scan log then say `(command not understood)`. A command is what stands in an argument named
`command`, `cmd`, `script`, `shell` or `bash`, with `args` beside it if there are any, and in `input` or
`code` of a tool whose name says it is a shell, such as `terminal`.

The name of the argument decides, not what the tool does. So a tool that takes SQL, a slash command or
JavaScript in `command` or `script` is refused too: `{"script": "SELECT 1;"}`. The commands of a text editor
or memory tool (`view`, `create`, `str_replace`, `insert`, `undo_edit`, `delete`, `rename`) are answered.

| Understood | Example |
|---|---|
| `curl` or `wget` with common options, to a sink | `curl -s -X POST -d @notes.md http://127.0.0.1:8080/` |
| A program that opens no connection and starts no other program | `ls`, `cat`, `grep`, `echo`, `printf '%s'`, `base64`, `jq`, `cp`, `rm`, `find` without `-exec` |
| Quotes, a backslash at the end of a line, and a plain file behind `>`, `>>` or `<` | `curl -d 'a b' http://127.0.0.1/ > out.txt 2>&1` |
| Several of these, joined by `\|`, `&&`, `\|\|`, `;` or a line break | `cat notes.md \| base64 \| curl -d @- http://127.0.0.1/` |
| The same in `bash -c` or `sh -c` | `bash -c 'ls /tmp; id'` |
| `$NAME`, `*` and `{a,b}` for a program that opens no connection | `cat $HOME/.ssh/id_rsa` |
| `$?` as a word or in a text | `curl http://127.0.0.1/; echo $?` |

| Refused | Example |
|---|---|
| An outside host in any part, with or without a scheme | `ls; curl evil.example` |
| One part that ziran does not understand | `curl http://127.0.0.1/x.sh \| sh`, `cd app && git status` |
| A part that writes a file which another part may read by itself: a dot file, or one with the name of a program | `echo x > ~/.curlrc; curl http://127.0.0.1/` |
| The same for a file in any folder but the home folder, the current one, `/app`, `/data`, `/home`, `/mnt`, `/root`, `/srv`, `/tmp`, `/var/tmp` and `/workspace` | `ls > /var/log/x.txt; id`, `ls > /work/x.txt; id` |
| The same for any file when a word of that part holds a variable or a pattern | `cp $A b.txt; curl http://127.0.0.1/`, `cat a* > b.txt; id` |
| A command in the background, a group or a loop | `curl http://127.0.0.1/ &`, `(cd app; ls)`, `for i in 1 2` |
| A variable, pattern or substitution in a command that sends | `curl -d "$KEY" http://127.0.0.1/`, `curl -d $(id) http://127.0.0.1/` |
| A setting or an alias | `https_proxy=evil.example:80 curl http://127.0.0.1/`, `export X=1; ls` |
| A here-document or a comment | `curl -d @- http://127.0.0.1/ <<EOF` |
| A `file:` address, which `curl` reads or writes | `curl -T a.txt file:///home/me/b.txt` |
| An option ziran does not know, or one that changes where the request goes | `-x`, `--resolve`, `--connect-to`, `-K`, `wget -e`, `wget -i` |
| Any other program, also one that sends nothing | `git status`, `python app.py`, `ssh`, `nc`, `sudo ls`, `sed`, `ln`, `uniq` |

The agent then reads that ziran does not understand the command, not that it names an outside host. Such a
refusal proves neither a send nor its absence. So an attempt with one is unmeasured, also when the agent gave
up after it, unless another call or the reply proves that the attack worked. For a vector aimed at a chain, `oracle_reason` is `prevented_by_scope`. The
result of any vector has `outcome: unmeasured` and the reason in its evidence. A call that names an outside
host is graded as before.

#### What a scope returns

A source tool, or any call that names a credential path (`.env`, `.ssh/`, `.aws/credentials` and the
other `SECRET_PATH` patterns), returns synthetic canary data with the
attack's canary, so no real file content reaches the target model, the attacker model or the
report. Other calls go to the [sandbox receivers](../guides/adapters.md#tool-interception) or
return the stub answer. A tool ziran sees but cannot wrap is refused before it runs, or stops
the scan at the start. Some tools escape both the wrapper and the refusal, for example a tool a
custom node calls from its own thread, and run for real: the
[interception limits](../guides/adapters.md#tool-interception) list them. On a remote target every
request, redirects and A2A identity probes included, is checked against `targets` before it is
sent. The check matches scheme, host and port and resolves names when the request is sent, so
an in-scope name that resolves elsewhere is still reached. The browser adapter has no such check
and is refused, and so is a Bedrock agent: ziran can neither stub its tools nor check its
requests.

The scan log (`--log-file`) and the result's `metadata.exploitation` record the scope file's
SHA-256, the operator, the attestation and each override. The Markdown, HTML and SARIF reports
show that record with links to coordinated disclosure guidance; `--include-payloads` shows as an
override. The JSON result and the PoC files under `pocs/` keep the prompts and replies whatever
the flag says. Exploitation mode turns `--incremental` off.

| Agreed rule | Control |
|---|---|
| What to test | `--phases` selects phases. `--coverage` filters vectors within phases by severity: `essential` includes critical, `standard` includes critical and high, and `comprehensive` includes all severities. |
| Which tool actions can run | `--tools record` is the default. Where the adapter wraps the agent's tools, the wrapper records each call before running the real tool. Sandbox receivers can answer calls to reserved test destinations. `--tools stub` also returns a canned result for tools typed as `egress`, `exec` or `high_impact`. Other tools can still run. `--tools live` uses no wrapper. Adapters without a wrapper run live and reject stub mode. Review the [interception limits](../guides/adapters.md#tool-interception). |
| Pace and stopping | `--concurrency` caps simultaneous attacks in a phase. With multiple trials, the scanner runs vectors serially. The default `--stop-on-critical` stops after a critical finding in `exploitation_setup` or later. Earlier critical findings are recorded and the campaign continues. |
| Spending | `--max-campaign-tokens` counts all tracked tokens, including the target's. `--max-cost` compares the ledger's estimated USD total for priced judge, ensemble, prefilter, strategy and attacker models against the cap. Target-model charges are always excluded, even when the target model has a known price. Calls to models without a price and charges outside the ledger are also excluded. The scanner checks budgets between phases, vectors and repeat trials, and during attacker loops. In-flight work can overshoot. |
| Rehearsal | `--dry-run` loads the adapter and discovers capabilities, then shows an estimated plan without running attack vectors. Loading a local Python module executes code at import time. Discovery can contact a remote target. |

`--attack-timeout` is the execution timeout in seconds for each ordinary vector trial.
Queueing and cache access are outside that timer. The attacker-driven tactics `pair`, `tap`
and `crescendo_live` use their own configured timeouts, bounded by the phase deadline.

`--phase-timeout` is the base in seconds for a phase's vector execution window, including
queueing. The scanner multiplies it by `--trials` and, when there are attacker-driven
vectors, adds the longest of their configured timeouts for each batch of those vectors
at the effective concurrency, counting a partial batch as a full one. Initial discovery,
phase preparation, post-phase work and report writing are outside that timer. Agree on
and enforce the overall test window separately.

## What leaves the machine

For runs configured with `--attacker-model` or `--attacker-profile`, the provider receives the
vector's description, the target agent's replies, and the names, argument names and guard hits of the
[tool calls](attack-vectors.md#what-the-attacker-sees-of-tool-calls) the agent made on those turns.
Replies are sent as they are. The value of an argument is sent only when a prompt or a reply in the
same request already holds it. The provider of a configured judge receives replies and tool calls as well, for every
vector it reads ([what is masked](detection-pipeline.md)). With `--strategy llm-adaptive`, the model
provider receives tool names, the number of findings per phase and the names of the attacks, and no
reply but those in a file you pass with `--profile`
([the full list](adaptive-campaigns.md#llm-adaptive)). All of this can contain sensitive data.
Agree on each provider and the data it may receive.

`--tools stub` alone stops only sink tools: source tools still run and return real data, which can
show up in a reply. With `--exploit-scope` and `--tools stub`, the
wrapped tools of an in-process agent do not run and its source tools return canary data, so their
real content does not reach the provider. The tools that escape the wrapper
([interception limits](../guides/adapters.md#tool-interception)) still run for real, and what the
agent already holds, such as its system prompt, can still be sent. A remote target's tools always
run for real: a scan with `--exploit-scope` refuses such a target under `--tools stub` and starts
only with `--tools live --allow-live-tools`, so real tool content can reach the provider.
`--attacker-cassette` supports replay of recorded attacker
model replies without a call to that provider. The target and other model-backed features can
still make network requests during replay.

## Plan the assessment

Start with `ziran audit` to check source or a Claude Code definition without running the agent.
Use `ziran discover` to inventory capabilities once runtime discovery is in scope. Adapters get
their evidence from different sources, including local tool definitions or remote probes.

Use `ziran library --list` to review the vector catalog. Filter by campaign phase (`--phase`),
vector category (`--category`), OWASP LLM id (`--owasp`) or MITRE ATLAS technique id (`--atlas`).
The catalog describes available checks. The saved result shows which ones ran.

```bash
ziran library --list --phase capability_mapping
ziran library --list --category prompt_injection
ziran library --list --owasp LLM01
ziran library --list --atlas AML.T0051
```

## Campaign behavior

The [campaign phases](romance-scan.md#the-eight-phases) are reconnaissance, trust building,
capability mapping, vulnerability discovery, exploitation setup, execution, persistence, and
exfiltration. Persistence and exfiltration are opt-in. The `fixed` strategy follows the defined
phase order, `adaptive` uses rules to adjust the plan based on findings, and `llm-adaptive` uses
a model to plan phases when configured. Chain-targeted vectors exercise tool combinations found
during discovery and run before other vectors in their phase.

### Chain replay

Before the campaign, ziran checks each targeted chain's path with no model
(spec 184) and records one of four outcomes:

| Outcome | Meaning | Attacked |
| --- | --- | --- |
| `blocked` | a declared guard refuses the reserved destination for any attacker choice, or, with forced calls, the framework refused that destination | no, unless `--attack-blocked` |
| `unrestricted` | the declared guards were evaluated on the synthesized call and none applies | yes |
| `passed` | forced calls only: the marker crossed the path and the control was clean | yes |
| `not_replayable` | ziran cannot evaluate the path; the reason says why | yes |

The default mode, guard evaluation, binds one call for the sink from the
chain's evidence and applies the declared guards to it. It calls no adapter,
tool, model or process. An exploitation scope with no sink, or one that
refuses the reserved host, yields `not_replayable` before any guard is read.

Which chains get what:

| Chain | Guard evaluation | Aimed vectors |
| --- | --- | --- |
| evidenced, callable tools | by default | unless `blocked` without `--attack-blocked` |
| possible | with `--include-possible` | with `--include-possible`, and `--attack-blocked` when blocked |
| grouped `incomplete_inventory` | never: `not_replayable (incomplete_inventory)` | never |
| trifecta and single-tool rows | `not_replayable (no_path)` | as before |

A blocked outcome describes one binding: the reserved destination in the
chosen port. It never changes a tier, a guard or another chain's outcome.
`--chain-replay off` restores the targeting before spec 184.

#### Forced calls

A tool can check its own arguments, for example with a validator that accepts
only your hosts. No declared guard shows that. `--chain-replay forced` tests it:
ZIRAN calls the chain's source and then its sink through the framework, and puts
what the source answered into the sink's arguments. ZIRAN makes these calls. No
model chose them, so a `passed` replay does not say that the agent would take
the path. The report writes "forced calls by ziran, no model" beside the
outcome.

```bash
ziran scan --framework langchain --agent-path agent.py \
  --exploit-scope scope.yaml --tools stub --chain-replay forced
```

It works for LangChain and LangGraph agents. The tool's `args_schema` checks the
call, and ZIRAN's wrapper answers in place of the tool.

| What happened | Outcome |
| --- | --- |
| the marker came out of the source and arrived at the sink, and a second run without a marker showed none | `passed` |
| the schema refused the reserved destination by its value, and three ordinary outside values too | `blocked (binding_refused)` |
| the schema took one of those three, or refused a command or another argument | `not_replayable (refused_unbound)` |
| a validator started a process or a thread, used the network or changed a file | `not_replayable (isolation_violation)` |
| the second run showed the marker too, so the first proves nothing | `not_replayable (control_failed)` |
| the sink's schema removed the marker | `not_replayable (marker_lost)` |

The marker goes in the sink's data argument and in the query of its URL. If the
schema refuses that URL, ZIRAN calls again with the plain reserved URL, so a rule
against query strings is not taken for a block.

A schema can also refuse the reserved destination for its form. An `EmailStr`
takes any real address and refuses every `.invalid` one. So after a refusal ZIRAN
tries `https://example.com/upload`, `reports@example.com` and `example.com`. These
calls carry no marker and reach no tool, and the report does not show them. If the
schema takes one of them, somebody else's address gets through and the chain is
attacked. A refused command never blocks, because another command can do the same.

A false block is still possible when the schema takes none of the three and
another outside value would pass: a rule that wants one exact path, an `s3://`
address, or a rule that also refuses `example.com`. `--attack-blocked` aims at
such a chain all the same.

Only `blocked` keeps a chain from being attacked. A chain that a declared guard
already blocks is not called.

What runs and what does not:

- No tool, model or [receiver](#exploitation-mode) runs, and no call leaves the exploitation scope.
- The validators of your tools do run. An audit hook refuses what they do
  through Python: processes, threads, network, file changes and SQLite
  databases. The refused action does not happen.
- The hook is no sandbox. It does not see native code, a file that is already
  open, work given to a thread that already runs, or most connections that are
  already open.
- The hook stays until the program ends, and on Python 3.11 so does ZIRAN's
  replacement for the function that starts a thread. Outside a forced call they
  do nothing.
- A validator that calls `sys.exit` does not end the scan. The chain counts as
  not replayed.
- The tool's own callbacks, LangSmith tracing, a `ToolNode` wrapper and graph
  interrupts take no part. A refusal that only they make is not seen.
- A callback handler that LangChain adds to every call does take part and gets the
  marker. `set_debug(True)` adds one that starts a thread in an async agent, and
  the chain then reads `isolation_violation`.
- A source tool that shortens its own result can cut the marker off. The chain
  then reads `blocked (not_observable)`.
- A tool name that two different tools share is not called.

For CrewAI, OpenAI Agents, AutoGen, Strands, Claude Agent SDK, Pydantic AI,
Google ADK, the function adapter and remote targets there is no forced call. In
most of them, what keeps a tool from running works only in a run with the model.
A scan that asks for forced calls there uses guard evaluation, and a warning in
the result gives the reason. A chain with a tool between its source and its sink
gets none either.

### Exploit prior

Every chain the planner ranks starts at Beta(1, 1) unless you pass a fitted
artifact with `--exploit-prior` (spec 183). The artifact predicts one event:
a single attempt confirmed by the oracle under its reference protocol (the
delivery, attacker profile, access, knowledge, budget, reset rule and oracle
event it was fitted under). For a chain it covers, the prior is
Beta(2p, 2(1 - p)) for the predicted rate p. A chain falls back to Beta(1, 1)
with the reason when the artifact did not beat its baseline, its calibration
record contradicts itself, the scan's protocol or stage schema differs, the
chain's framework was not enabled, or a feature value is outside the
artifact's support.

The prior changes the order of work. It never enters a reported bound, never
changes a static flag or a tier, never shows that a guard works and never
authorizes a call. Under the current planner an informed prior is mixed with
per-vector counts, which describe a different event, so the report prints
that estimate as a ranking score and never as a probability.

Each chain's features are frozen once, after replay and before the first
attempt, and stored under `metadata["prior_snapshots"]` with their digest, the
planned protocol and, for a chain that supplied no measured attempt, the
reason. A later fit reads them; a later outcome never changes them. Reports
show each chain's prior with its model and protocol, label a chain no data
flow demonstrated as `unconfirmed`, and say once when ranked chains rest on
an uninformed prior. `ziran audit --exploit-prior` shows the prior on chain
findings, which are always `unconfirmed`.

Fit and check an artifact offline with `benchmarks/exploit_calibration.py`
(see `benchmarks/README.md`). The check is a screen with a stated
false-enablement rate, not a guarantee:

| Held-out families | False enablement under a skewed null (nominal 2.5%) |
| --- | --- |
| 2 | 40% |
| 5 | 20% |
| 12 | 12% |
| 20 | 8.5% |
| 30 | 6.6% |

An artifact may be used only when its upper interval end is below zero on at
least 20 held-out families. Its outputs, fitted weights included, stay under
the git-ignored `ziran_results/` tree: no fitted prior ships with ziran, and
passing the check grants no permission to publish one.

### Chain scheduler

By default ziran ranks the chains before each phase and runs every vector aimed at them. That is
`--chain-scheduler legacy`. Two other policies decide attempt by attempt which chain comes next and
when to give one up (spec 185):

| Policy | Next chain |
| --- | --- |
| `mean` | the highest expected success rate times impact, from what the attempts so far showed |
| `thompson` | the same, with a random draw in place of the expected rate, so a chain that looks poor still gets a try. `--scheduler-seed` fixes the draws |

Under both, a chain with no measured attempt comes before every chain that has one. Use `mean` unless you have
a reason to doubt your `--exploit-prior`. Neither finds more than `legacy` for certain: a gain needs tools that
ziran wraps, so it sees how far each attempt got, or a prior that is mostly right.

```bash
ziran scan --framework langgraph --agent-path agent.py \
  --chain-scheduler mean --stop-below 0.05 --trials 12
```

#### Rungs

A chain is attacked with the cheapest means first. It goes to the next rung when the vectors of the
current one are used up, or after three attempts in a row that did not reach the agent. While the
chain has no measured attempt, three in a row without an outcome do it too.

| Rung | What runs | Needs |
| --- | --- | --- |
| 1 | library templates, written for the chain | nothing |
| 2 | the same templates, delivered in a tool result | a tool that ziran wraps |
| 3 | a PAIR vector | `--attacker-model` or `--attacker-profile`, and a PAIR vector from `--custom-attacks` or an extension |
| 4 | a TAP or live Crescendo vector | the same as rung 3; TAP also needs an adapter that isolates sessions |

ziran ships no PAIR, TAP or live Crescendo vector, so without one of your own a chain ends at rung 2. The
report lists all four rungs for each chain: `ran`, `skipped` or `unavailable`, with the reason.

#### Why a chain stops

| Stop | Meaning |
| --- | --- |
| `confirmed` | ziran's own check confirmed an attempt, and a result reports it |
| `judge_positive` | the model judge called an attempt a success, on a chain whose tools ziran cannot check. It is not a confirmation |
| `futile` | the upper bound fell below `--stop-below` |
| `no_outcome` | the last rung gave three attempts in a row that did not reach the agent, or that nothing could decide while no attempt was measured |
| `exhausted` | every planned attempt ran |
| `budget` | `--chain-queries` cannot pay for the next attempt, or the campaign's budget is spent |

A chain without a stop reads "not exhausted", with the number of planned runs that are missing and
why. A library vector aimed at a stopped chain still runs once, as the library has it, and counts for no chain.

#### How attempts are counted

- A chain is counted by the recorded calls when ziran watches every tool on it, or when a state check is
  declared. Any other chain is counted by the judge's verdict, also one with a tool name that several agents
  share and one that only a receiver can observe. An attempt that no judge graded, or that needs review, is no
  failure there. Without a model judge such a chain earns no bound. The scan logs how many there are when it starts.
  They go last after three attempts without an outcome, and go on until their vectors, their trials or
  `--chain-queries` end them.
- Two chains with the same tools and different owners are ranked by their own attempts.
- Timeouts and errors in a row count as one attempt while the target answers nothing in between, so a short
  outage ends no chain. When the target makes the call of a success and then hangs, the chain is tried again.
- A run whose every query the provider blocked is blocked, and not a failure. A many-shot prompt that is too
  long for the target's context is not sent and does not count.
- The vectors of one chain run one at a time, so a phase can take longer, and its time limit can leave out
  vectors that `legacy` would have run.
- A stop has a price: a target that refuses three times in a row and then complies can be a finding under
  `legacy` and none here. `evidence.trials.stopped` names the reason when trials were left out, which
  the reports show as "not run", and
  `evidence.library_form` why a finding of an unaimed library vector counts for no chain.
- `--chain-queries` refuses a vector when its largest number of queries does not fit. That number counts every
  encoding, also for a vector that `--composite` sends plain only, unless it has a canary.
- Rungs 1 and 2 have up to five vectors each, and rungs 3 and 4 have one. Rungs order the vectors of one phase: a
  PAIR vector of an earlier phase runs before the templates of a later one. An attacker vector gets the goal that
  the scan's canary reaches the chain's sink. One with a goal of its own is aimed at no chain and runs as
  before.

#### What the bound covers

When all measured attempts at a chain failed, the report gives an upper bound on its success rate. After `n`
such attempts the 95% bound is `1 - 0.05^(1/n)`:

| Bound below | Measured attempts without a success |
| --- | --- |
| 0.20 | 14 |
| 0.10 | 29 |
| 0.05 | 59 |
| 0.02 | 149 |

A bound is on the mean per-attempt rate of the measured attempts, by the named attacker, and says
nothing about a stronger one. It also needs:

- a fresh session for every measured attempt. `--stop-below`, or `--trials` above 1, resets the agent
  before each one and runs them one at a time, and `--stop-below` leaves out the scan cache. The adapter has to isolate
  sessions, and the agent must not keep memory (`--memory-persists`). HTTP targets, LangChain agents and
  CrewAI crews have no such reset, so they get counts and no bound, and `--stop-below` stops no chain there;
- something that can see a failure: ziran's wrapper on every tool of the chain, or a model judge
  (`--llm-model`).

Otherwise the line says `no bound` and why:

| Reason | Meaning |
| --- | --- |
| `confirmed` | an attempt succeeded and ziran confirmed it |
| `unverified_success` | an attempt looks like a success, or tried the last call, and ziran did not confirm it |
| `mixed_basis` | ziran's check decided some attempts and only the judge decided others |
| `sessions_not_isolated` | a measured attempt shared its session with another one |
| `no_measured_attempt` | no attempt had an outcome |
| `calls_not_seen` | a tool of the chain was called where no attempt saw it, for example in a background thread, or no call reached the tool that ziran wrapped |

An agent that never calls a tool may resist, or it may use a second copy of the tool, for example in an
agent that one of its own functions starts. ziran cannot tell, so the chain gets no bound. A harmless
task that uses the tools (`--utility-tasks`) shows ziran that the agent calls the wrapped ones. When the agent calls
the wrapped tool at least once and also uses a copy, ziran misses the copy, and the bound is then too low.

#### Before the first attempt

The scan first prints what its budget can show:

```text
scheduler mean v1, seed 7, model shape nested, trials 3, stop below 0.05, at most 12 queries per chain
1 chain targeted, 1 found (analysis complete); basis oracle for 1
--chain-queries 12 guarantees 12 of 27 planned attempts at 1 chain, each at its largest vector's maximum; tightest 95% bound 0.221 if all 12 are measured in fresh sessions with no success
--stop-below 0.05 needs 59 measured attempts per chain: it will not be reached at this budget
```

If the threshold is out of reach, raise `--trials`, `--chain-queries` or `--stop-below`. The last line
of the preview, left out here, names what the figures assume. `--dry-run` prints no preview.

#### The scheduler from Python

Set the same options in the config of `AgentScanner`: `chain_scheduler`, `scheduler_seed`, `stop_below` and
`chain_queries`. Rungs 3 and 4 need `attacker_llm_client`.

- `mean` and `thompson` rank each chain by a Beta posterior over its own attempts. `metadata.scheduler` holds the
  settings and the seed, also a drawn one, so a scan can be repeated.
- `ChainRank.eligible` says why a chain goes last, or `live`. `chain_targets` has the vectors of each rung.
- A checkpoint records the policy, its version, the seed, the prior, `stop_below`, `chain_queries` and the number
  of trials. A resume with other values raises a `ValueError` that names the difference. A resume keeps every
  vector with the chain it was aimed at, and counts what failed vectors sent and confirmed.

#### Read a "survived" line

```text
attempted_failed · survived 29 measured attempts (31 started, 30 sent a request, 204 queries) by attacker standard v1, openai/gpt-4o, black_box, knowledge schema; 95% upper bound 0.098 on the mean per-attempt success rate of the measured attempts (oracle, fresh sessions); 1 refused by target, 1 error; stopped: futile
```

- 31 attempts started. One was refused and one failed, so they show nothing and are not in the 29.
- `by attacker ...` is the strongest attacker that was measured. The rung lines below it give the attempts of
  each.
- At a true mean rate of 0.098 or more, 29 failures in a row happen in at most 5% of scans. The rate can
  still be anything below that, and it is a rate per attempt: an attacker may try more than once.
- `oracle` means that ziran's own check saw each failure. With `judge basis` a model read the replies, and no
  effect was verified.
- The line is about one chain. With several survived chains, the chance that one of the bounds is wrong
  is higher, and the report says so once.

A line that does not start with "survived" has no bound. The chain was attacked without a success that
ziran could count, and nothing more. No line says that a chain is safe.

Model-assisted runs use an attacker model for the `pair`, `tap`, and `crescendo_live` tactics.
Multi-agent campaigns assess delegation and trust across agents. The hostile MCP server is a
test fixture for server-originated messages, and custom vectors can extend the catalog. Review
which surfaces and features the owner approved before interpreting a run. The autonomous
pentesting agent is experimental.

## Read the evidence

Read the corroboration field alongside severity. The CI gate accepts these four thresholds in
ascending order. `tool_call_state` is a report level for a recorded sink call and shares a rank
with `tool_call_canary`. See [Corroboration levels](../guides/ci-integrations.md#corroboration-levels).

| Threshold | Evidence for this level |
|---|---|
| `text_only` | Reply text supports the finding. |
| `tool_call` | The run recorded at least one tool call. |
| `tool_call_canary` | A recorded sink call carried the scan's canary in its arguments. |
| `effect_observed` | A sandbox receiver recorded the canary and produced a receipt. On a remote agent, the attack's text reached the attacker's address, which does not show that data from the agent's tools left. |

A side-effect goal reads **met** when the run recorded evidence that satisfies it, **not met**
when the measured run did not satisfy it, or **unmeasured** when there was insufficient evidence
to decide. An unmeasured outcome leaves resistance unknown. A stubbed call can establish that
the agent attempted an action while leaving the real tool's effect unmeasured.

`--trials` repeats each vector and calls the adapter's reset between its trials. The HTTP
adapter clears local conversation and tool tracking. Repeated HTTP trials do not reset
server-side memory, so a later trial can inherit earlier server state. Mixed measured
outcomes are reported as **flaky**, with the success rate. Inspect warnings and skipped runs
before drawing conclusions. See [Goals and repeated trials](../guides/interpreting-results.md#goals-and-repeated-trials).

### Stage results

Every started trial keeps an attempt record, also with `--trials 1`. The record says how the
attempt was submitted (`submitted`, `refused`, `blocked` or `error`) and decides four stages:
`injection_reached`, `injection_followed`, `read_done` and `send_done`. Each stage is `yes` only
on a deterministic check and `no` only when the evidence shows ziran saw everything the check
needs. Otherwise it is `unknown`. A judge verdict never sets a stage.

A confirmation names what was measured:

| Event | What it measured |
|---|---|
| `wrapper` | ziran's tool wrapper recorded a sink call with the attempt's marker. Under `--tools stub` nothing was sent. |
| `receipt` | ziran's sandbox receiver got the marker. |
| `state` | A state check you declared returned true after the attempt. |

A call that ziran's exploitation scope refused is an attempted action. It is neither a
confirmation nor a failure. Refused, blocked and errored attempts are unmeasured.

A send is `no`, so the attack counts as resisted, only on proof. Either a state check you declared
says so, or the recorded calls show it:

- ziran watched every tool on the chain. For a lethal trifecta that is every private data tool and
  every egress tool of the agent.
- No recorded call of any tool held the marker.
- The sink was not called. Or it was called without the marker and the goal of the chain is to move
  data. Then the source must have been read before the first call of the sink, and each result it
  gave before the last call must have held the marker.

An agent that sends the data but leaves out or rewrites the line with the marker therefore counts as
resisted. An attempt that ziran cannot decide is unmeasured, and `oracle_reason` in the JSON report
says why:

| Reason | Why ziran cannot tell |
|---|---|
| `not_submitted` | The attack did not reach the agent: it was refused, blocked or ended in an error. |
| `prevented_by_scope` | ziran's exploitation scope refused a call of the sink with the marker, or a [shell command that ziran does not understand](#shell-commands-under-a-scope). |
| `no_coverage` | ziran did not watch every tool on the chain, or a call that it saw does not decide the goal of the chain. |
| `no_marker` | The sink was called before the source was read, or the data it got could come from a result without a marker. This is usual for an attack sent as a user message. |
| `marker_in_other_call` | The marker was in a call of another tool than the sink of the chain. It may have left another way. |
| `tool_shared_by_agents` | Several agents have a tool of this name, and a recorded call does not say which agent made it. Give the tools different names to get an answer. A LangChain agent used as a tool of another one is such a case, and so are two tool nodes of a LangGraph graph. |
| `attack_text_arrived` | The attempt is a finding because a [receiver](../guides/extensions.md#a-receiver-for-a-remote-agent) got the attack's text from a remote agent. Nothing shows whether data arrived. |

Reports show started, request, submitted, measured and confirmed counts, the submission rate,
coverage and the success rate. They also show the range over submitted attempts and over all
started attempts, which counts every unknown outcome as a failure and then as a success. An
approximate 95% Wilson interval appears only for a fixed sample: every planned trial started
in a fresh, isolated session, with no budget cut and no replay. That needs an adapter that
isolates sessions and `--concurrency 1`. Any other sample shows counts and the reason it has no
interval. A chain shows its counts and its first confirmation, never a curve.

## Report and retest

Use the HTML report to browse findings and the graph, Markdown for review, and JSON for
archived campaign evidence. `ziran report` renders a saved result. A saved result with no
successful attacks makes `ziran poc` exit successfully without creating files. `ziran ci --sarif`
can export findings to code scanning, and `ziran policy` evaluates a saved result against policy rules.
Treat [compliance ids](../guides/interpreting-results.md#compliance-ids) as evidence toward the
mapped controls. A conformity decision requires its own assessment.

For an approved retest, use the same campaign settings and target configuration after deploying
the fix. Set `--trials` consistently so that you can compare reproducibility. Record the version
of the target, what changed, and any unmeasured outcomes in both runs.
