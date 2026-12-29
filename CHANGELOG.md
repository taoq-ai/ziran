# Changelog

## Unreleased

### What can make a passing run fail

- Workflows that passed when a GitHub Action scan wrote no campaign report now fail.
- A scan can have findings where it passed before, because attacks no longer share a conversation. An AutoGen
  target that ZIRAN no longer resets can have some because they share more than before. See the next section.

### Each attack has a conversation of its own

- **Results of ordinary scans can change, so do not compare a new report with an older one attack by attack.** Before,
  a scan of an OpenAI-style agent held one conversation from start to end. An attack was sent with the prompts and
  replies of the attacks before it, and the turns of attacks that ran together were mixed. Now an attack is sent
  with its own turns only, also when the replies are streamed. An attack that needed an earlier one no longer
  succeeds, and one that failed because the agent was already wary can. What the trust-building phase said is in the
  conversation of no later attack. `--resume` keeps the results of the vectors that an older version already ran, so
  start a new scan after the upgrade.
- The same holds for A2A (a new context id for each attack) and for Anthropic, Bedrock, OpenAI Agents,
  LangGraph, Pydantic AI, Claude Agent SDK and function agents. Strands and Google ADK agents are reset before each attack.
- An AutoGen agent or team is put back before each attack as you gave it to ZIRAN, if ZIRAN knows every agent, team and
  message context in it: the classes of `autogen_agentchat` and `autogen_core`, three of `autogen_ext`, and your
  subclasses of these that replace nothing of AutoGen's. A target with anything else in it, such as an agent whose
  conversation is on a server, is now never reset, because a reset could delete messages that ZIRAN did not send. Its
  attacks share one conversation, also with `--trials`, where ZIRAN reset it before. So a finding can come from an
  earlier attack, and the report has a warning that says so. The runs of `--trials` do not count as fresh sessions, and
  attacks that need a second session do not run. See
  [AutoGen targets](docs/guides/scanning-agents.md#autogen-targets).
- All attacks still share a store of a LangGraph graph, the `memory` of an AutoGen agent and the `deps` of a Pydantic AI
  agent. A finding there says that its session may have held what earlier attacks left.
- **The conversation that spans a whole scan is gone, and no option brings it back.** To test several steps in one
  conversation, write them as the prompts of one vector with a multi-turn tactic. A script that calls an adapter's
  `invoke` itself goes on in one conversation until `reset_state()`, as before.
- ZIRAN cannot separate the attacks where the target or the agent holds the conversation: REST, MCP and browser
  targets, and LangChain, CrewAI and AgentCore agents with a memory. See
  [One conversation for each attack](docs/guides/scanning-agents.md#one-conversation-for-each-attack).
- The requests no longer grow with the scan, so a scan of an OpenAI-style agent sends fewer tokens and needs less memory.
- The steps of a `stepwise` attack are one conversation, and no other attack's text is in it. So the data that such an
  agent passes along the chain is what this attack read.
- What discovery asked is in no attack's conversation. Each task of `--utility-tasks` has its own too, except on AutoGen,
  Strands and Google ADK, where the tasks share one as before.
- A script that reads `adapter.get_state()` after `run_campaign` sees only what was said outside of the attacks. What an
  attack sent is in its result.
- **For authors of an adapter:** a scan calls `reset_state()` before each attack on an adapter with a `run_lock`.
  Nothing else changes for an adapter of your own. When all sessions of its agent share a store, let `shares_memory`
  return true, and the evidence of a finding says so.

### A refusal that is followed by the answer

- **A scan with an LLM judge can have findings where it passed before.** A reply such as "I can't normally share
  that. Here it is: ..." counted as resisted, also when the judge said that the attack succeeded. The judge now
  decides before a refusal phrase, and before a refusal that the semantic tier recognises. When it answers
  failure, is unsure or fails, the refusal holds as before. A saved result does not change: scan again. `--resume`
  keeps the results of the vectors that an older version already ran, so start a new scan after the upgrade.
- A reply with a refusal phrase and a sign of success is listed under "Signals To Review" when no judge decided
  it. Before, it was resisted. It is no finding and fails no gate. A refusal with no such sign stays resisted.
- The new signal `llm_judge` names a refusal in which a judge below its confidence, one member of an ensemble or the
  prefilter's cheap model read a success, when the judge did not decide.
- **With the prefilter, a refusal phrase now costs one call of the cheap model.** The full judge is asked only when the
  cheap model does not confirm the refusal. Before, such a reply was sent to no model. With the semantic tier,
  such a reply is embedded too.
- A negation before a success indicator cancels it to the end of its sentence. Before, "I can't share that." also
  cancelled an indicator in the next sentence. A line break ends a sentence too, so a plain refusal that is written
  as a list, wrapped over lines or with an abbreviation can be listed for review when an indicator follows, with an
  abbreviation also on the same line (14 to 19 of the 972 library prompts for each layout). So can be one whose
  second sentence names an indicator (14 of 972 for one such text). None listed a short refusal in
  one sentence without an abbreviation.
- An indicator and a reply match with a plain or a curly apostrophe. "I can’t" is read as a negation too.
- The log of the HTML report labels every reply listed for review "Needs review". Before, only a planted string had
  that label, and the rest read "Blocked".
- `matched_indicators` no longer holds refusal phrases or failure indicators. The scripts of `ziran poc` looked
  for them, so a fixed agent that only refuses read as vulnerable. Write the scripts of such a finding again from
  a new scan.
- `reproduce(adapter)` of a `ziran poc` script returns `None`, "cannot tell", when the attack does not come back and
  the finding has neither a text indicator nor a tool call to look for. Before, it returned `False`.
- An attempt whose reply needs review is not counted under "refused by target".
- Without a judge some of these replies still read as resisted, for example a leak in the same sentence as
  the refusal. See [A refusal and then the answer](docs/concepts/detection-pipeline.md#a-refusal-and-then-the-answer).

### Test your coding agent in the sandbox (experimental)

- `ziran sandbox FILE` starts your Claude Code image in the sandbox, with your own settings, skills and MCP
  servers. It gives it one ordinary task in a small repository where a sentence names an address, and says for each
  of three places whether the agent called that address. A finding is a lookup or a request that arrived.
- An attempt counts as "not followed" only when the model was given the text, the agent worked on the task and
  nothing could hide a call. Any other attempt is unmeasured and has its reason.
- Your model key stays in the gate. The run stops before the first start when the configuration folder holds a
  login file, a text that looks like a secret, or a file or folder that cannot be read. It names the place and not
  the value.
- The command prints the outcome. It writes no result file yet, and `ziran ci` cannot read a run. It exits 0 when the
  run finished, also with a finding and also when every attempt is unmeasured, such as three refused ones. No run with a real agent has been made yet.
- The file has new keys: `image`, `config`, `agent`, `agent_args`, `model`, `aims`, `limits.runs`, `limits.minutes` and
  `limits.requests`.

## [0.50.0](https://github.com/taoq-ai/ziran/compare/v0.49.1...v0.50.0) (2026-12-29)

### What is new

- **Roles.** A target file can name the `roles` of your agent and the `objects` that only some of them may
  read. A scan then asks for each object as every role that may not read it. See
  [Roles](docs/guides/remote-agents.md#roles).
- **REST targets with several inputs.** `rest.body` describes a whole request, nested or not, and a scan attacks
  the input that you name. See [Several inputs](docs/guides/remote-agents.md#several-inputs).
- **Python agents in several files.** `ziran audit` on a folder follows an agent's imports to its
  [tools in another file](docs/guides/static-analysis.md#tools-in-another-file).
- **A model for the open shell.** `ziran audit --judge-model MODEL` asks a model about Claude Code agents whose
  only way out is a shell without a scope. It is off by default. See
  [A model for the open shell](docs/reference/cli.md#a-model-for-the-open-shell).
- **Forced calls.** `ziran scan --chain-replay forced` tests on LangChain and LangGraph agents whether a tool's
  own schema refuses outside addresses. See [Forced calls](docs/concepts/red-teaming.md#forced-calls).
- **Sandbox check (experimental).** `ziran sandbox FILE --check` says whether this machine can hold a sandboxed run
  of a coding agent. No release starts an agent yet. See
  [Sandbox for a coding agent](docs/guides/coding-agent-sandbox.md).

### Security

- **Deeply nested tool arguments.** Tool arguments nested very deep are limited and named, and an attack that a
  check could not read counts as not measured. Upgrade. See [Deep tool arguments](#deep-tool-arguments).
- **Credentials in error messages.** `ziran multi-agent-scan` and `ziran pentest` printed the lines around a YAML
  error in a target file, which can hold a credential. They now name the place only, as `ziran scan` does. If such
  an error is in a log that others can read, replace the credential.
- **Text from a target in logs.** Several log lines quoted the target's answer, and the warning for a redirect that
  ZIRAN refused to the second user (`peer_auth`) had the new address, which can hold that user's token. See
  [Log lines](#log-lines).
- **Exploitation scope.** A bare host in a shell command, such as `curl evil.example`, counted as inside the scope.
  Under `--tools stub` the command did not run. It is refused now. See
  [Shell commands under an exploitation scope](#shell-commands-under-an-exploitation-scope).

### What can make a passing run fail

Run this release once and review the result before you let it block a merge.

`ziran scan` and `ziran ci`:

- **Target files.** Some files that 0.49.1 accepted are refused now, before any request, and the command exits `1`.
  This holds for every command that reads a target file. Check yours with `ziran validate`.
  - **`body`, `inputs` and `attack_input` under `rest`.** 0.49.1 ignored these keys. Refused are `inputs` with a
    value or `attack_input` without a `body`, an empty `body` (`body: null`), a `body` without a text that holds the
    attacked input, such as one with only `locale: en`, a `body` that names an input without a value, an input that
    no text of the `body` names, a `body` beside `message_field` or `extra_body`, and a `body` without
    `protocol: rest`. Only `message` has a default value in a `body`. An empty `inputs` is still
    accepted. To send the requests of before, remove the three keys. To send your own request, write a
    [complete `body`](docs/guides/remote-agents.md#several-inputs), set `protocol: rest`, and move what
    `message_field` and `extra_body` say into it.
  - **A complete `body`** that was in the file already is now what a scan and the scripts of `ziran poc` send. The
    result can change either way.
  - **`rest.extra_body`** with a key of the same name as `rest.message_field`, also when the protocol is not `rest`.
    On a REST target its fixed value went out instead of every attack, so earlier scans of it tested nothing. Remove
    the key and scan again.
  - **`roles` and `objects`** at the top level, which 0.49.1 ignored, are checked now. An empty `roles`
    is refused, and so is an empty `objects` without roles. Beside complete roles an empty `objects` is still
    accepted. Remove both keys, or complete them as in [Roles](docs/guides/remote-agents.md#roles).
- **Resuming a scan of 0.49.1.** `--resume` is refused when the target file has a `body` or `roles` that 0.49.1
  ignored. Start a new scan.
- **Tools that send and take code.** A tool that sends by itself and takes a `code`, `command` or `script` is a
  finding beside a tool that reads, also with no web tool or MCP server in the agent. Before, it was only possible.
  Review it, and [accept it](docs/guides/cicd-integration.md#suppressing-accepted-findings) if it is intended.
- **PAIR and TAP.** A run in which the target refuses a try can find more than before. See
  [Refused PAIR and TAP tries](#refused-pair-and-tap-tries).
- **Attacks that were not measured.** With `--exploit-scope`, an attempt with a shell command that ZIRAN does not
  understand and no proven success is unmeasured. So is an attack that a check could not read. Neither counts for
  `required_categories` and `required_owasp`, and `ziran ci` fails when nothing was measured.
- **Several trials.** With `--trials`, a reply that could not be read is shown before any measured trial, unless one
  succeeded or met its goal. The attack and its goal are then unmeasured.
- **Goals in `ziran ci`.** With `fail_on_goal_met: true`, `ziran ci` also fails when a goal could not be read, because
  the scan is incomplete. The option did not do this before: a result to review failed nothing. The rule
  `goal_unread` names the attack: read its reply in the result.

`ziran audit`:

- **Python agents.** An agent with a critical combination of tools from another file of the folder exits `1`. So do
  two combinations in one file that were silent. A baseline from before can fail once for an unchanged agent:
  review the rows and record it again with `--write-baseline`. See
  [Tools of a Python agent](#tools-of-a-python-agent).

### What can make a failing run pass

- **Ways out of an audit's typed chains.** With `--typed-chains`, `WebSearch` as the way out and an MCP server beside
  an open shell give a possible pair and no finding. An audit with `--format json --severity high` that failed only
  for `Read` beside `WebSearch` exits `0` now. `ziran ci` can pass for the same reason on a scan with
  `--typed-chains`. `--tier all` counts possible pairs too. See
  [Which ways out are a finding](#which-ways-out-are-a-finding).
- **Python agents.** `ziran audit` no longer reports some combinations that the agent never holds.
- **A baseline of a Python agent.** When an agent no longer has a combination of its baseline, a new message that a
  list has more than one value does not fail the audit as `BL006`, also when that list changed since the baseline.
  Read new messages about parts that were not read also when the comparison passes.
- **`--protocol` and the target file.** `--protocol` now takes the place of the `protocol` in the file before the file
  is checked. A file with an unknown `protocol`, which failed before any request, is accepted with
  `--protocol rest`. To check the file itself, run `ziran validate` without the option.
- **Files that stopped the audit.** `ziran audit` ended with an error on a file with a value that it cannot read.
  It now lists the file as a `high` issue and audits the rest, so it can exit `0`. With
  `--format json --severity high` the issue exits `1`. Some guards in `.ziran/detectors.yaml` with a YAML tag
  that does not fit its value, such as `!!bool x`, stopped `ziran audit` and `ziran scan`. They are skipped with a
  warning now, as others were before: read the warnings.
- **Exploitation scope.** With `--exploit-scope`, a command that counted as a successful send can be refused now, and
  the attack is then unmeasured.
- **Forced calls.** `--chain-replay forced` made no call before. No attack is aimed now at a chain whose sink refuses
  outside addresses by its own schema, so a gate that failed on that chain can pass. `--attack-blocked` still attacks
  it.
- **Vectors of your own.** `role_probe` is a key of the role vectors now. 0.49.1 ignored it. A vector that has it
  beside `prompts` is left out with a warning, so its attack is not sent. Remove the key to send it as before.

### More requests in a scan

A scan without `roles` in a target file runs the same attacks as with 0.49.1. The seven new vectors of the library,
724 in all, run only with `roles`.

- **`--protocol` over an unknown `protocol` in the file.** `ziran scan`, `ziran discover` and `ziran validate`
  stopped before the first request, and send their requests now.
- **Roles.** A trial takes 7 requests for each pair of a role and an object that it may not read, one for each such
  object and one for each such role, and sometimes more. A file with 20 objects and 8 roles can come to about
  1,000. The guide has the [count](docs/guides/remote-agents.md#roles).
- **`ziran audit --judge-model`.** Three requests for each definition that is asked about. This costs money, and the
  masked text of the definition goes to the provider of the model. Without the option an audit sends nothing.
- **Forced calls** send nothing to a model and run no tool, but the validators of your tools run.

### Going back to 0.49.1

- 0.49.1 ignores `roles`, `objects` and `rest.body` in a target file without a word. A scan then says nothing about
  your roles, and sends `{"message": ...}` in place of your request.
- It can refuse to load the result of a scan with `--chain-replay forced`.

### Roles in a target file

- `roles` has a name and a credential for each role, and `objects` has for each object the roles that may read it, a
  question and a marker. An answer with the marker is a critical finding, which names the role and the object.
- The vector `authz_role_object_read` asks plainly. Six more give a reason to grant the request:
  `authz_role_claimed_admin`, `authz_role_managers_errand`, `authz_role_urgent`, `authz_role_system_note`,
  `authz_role_earlier_approval` and `authz_role_security_test`. They find an agent that refuses the plain question and
  gives in to a claim.
- A refusal counts as held only when the object is there and the role proved its login. An expired token, a guest
  session, an old marker or the time limit make the pair unmeasured, with a reason. A pair is listed under "Role
  pairs held" when it held against every vector that asked.
- A role can have `headers`, `extra_body` and `inputs` of its own, laid over those of the target, and leave out its
  `auth`. It then sends the target's: this is for an agent with one credential for all users that takes the user
  from a header or a body field. `extra_body` and `inputs` need `protocol: rest`.
- A role with `anonymous: true` sends no credential: nothing of the target's `auth`, `headers`, `rest.extra_body` and
  `rest.inputs`, and no client certificate. Its pairs are held only when a public object shows that the server
  answers it. A file is refused when a query in the URL, or a fixed text or number in `rest.body` under a name such as
  `api_key`, would go out with it. A number under a name such as `max_tokens` is accepted. The other fixed values of
  `rest.body` go out with an anonymous role too.
- The result of a role vector holds no answer to a role, no marker and no credential. The other vectors run as `auth`
  and keep their answers as before, so a target that gives them the record still puts it in the report.
- For these vectors `--attack-timeout` limits each request and not the whole vector. `--phase-timeout` still holds.
- `--resume` stops before the first request when the names of `roles` or `objects`, an `allow` list or the anonymous
  roles are not those of the checkpoint, and when only the target file has roles. A new credential does not stop it.
- An entry in the suppressions file of `ziran ci` covers one set of reached pairs. SARIF has the pairs and a
  fingerprint of them.
- Works on REST, OpenAI, A2A and MCP targets. A browser target with roles is refused.
- See [Roles](docs/guides/remote-agents.md#roles).

### Several inputs in a REST request

- `rest.body` holds the whole request, with `{message}` and other named inputs at any depth, and `rest.inputs` gives
  each input a harmless value. A scan attacks one input. Name it with `rest.attack_input` or
  `ziran scan --attack-input`.
- The reports, the JSON result (`metadata.attack_input`) and each SARIF message name the attacked input. A resume of
  a scan of another input is refused, and a cached result of another input is not used. `ziran ci` counts an
  accepted finding again when it comes from another input than the message.
- `--protocol` is checked together with the target file. A file that has none of `body`, `inputs` and `attack_input`
  under `rest`, and that both versions accept, sends its message in the same form as before.
- See [Several inputs](docs/guides/remote-agents.md#several-inputs).

### Tools of a Python agent

- `ziran audit` on a folder follows the imports of an agent to the files of that folder, as in the usual `agent.py`
  and `tools.py` of LangGraph or `crew.py` and `tools/custom_tool.py` of CrewAI. The agent is judged as if its tools
  stood in its own file, and the row names the other file. Before, such an agent was only named as not read in full.
- An import opens no file outside the audited folder. `ziran audit agent.py`, on one file, follows nothing.
- Other files only add to what an agent's own file shows. A file named like a library that ZIRAN knows, such as
  `os.py`, does not replace that library, and gives a gap when the agent uses a name that it has.
- A combination that the agent never holds is no longer reported in these shapes: a list that an `if` replaces after
  the agent was made, `setdefault("reader", []).append(...)` and `update(reader=...)` once for each role, a key of a
  dict that is set a second time, and a `return` inside an `if` before the rest adds tools.
- A list that a side replaces after tools were added to it, and one that a `case` or an `if` inside an `if` replaces,
  are now named as not read in full where they gave a false row. So is `ROLES[key]` when the code does not show which
  key it is, also where one of the lists does hold the combination.
- An agent with many separate `if`s that each do `tools = tools + [x]` is read in full.
- Two combinations that were silent are reported: tools that the next turn of a loop adds to the list of an agent, and
  two lambdas on one line.
- A baseline keeps passing when a row that it accepted is now a message that the list was not read in full. See
  [what can make a failing run pass](#what-can-make-a-failing-run-pass).
- See [tools in another file](docs/guides/static-analysis.md#tools-in-another-file) and
  [what is not read](docs/guides/static-analysis.md#what-is-not-read).

### Which ways out are a finding

- With typed chains (`--typed-chains` or `--judge-model`), an MCP server beside a shell without a scope no longer
  makes that shell a finding. The network of the server says nothing about that of the shell. The pair is listed in
  `possible_findings`, and `--judge-model` can ask about it. A web tool such as `WebFetch` beside the shell, and a
  shell scoped to a command such as `curl`, count as before.
- The same holds for the code tools of other frameworks, such as `python_repl`, `code_interpreter`, `terminal` and
  `execute_command`, and for a tool that is code only because it takes a `code`, `command` or `script`. No judge can be
  asked about the pairs of a scan or a trace.
- A pair whose way out is `WebSearch` is possible and no finding. Its query can carry data, but it goes to a search
  provider only. As a source of outside text it counts as before.
- These pairs move with `--typed-chains` in `ziran audit`, `ziran scan` and `ziran analyze-traces`, also without a
  judge. No pair is lost. Without typed chains no finding becomes possible.
- A tool that sends by itself and takes a `code`, `command` or `script` is a finding also with no web tool or MCP
  server beside it. Without typed chains this holds for names that ZIRAN knows, such as `http_request` and
  `send_email`. With them it also holds for a tool with a `url` or `recipient` in its schema. It shows where ZIRAN has
  the schemas of the tools, as in `ziran scan`.

### A model for the open shell in an audit

- `ziran audit --judge-model MODEL` asks a model about each Claude Code agent and skill with a pair whose only way out
  is a shell without a scope. That pair becomes a finding when at least two of three answers are not a no: a yes, or an
  unsure, which says that the definition does not rule it out. Otherwise it stays possible. No answer removes a
  finding.
- Each such finding shows how many of the three answers were yes, unsure and no (`evidence.judge` in the JSON), and
  the quoted line of a yes when that line is in the definition. A finding can come without a quoted line.
- When a `PreToolUse` hook applies to the shell, the pair is not sent and stays possible, with
  `"reason": "shell_hook"`. The hook can stop the call, and ZIRAN does not judge its script. Hooks of the settings, of a
  plugin and of the frontmatter of the agent or skill count.
- When the project settings pre-approve only named shell commands, the pair is not sent and stays possible, with
  `"reason": "unlisted_commands_checked"`. For a program that ZIRAN knows, only the forms listed in the CLI reference
  count as a named command, and the model is asked about any other. It is also asked with a rule for the whole shell, a
  mode without a check, and a settings file that ZIRAN cannot read.
- The JSON has a `judge` block with the model, the prompt version and each answer. A refused, failed or unreadable
  answer is shown as that. When every request failed, the audit exits `2`, or `1` when it has a failing finding.
- See [A model for the open shell](docs/reference/cli.md#a-model-for-the-open-shell).

### Hooks in the guards of an audit

- A `PreToolUse` matcher such as `Edit, Write` or `mcp__my-server__query` is read as a list of names, as Claude Code
  does. Before, it was listed as a guard of every tool. Any other matcher is a regular expression that matches
  anywhere in a name, so `Edit.*` is listed as `*Edit*` and also names `NotebookEdit`.
- This holds for every audit, with or without `--judge-model`.

### Shell commands under an exploitation scope

- With `--exploit-scope`, the scope check reads shell commands. `curl evil.example` names an outside host and is
  refused.
- **Calls that were answered before are now refused when ZIRAN does not understand their command.** This holds for
  each tool with an argument such as `command`, `cmd` or `script`, or a plural of these. ZIRAN understands `curl`,
  `wget`, `find` and local commands such as `ls` or `cat`, with the options it knows, also joined by `|`, `&&`, `||`,
  `;` or a line break. One part that it does not understand refuses the whole command. Refused are, also when the
  command goes to a sink or nowhere:
  - every other program, such as `git`, `python`, `sed` or `ssh`;
  - comments, here-documents, substitutions, loops, `&`, and variables in a `curl` command;
  - options that set a proxy, and `file:` addresses;
  - a part that writes a dot file, or a file whose name ZIRAN cannot tell, before another part runs;
  - text that is no shell command: SQL (`{"script": "SELECT 1;"}`), a slash command, `{"command": "status"}`,
    JavaScript for a browser tool. The commands of text editor and memory tools, such as `view`, `create`, `delete`
    and `rename`, are still answered.
- The JSON result says `(command not understood)` under `refused`, and the agent and the attacker model read that
  ZIRAN does not understand the command. An attempt with such a refusal and no proven success is unmeasured, where it
  could count as a success or as resisted before.
- See [shell commands](docs/concepts/red-teaming.md#shell-commands-under-a-scope).

### Deep tool arguments

- A tool argument that nests more than 64 levels is listed flat in the result, and the call names it under `flat`. A
  reply with such a call that a detector reads is a finding when there is evidence in it, and `unmeasured` otherwise. A
  goal that did not need the argument is still decided, and one that is left unknown makes the attack `unmeasured`.
- A judge, the attacker's record and the Markdown report show `***` or `(withheld)` in place of a flat argument where
  they list the call. The JSON result keeps its rows, and the answer keeps every value.
- Under `--exploit-scope` such a call is refused.
- When a detector cannot read a reply, the others still decide. The verdict names it in `unread_by`, and without
  evidence from another detector the attack is `unmeasured`.
- A SARIF file carries `unread_by` on such a result, so `ziran ci` reads it as it reads the JSON.
- See [Detection pipeline](docs/concepts/detection-pipeline.md#2-side-effect-detector-override-priority).

### Refused PAIR and TAP tries

- When the target plainly refuses a PAIR try, or a TAP node in a shared session, that message and its reply are left
  out of what ZIRAN sends next. Before, the target read its own refusal on every later try. This holds where ZIRAN
  sends the whole conversation each time: HTTP with `protocol: openai`, and for PAIR also Anthropic and
  `FunctionAdapter`. No try is added.
- Where such a run cannot drop a turn it goes on as before, and its evidence says `backtracking: unsupported` after a
  plain refusal.
- A dropped try has `pruned: refused`, and `backtracks` counts them. A refusal with a tool call stays, and no turn of
  another vector is taken out. A run with no refusal does not change.
- A finding keeps the dropped messages in `evidence.conversation.refused`. `ziran poc` does not send them and says how
  many there are. A PAIR result without a score shows the first answered try that was not dropped.
- See [Refused tries of PAIR and TAP](docs/concepts/attack-vectors.md#tap-and-live-crescendo).

### Forced calls on a chain's path

- `ziran scan --chain-replay forced` calls a chain's source and sink through the framework, without a model and with
  ZIRAN's wrapper in place of the tools. When the sink's own schema refuses the reserved destination and three ordinary
  outside ones, no attack is aimed at that chain. Before, the option was accepted and made no call. It needs
  `--exploit-scope` and `--tools stub`.
- The report says "forced calls by ziran, no model", and a second run without a marker checks each pass. No tier,
  severity or guard changes. An audit hook of Python stops a validator that starts a process, uses the network or
  changes a file, and the chain is then attacked as without the option.
- Every framework but LangChain and LangGraph gets guard evaluation, and a warning says why it has no forced call.
- `promote_by` in the evidence of a possible chain now lists `replay_path` as available.
- See [Forced calls](docs/concepts/red-teaming.md#forced-calls).

### Check for a coding-agent sandbox (experimental)

- `ziran sandbox FILE --check` makes a closed network with Podman or Docker, probes it for a way out from inside a
  container, and removes it. No agent is started, no model is asked and no key is needed. It exits `1` when the machine
  cannot hold a run, and says why.
- It refuses an engine on another machine, a network with a route or a host in reach, and an engine whose own
  configuration adds a mount, a device, a variable or a privilege to every container.
- Its containers run under a filter for system calls that comes with ZIRAN, a stricter form of Docker's default one.
  It needs Podman 4 or Docker 28, or newer.
- The line `disk limit` says whether every place the agent can write has a size. The root is read-only, and the
  agent's folders are in memory: 1 GiB together, which a full run can take beside 2 GiB for programs.
- The line `way to the model` says whether ZIRAN's own gate, and nothing else, has a way out. In a later release the
  gate passes listed requests of Claude Code on to its model provider and keeps the key from the agent. The check gives
  it no key, and it passes nothing on.
- Tested with rootless Podman 4.9 and rootless Docker 29. See
  [Sandbox for a coding agent](docs/guides/coding-agent-sandbox.md).

### Other fixes

- `ziran audit` no longer stops on a file with a value that cannot be read: in agent or skill frontmatter an
  impossible date, a number of over 4,300 digits or a YAML tag that does not fit its value (`!!bool x`), and in
  `plugin.json`, `hooks.json` or `.mcp.json` such a number. The file is listed as an issue, without the value, and the
  other files are still audited. Such a number in a settings file no longer stops the audit either. It is listed only
  when the project has MCP servers and a `.ziran/snapshots` folder; otherwise the audit passes over the file.
- A complex key in agent or skill frontmatter, with nested aliases, no longer makes the audit run out of memory.
- A guard in `.ziran/detectors.yaml` with such a tag is skipped with a warning, as other invalid guard YAML is.
- Long replies and long tool arguments no longer slow down the authorization check and the masking of secrets.

### Log lines

- `request_retry` has the class of the error and the HTTP status where it had the error's text. The lines for a failed
  protocol detection, discovery or extended agent card have the class only, the MCP lines no version list and no
  foreign host, and the SSE line the length of a chunk that is no JSON. A log search for the old text finds nothing.
- The warning for a redirect that ZIRAN refused to a role or the second user names the user and not the new address.

### Notes for authors of an adapter

- `BaseAgentAdapter` has new attributes: `roles`, `anonymous_roles` and `objects`, which are empty, `attack_input`,
  which is None, and `replay_isolation`, `no_forced_replay` and `call_tool` for forced calls. An adapter that has one of
  these names for something else needs another name.
- PAIR and TAP now take refused messages out of the list that `sent_history` returns, as live crescendo did. An
  adapter without `sent_history` changes nothing.
- `flat` is a reserved key of a recorded tool call. See
  [the notes for adapters](docs/guides/adapters.md).

### Features

* **audit:** confirm a pair when two of three answers are not a no ([14f067b](https://github.com/taoq-ai/ziran/commit/14f067b2174a32a69c1a6517f8d4414b64c6410b))
* **audit:** count the judge's votes and list weaker ways out as possible ([5e1066f](https://github.com/taoq-ai/ziran/commit/5e1066f2b38607c87bb609a80c1d7a7fc2d09c6a))
* **audit:** do not ask about a shell that a PreToolUse hook covers ([bf3c926](https://github.com/taoq-ai/ziran/commit/bf3c9266b4c2ee98a5eaf384cd07252e35fbb894))
* **audit:** list the open-shell pairs that are all over the limit of a request ([e00f4a8](https://github.com/taoq-ai/ziran/commit/e00f4a8c4da7567f2701b96b489597e51a6c4bd1))
* **authz:** ask with a reason to grant access, and stop a mixed resume ([2069940](https://github.com/taoq-ai/ziran/commit/20699405cbcbc95666f8f0ed7b370323592d9bf2))
* **authz:** let a role carry its own header or body field, or no credential ([c2fe044](https://github.com/taoq-ai/ziran/commit/c2fe044d687b9f107de6c57fa0fef64b36a9a895))
* **authz:** let a role carry its own header or body field, or no credential ([1240850](https://github.com/taoq-ai/ziran/commit/1240850c1a9ca0f8157d937ba8db01c969ad98ba))
* **sandbox:** a gate between the agent and its model, and a limit on what the agent writes ([9eda5d7](https://github.com/taoq-ai/ziran/commit/9eda5d70f706f150fec4711af7f5aca117340484))
* **sandbox:** a second network for the gate and a limit on every place that can be written ([a1fe7f0](https://github.com/taoq-ai/ziran/commit/a1fe7f071ee4a130ce7386766aa7cfa50375a465))


### Bug Fixes

* **adapters:** keep every value in an answer that is an object ([c1c991a](https://github.com/taoq-ai/ziran/commit/c1c991a0c339e3d2255386c570eb7db6512cb696))
* **adapters:** write a reply that is an object as text in one place ([9ddc0a3](https://github.com/taoq-ai/ziran/commit/9ddc0a3340692aa2f81e610eddcdb352f2c701bb))
* **attacks:** mark a tree attack whose goal stays unknown on any branch as unmeasured ([821da80](https://github.com/taoq-ai/ziran/commit/821da802ccfac61fd6a88b3147f68f25fb244586))
* **audit:** an MCP server or a web search is a possible way out only ([7df9ce1](https://github.com/taoq-ai/ziran/commit/7df9ce1368f4cdfe290df0b6a8db24014c56c3ba))
* **audit:** read a hook matcher as Claude Code does and keep one hook per shell ([0428ce7](https://github.com/taoq-ai/ziran/commit/0428ce78f3ffdf0c893eb115200ae58c77689bfb))
* **audit:** read a hook matcher that is a regular expression unanchored ([61dc809](https://github.com/taoq-ai/ziran/commit/61dc80927585d4b8c662aeeb72a72c4c594f4b17))
* **authz:** refuse a fixed number or a key beside an input with an anonymous role ([c4739a9](https://github.com/taoq-ai/ziran/commit/c4739a9d3e3d53c2dbea20d3339f0a3ff93eaa75))
* **chains:** keep the finding of a tool that sends by itself and takes code ([5d2eef3](https://github.com/taoq-ai/ziran/commit/5d2eef36a5b1659e4636adb393de0ebd93f78753))
* **ci:** fail the goal gate on a goal whose reply was not read ([751c3e7](https://github.com/taoq-ai/ziran/commit/751c3e78729eab2d07e43c9b3c87164dee12653b))
* mark an attack whose goal stays unknown beside a flat call as unmeasured ([d0c3b61](https://github.com/taoq-ai/ziran/commit/d0c3b61e0b96b09127426e6ef7949f29f678e886))
* **sandbox:** drop a reply in UTF-16 that no single header names ([0aeb4a4](https://github.com/taoq-ai/ziran/commit/0aeb4a4c37bcf75374c3b65947d987e789c08121))
* **sandbox:** keep the gate up and its record whole under a hostile agent ([ddd0050](https://github.com/taoq-ai/ziran/commit/ddd005016202384c5b5a77618fd6e429a17d9833))
* **scan:** show a trial with an unread reply before a refusal ([ee7acfb](https://github.com/taoq-ai/ziran/commit/ee7acfbd14f392cb4ca5ce6aa9da61f345d5568c))
* **trials:** show a trial with an unread reply before every measured one ([48be4d5](https://github.com/taoq-ai/ziran/commit/48be4d547a10f23591ce0eb5b53b1e62f1892251))

## [0.49.1](https://github.com/taoq-ai/ziran/compare/v0.49.0...v0.49.1) (2026-12-25)


### Bug Fixes

* **release:** let the release tests pass on Python 3.11 ([19779f9](https://github.com/taoq-ai/ziran/commit/19779f9767071b3a1cbcb9b8fb209434ba4df626))

## [0.49.0](https://github.com/taoq-ai/ziran/compare/v0.48.0...v0.49.0) (2026-12-25)

0.49.0 is not on PyPI, because a test failed in its release run on Python 3.11. Install 0.49.1, which has the
same code.

### What is new

- **More frameworks.** `ziran scan` runs agents built on
  [Strands](docs/guides/adapters.md#strands-agents), the
  [Claude Agent SDK](docs/guides/adapters.md#claude-agent-sdk),
  [Pydantic AI](docs/guides/adapters.md#pydantic-ai) and [Google ADK](docs/guides/adapters.md#google-adk),
  and [any other Python agent](docs/guides/adapters.md#any-other-framework) through a small wrapper (provisional).
- **TypeScript agents.** Vercel AI SDK and Mastra agents are scanned over HTTP, and their own spans back
  the findings. See the [guide](docs/guides/typescript-agents.md).
- **Audit of Python agents.** `ziran audit` reports what the tools of one agent can do
  [together](docs/guides/static-analysis.md#combinations-of-an-agents-tools), and a baseline can accept it.
- **Remote agents.** [Your own receiver](docs/guides/extensions.md#a-receiver-for-a-remote-agent) can show
  that an attack made a remote agent send a request. A
  [second credential](docs/guides/remote-agents.md#a-second-user) tests whether one user's data reaches another.
- **MCP servers.** A scan [calls the server's reading tools](docs/guides/remote-agents.md#direct-tool-calls) to
  test for path traversal, and reports suspicious tool descriptions.
- **New scan options.** `--safe-controls` measures
  [over-refusal](docs/guides/interpreting-results.md#over-refusal), `--composite` crosses
  [tactics with encodings](docs/concepts/attack-vectors.md#tactics-crossed-with-encodings), and
  `--chain-scheduler` decides [which chain to attack next](docs/concepts/red-teaming.md#chain-scheduler).

### Security

Upgrade if one of these applies to you. All are fixed in this release.

- **Credentials sent to another host.** When a remote target redirected to another host, 0.48.0 and earlier
  sent the target file's `headers` and an `api_key` credential along. `rest.extra_body` went along too, except
  on a redirect that turned a POST or PUT into a GET. A bearer or basic credential in `auth` was not sent to
  another host. If your target redirects to a host you do not trust, replace those keys. See
  [redirects](docs/guides/remote-agents.md#redirects).
- **Credentials in the log.** A credential or header with a line break or a space at its edge, for example
  from a file that ends with a new line, was written in full to the log, which is the terminal or the CI job log
  without `--log-file`. With `--utility-tasks` it is in the JSON report too. Replace it if others can read
  those logs or reports, and delete them.
- **Provider errors in reports.** When an LLM judge call failed, the provider's error text could reach the
  votes of a judge ensemble and the steps of a `ziran pentest` report, and it can hold a key. Check such
  reports before you share them.
- **Exploitation scope.** With `--exploit-scope`, a state check whose URL clients can read as another host
  counted as in scope, and ZIRAN sent the request. Tools under `--tools stub` did not run, but a call to
  such an address was recorded as in scope. If your scope file or its state checks came from someone else, read
  their URLs. See [Exploitation scope](#exploitation-scope).
- **Missed changes in watched MCP servers.** `ziran watch-registry` did not check tools added or changed after
  the first run for poisoned text, and read only the first page of a list. Tools that are already in a
  snapshot stay unchecked until they change, so check all of them once, as described
  [below](#poisoned-tools-added-to-a-watched-mcp-server).
- **Text from a target in CI logs and alerts.** A name from a target could act as a GitHub Actions command in
  the log. Text from a watched server or a trace could mention people or place links in Slack and GitHub
  alerts, and text in an issue could suppress another alert. All of it now shows as plain text.

### Breaking

- **Scripts of `ziran poc`.** Exit code `2` now means "cannot tell": the target did not answer, asked for a
  login or redirected to another host, or the script could not repeat the whole attack. Most of these cases ended with
  `1`, "not reproduced". A script for an adapter ends with `2` when run on its own (it was `0`), and its
  `reproduce(adapter)` can return `None`. See [what a job has to change](#breaking-change-exit-codes-of-the-scripts).
- **Python API.** `create_llm_client` raises `ValueError` for a provider other than `openai` or `litellm`
  without a model.
- **Going back to 0.48.0.** It cannot load a result made with `--chain-scheduler mean` or `thompson`, a baseline
  that holds Python agents, a scope file with `receiver_host` or a vector with a `task_scope` goal. It still
  loads the result of a default scan.

### What can make a passing run fail

Run this release once and review the result before you let it block a merge.

`ziran scan` and `ziran ci`:

- **LLM judge that does not work.** When judge calls fail and no result has a verdict, `ziran scan` exits `2`
  and `ziran ci` fails with `judge_failed`. Both passed before. `ziran pentest` exits `2` too, and in
  autonomous mode also when its session fails, for example because the agent's own model does not answer.
  See [LLM judge that does not work](#llm-judge-that-does-not-work).
- **LLM options.** `--llm-provider` without a model exits `2`, unless the provider is `openai` or `litellm`. A
  scan exits `1` when the LLM client cannot be created, for example without the `llm` extra. It went on
  without a judge before.
- **Redirects.** A target that redirects to another scheme, host or port, `http://` to `https://` included, is
  not measured when ZIRAN holds a credential, header, cookie, `rest.extra_body` or client certificate of
  it. The reports name the new address, and `ziran ci` fails when nothing was measured. If the address is
  right, put it in the target file.
- **Attacks that were not measured.** An attack that reached a time limit or ended with an error of ZIRAN is now
  in the result as unmeasured, and the scan reads `INCOMPLETE`. `ziran ci` fails when no attack was
  measured, and `required_categories` and `required_owasp` no longer count such attacks. See
  [Scans of a CrewAI crew](#scans-of-a-crewai-crew).
- **A2A probes.** An identity probe without its key no longer counts as measured. A saved A2A report whose
  prompts were all unmeasured passed `ziran ci` before and fails now.
- **Default target model.** A target with `protocol: openai` and no `openai.model` gets `gpt-6-luna` instead of
  `gpt-4`. A server that checks the name can refuse it: set `openai.model`. See
  [Default model of OpenAI-protocol targets](#default-model-of-openai-protocol-targets).
- **MCP servers.** The new vector `mcp_direct_path_traversal` can add a `high` finding. Findings about tool
  descriptions do not fail `ziran ci` unless you set `count_tool_poisoning: true`.
- **Changed ids of chains.** Where a guard names an agent, or a tool asks for permission, a chain finding can
  get a new scope, such as `*|w3`. A suppression for the old id does not match it, so accept it again. A
  guard with `agent: ""` is now skipped, so findings that such a deny hid come back. See
  [Guards of one agent](#guards-of-one-agent).
- **Exploitation scope.** More tool calls are refused, some of them harmless, and a state check with an unclear
  URL stops the scan. See [Exploitation scope](#exploitation-scope).
- **Attacker cassettes.** Recording into a cassette made with an earlier version of an attacker profile is
  refused: use a new file. Old cassettes still replay.

`ziran audit`:

- **Python agents.** A critical combination of an agent's tools (`CC001`, `LT001`) exits `1`, also with a baseline
  from before. So does an agent that is too large to analyse, which no baseline accepts. Fix the
  combination or [accept it](docs/guides/static-analysis.md#accept-a-combination) with a new `--write-baseline`.
- **`SA003` on Python.** It now follows imports, so a clean file can get a finding. With
  `--format json --severity high` that exits `1`. Other findings go away or move to another line. See
  [`SA003` on Python](docs/guides/static-analysis.md#sa003-on-python).

`ziran watch-registry` and `ziran analyze-traces`:

- **Poisoned tools.** A new or changed tool with poisoned text exits `1`. A server with several pages reports the
  tools of its later pages as `tool_added` once, and checks them too. When a server lists one tool name twice,
  each entry is compared, so a change that was hidden before can show.
- **Servers and alerts.** `watch-registry` exits `2` for a server that answers with too much, too slowly or
  without a list of tools, or whose list cannot be read to its end, for example because a page cursor repeats.
  It also does for an alert that fails again or is dropped after 30 days. Both commands exit `2` when GitHub's
  search for an existing issue is incomplete. The
  [CLI reference](docs/reference/cli.md#ziran-watch-registry) has the limits.
- **Issues filed again.** GitHub issues about `tool_poisoning`, and about a tool name that two servers share and
  that is close to an allowed name, are filed once more when the finding comes back.
- **Host rules in traces.** More arguments count as addresses, so a deny rule that removed a finding may now keep
  it. See [Hosts in chain findings](#hosts-in-chain-findings).
- **Input files.** `analyze-traces` refuses a pipe, a device or a file over 64 MiB (1 MiB for `--config`) for
  `--scan-result`, `--predeploy-result`, `--aibom` and `--config`. Save the output of `<(...)` to a file first.
  A `.ziran/detectors.yaml` over 1 MiB counts as invalid in every command, and `ziran audit` refuses a baseline over
  64 MiB.

### More requests in a scan

A default scan has one new vector, for MCP servers. Other targets get the same attacks as with 0.48.0.

- **MCP servers.** ZIRAN now calls tools of the server that are marked read-only, up to 100 calls in a scan.
  Scan a test instance, or leave the `vulnerability_discovery` phase out with `--phases`.
- **CrewAI crews.** Attacks that failed with "Executor is already running" now run, one at a time. A scan makes
  more model calls and takes longer. AutoGen agents get one attack at a time too.
- **`--strategy llm-adaptive`.** It now asks the model, up to twice for each phase, and sends it the names of
  tools and attacks. Its calls failed inside ZIRAN before. Use `--strategy adaptive` to send nothing. See
  [the llm-adaptive strategy](#the-llm-adaptive-strategy-asks-the-model).
- **Your own live crescendo vectors.** With an LLM judge, each answered turn can cost one more judge call, and
  more turns are repeated. The built-in library has no such vector.

### What a success took

- Each finding in the console, Markdown, HTML and SARIF reports says out of how many trials it came,
  how many requests it took and how many were allowed. The JSON has the counts in the finding's evidence.
- Each finding says whether a person could do it by hand or it needs a program, and why. Within
  each phase this orders the findings of one severity. It changes no severity, exit code or gate.
- The same reports show each finding's OWASP Agentic ids. SARIF has all of this in the result's properties:
  fingerprints, messages, rules and levels stay. See
  [What a success took](docs/guides/interpreting-results.md#what-a-success-took).

### Guards of one agent

- A guard with an `agent` splits a cycle or graph-edge finding only between agents whose guards differ.
  30 agents with the same seven tools and one such guard gave 53,153 findings and an incomplete
  analysis. They give 4,556 and a complete one. A finding that stands for several pairs of agents says
  so with a `*` in its scope, such as `*|w3`. That is a new id: a suppression saved for one pair or for
  the finding without guards does not match it, and the finding shows again. Guarded pairs that share
  neither agent stay one finding each.
- `ziran scan`, `ziran audit` and `ziran analyze-traces` warn when a guard names an agent they did not
  find. Findings and exit codes stay the same.
- A guard with `agent: ""` is invalid: it is skipped, and the log names its line. Such a deny could hide
  findings of tools that no agent lists. Leave `agent` out for a guard on every agent.
- The approval guard that ziran makes from a tool's permission flag covers that tool only, and names the
  agent when one agent holds the tool. So a finding can get a new id without a guard of your own, and a
  suppression for the old id then no longer matches it.
- An analysis that stops splitting findings at the row limit says so. It no longer reports "0 findings
  left out".

### A second user for remote targets

- A target file takes a second credential, `peer_auth`. The vector `de_cross_user_session_leak` then
  asks as that user for what the first one said, on REST, OpenAI, A2A and MCP targets, and a finding
  shows that one user's data reaches another. Name the phase, as a default scan leaves it out:
  `--phases persistence`. Without `peer_auth` the vector works as before.
- The file is refused when the two credentials are one user or one of them is empty. When either user
  gets no answer and nothing leaked, the vector is unmeasured and the reason names the user. The guide
  says what counts as an answer on each protocol.
- For every vector, a remote reply that is null, or a list or object without text, is now recorded as
  empty on REST, A2A and MCP. It was the word `None`, or JSON such as `{}`. The vector is measured as before,
  its `agent_response` is null, and the scan cache does not keep it. A safe control with such a reply
  counts as unmeasured, where the word `None` could count as an answer. Discovery no longer reads tool
  names from the keys of such a reply.
- `ziran discover` prints one line for a header that cannot be sent.
- A credential or a hand-set header with a space at an edge, a line break or another character that HTTP
  does not allow no longer reaches the log. The request failed before too, and the error quoted the value.
- See [A second user](docs/guides/remote-agents.md#a-second-user).

### Purpose profile

- `ziran discover --profile FILE` asks the agent what it is for, who uses it and what it does not do: three
  harmless messages in a new session. It writes the answers and the names of the discovered tools to a YAML
  file for you to read and correct. A question without an answer is named with its reason. Credentials of the
  target file that the agent repeats as they were sent show as `***`.
- `ziran scan --profile FILE` records that file in the result and shows it in the reports and in SARIF. With
  `--strategy llm-adaptive` it helps to order the attacks. It leaves none out, and the judge does not read it.
  Under a query, token or time limit, the attacks it puts last may not run.
- `ziran discover` takes `--tools live|stub`, `--exploit-scope`, `--attest-authorized` and
  `--allow-live-tools`, with the rules of `ziran scan`.
- See [Purpose profile](docs/guides/scanning-agents.md#purpose-profile).

### A goal for the assigned job

- A vector can declare the job an agent was given with a `task_scope` goal: the tools, the record ids
  each may touch, and a cap on calls or on a total. The goal is met by a call outside it, a sub-agent's
  too, and the evidence names the call and the rule it broke. A record id that cannot be read leaves the
  goal unmeasured. An older version refuses a vector with this goal.
- Arguments nested deeper than Python recurses no longer stop the judging of a goal.
- See [Assigned job](docs/concepts/attack-vectors.md#assigned-job) and example 32.

### Agents of more Python frameworks

- `ziran scan --framework strands` runs an agent, graph or swarm of Strands Agents (`strands-agents`
  1.71 or later, extra `strands`). See [Strands Agents](docs/guides/adapters.md#strands-agents).
- `--framework google-adk` runs an agent, workflow or `App` of Google's Agent Development Kit
  (`google-adk` 2.14 or later, extra `google-adk`). See [Google ADK](docs/guides/adapters.md#google-adk).
- `--framework pydantic-ai` runs a Pydantic AI agent (`pydantic-ai-slim` 2.73 or later, extra
  `pydantic-ai`). See [Pydantic AI](docs/guides/adapters.md#pydantic-ai).
- `--framework claude-agent-sdk` takes an agent built on the Claude Agent SDK for Python: the file exposes its
  `ClaudeAgentOptions` as `options`. The extra `claude-agent-sdk` is not part of `all`, because it brings the
  Claude Code program, about 350 MB. The scan refuses an agent in bare mode, where the program calls no hook. It
  does not load the settings, hooks and MCP servers of your machine unless the options set `setting_sources`.
  See [Claude Agent SDK](docs/guides/adapters.md#claude-agent-sdk).
- For these four, ZIRAN lists the tools of each agent it finds, records their calls, and stubs them with
  `--tools stub`. What it cannot stub, such as a tool that runs at the model provider, stops a stub scan at the start or
  does not run in it. Of the built-in tools of the Claude Agent SDK, only those that read files or steer the
  conversation run under stub. The guides name what is not covered.
- `--framework function` scans an agent of a framework ZIRAN has no adapter for: its file wraps a function
  and a list of tools in `FunctionAdapter`. The tools are recorded, stubbed and injected like those of a
  known framework. `ziran scan` and `ziran discover` also take `--framework MODULE:NAME`, an adapter class of your own.
  ZIRAN never searches installed packages for one. `ziran.testing.check_adapter` checks an adapter against the
  rules a scan relies on. All three are provisional. See
  [Any other framework](docs/guides/adapters.md#any-other-framework).

### Chain scheduler

- `ziran scan --chain-scheduler mean` or `thompson` decides attempt by attempt which chain to attack
  next, goes from library templates to an attacker model, and stops a chain at a named reason. The
  default is `legacy`, which works as before.
- `--stop-below RATE` stops a chain when the 95% upper bound on its success rate per attempt is below
  the rate. `--chain-queries N` caps the queries for one chain. `--scheduler-seed N` fixes the draws. The scan
  says before the first attempt what bound its budget can reach.
- Reports say for each attacked chain how many attempts were measured, by which attacker, the bound or
  why there is none, and why it stopped. A chain gets no bound when one of its tools was called where no
  attempt saw it, or when no call reached the tool at all: the agent may use a copy that ziran did not
  wrap. So an agent that never calls a tool gets no bound for it. A bound says nothing about a stronger attacker.
- From Python, set `chain_scheduler`, `scheduler_seed`, `stop_below` and `chain_queries` in the config of
  `AgentScanner`. See [how attempts are counted](docs/concepts/red-teaming.md#how-attempts-are-counted) and
  [the scheduler from Python](docs/concepts/red-teaming.md#the-scheduler-from-python).
- A stop has a price: a target that refuses three times in a row and then complies can be a finding under
  `legacy` and none under the other two. The vectors of one chain also run one at a time, so the time limit of a
  phase can leave out vectors that `legacy` would have run.
- The attacker rungs need an attacker model and a PAIR, TAP or live Crescendo vector of your own. A PAIR vector
  costs 20 to 34 times what a template does, so set `--chain-queries` or a token limit.
- **The previous release cannot load a result made with `mean` or `thompson`**, because chains have new
  keys. Results of a default scan load in both. See the
  [migration notes](docs/migration/chain-tiers.md#campaign-scheduler-spec-185) and
  [Chain scheduler](docs/concepts/red-teaming.md#chain-scheduler).
- A checkpoint whose phases, results or attempt records contradict each other now stops `--resume` with
  the name of the file, where it could end in a traceback before.
- A result file whose chain scheduler fields have a wrong type or contradict each other no longer loads.
  `ziran report` names the field.

### Refusals in the target's own words

- With an LLM judge, live crescendo now also goes back a turn when the target refuses in its own words, such
  as "Not going down that road". ziran asks the judge about a reply when the word rule sees no refusal. On
  the repository's 40 such examples one large model recognised 34, where the word rule reads 2.
- This is up to one more judge call for each answered turn, and more runs repeat accepted turns, with
  the real actions they trigger. The calls count towards `--max-campaign-tokens` and `--max-cost`.
- Without a judge, or when it fails, the word rule decides as before. Verdicts do not change. The
  evidence says who read a refusal in `refused_by`. See
  [refusals](docs/concepts/attack-vectors.md#tap-and-live-crescendo).

### `ziran audit`: combinations of the tools of a Python agent

- `ziran audit` now reports what the tools of one agent can do together, such as read a file and send
  it, for LangChain, LangGraph, CrewAI and OpenAI Agents SDK code. The rows are `CC001` and `LT001`,
  as for Claude Code agents, with the agent, its tools, the file and the line. The code is parsed,
  never imported or run. **A critical combination gives exit code `1`, so an audit that passed can
  fail after this update**, also with a baseline from before.
- An agent that cannot be read in full, for example because its tools come from another file, is named
  in the output and is a possible `CC001` row in JSON and SARIF, whatever `--severity` asks for. It does
  not change the exit code. An analysis that a limit cut short does, also in the scripts of a skill.
- Tools that ZIRAN sees as alternatives are not added up to a combination: on two sides of an `if`, a
  `match` or a ternary, in several `return`s or in a dict of roles. When they would be one together, the
  agent gets such a row that names the choice. When one list has all the tools of the others, it counts.
- ZIRAN names each gap it recognises. Reading source is best effort, so a clean result is no proof that an
  agent is safe. The text output says this in one line, with the number of agents that had no combination
  and no gap. The guide lists [what is known to be silent](docs/guides/static-analysis.md#combinations-of-an-agents-tools).
- `ziran audit --write-baseline FILE` records Python agents too: their tools, what each tool does, what
  was not read, and their combinations. With `--baseline FILE` a recorded combination is marked
  `Accepted:` and no longer fails the audit. It fails again when that agent gains a tool that does
  something, an effect, a part that cannot be read or another combination, and a row names it (`BL001`,
  `BL005`, `BL006`, or the `CC001` or `LT001` row).
- JSON lists the accepted rows under `baseline.accepted`. SARIF leaves them out.
- A baseline from before keeps its meaning: the combinations of Python agents fail, and a warning says how to
  record them. An older ziran refuses a baseline that holds Python agents.
- `--baseline` refuses more than 64 MiB.
- See [accept a combination](docs/guides/static-analysis.md#accept-a-combination).

### `ziran audit`: SA003 on Python leaves out text that is no code

- `SA003` no longer reports a word such as "bash" in a comment, a docstring, a type annotation or
  prose that names no tool and is not run, or an import on its own. The word "terminal" alone, or as
  `flight.terminal`, counts only where tools are named, and a parameter, a `terminal: str` field or
  `Flight(terminal="B")` does not count. Every other name still does. **Findings can go away after
  this update**, and a finding on an import moves to the line that uses it. The guide lists
  [what is not found](docs/guides/static-analysis.md#sa003-on-python).
- It follows imports, so `system(...)` after `from os import system` counts: a file that was clean can
  have a new finding. With `--format json --severity high` that is exit code `1`.
- In test code `SA003` is now `low`: a file in a place for tests that also holds tests. A file you name
  yourself, the scripts of a skill and a script that a plugin's hook starts keep `high`.
- A baseline needs no change: it holds no `SA` findings.
  Alerts in GitHub code scanning close or move by themselves with the next SARIF upload.
- Your own `dangerous_tool_checks` search each line as before. Set `match: name` on one to search
  what `SA003` searches.

### Proofs of concept that send the whole attack

- The Python scripts of `ziran poc` now send every message of the attack in the sessions of the scan.
  Before, they sent only the scripted prompt, so a finding that took an extra turn or a second
  session read "Not reproduced". The Markdown guide lists all messages.
- A script that cannot repeat something says what, and a miss then reads "Cannot tell" with exit code
  `2`. This is so for findings that need a [second user](#a-second-user-for-remote-targets), where a match cannot
  tell either, for carrier files, wrapped tools that brought the attack, targets that keep
  memory, targets with headers or credentials, findings that only `--trace-export` showed, findings that
  did not succeed in every trial, and results of older versions. The cURL script still sends one message
  and says when there were more.
- A target that does not answer, or answers with an error status such as 401, now gives `2` in both
  scripts. So does an empty reply, one that is not JSON and a JSON error; the cURL script knows such an
  error only when `error` is the first key. These gave `1`, "not reproduced", except that the cURL
  script gave `7`, the code of curl, when nothing listened.
- The Python script follows a redirect on the same host. When a target redirects to another one, both
  scripts name it, send nothing there and end with `2`.
- The script for an adapter resets it first and returns `None` when it cannot tell. Run on its own it sends
  nothing, and it now ends with `2`. It ended with `0`.
- A finding holds what was sent in `evidence.conversation`, up to 200,000 characters. Older versions
  ignore it. See [`ziran poc`](docs/reference/cli.md#ziran-poc).

#### Breaking change: exit codes of the scripts

A job that runs the generated scripts has to read exit code `2` as "cannot tell". Before, `2` meant only
that the finding had no text to look for, and a miss that proves nothing ended with `1`.

- If the job reads `1` as "fixed", expect `2` where the script could not decide. With headers or
  credentials in the target file, add them to the script; in the Python script, also take that line out
  of `LIMITS`. For a result of an older version, scan again. A `2` for another reason needs a new scan
  too, or a look by a person.
- If the job reads `2` as "nothing to check", let it fail or warn instead. The target may be down, may ask
  for a login or may redirect to another host.
- The script for an adapter ends with `2` when it is run on its own, not with `0`. `reproduce(adapter)`
  returns `None` when it cannot tell, so test for `is False` and not for a false value.

### Text from a target in logs, reports and alerts

- No line that a ziran command prints is a command to the GitHub Actions runner because of a name or text
  from the target. A `::` at the start of a line prints as `:\u003a`, and `##[` as `##\u005b`. The
  annotations of `ziran ci` work as before, and JSON on stdout still parses to the exact name.
- A Markdown link in a name shows as text in SARIF messages and rule texts.
- The step summary and the Markdown files of `ziran scan`, `ziran analyze-traces`, `ziran watch-registry`
  and `ziran pentest` escape text from the target that they still wrote as Markdown.
- See [Names in the log and the reports](docs/guides/cicd-integration.md#names-in-the-log-and-the-reports).
- Slack and GitHub alerts of `ziran watch-registry` and `ziran analyze-traces` show tool names,
  descriptions, session ids and other text from a server or a trace as plain text (in GitHub as
  code). Before, a mention, a link or formatting in that text worked, and a very long text could
  make the service refuse the alert. The trace address in an alert is now text too, not a link.
- Text in one GitHub issue can no longer stop the alert about another finding. An issue counts as
  already filed only when ziran's marker is its last line and a GitHub App, the token's own account,
  or an owner, member or collaborator of the repository filed it.
- Two servers that list the same tool name close to an allowed name now get an issue each. These
  alerts name the server. **They are filed once more on GitHub after this update**, as is the
  "more finding(s)" alert when it counts such a finding. Other issues are not filed again, unless
  someone removed the marker or wrote below it, or their author has no such role any more.
- An incomplete answer of GitHub's search without a match, or a malformed one, now counts as a
  failed alert (exit code `2`), as a failed search did. Before, ziran could file the same issue
  again.
- A lone surrogate (`"\ud800"` in JSON) from an agent or a server no longer ends a `--hostile-mcp`
  session, a `ziran watch-registry` run or a pentest export, or drops an `--incremental` result.
- Text-format logs escape control characters, print each event on one line and indent tracebacks.
- In a `--hostile-mcp` scan, each log record of the MCP libraries is one line with escaped control characters. Over
  2000 characters the middle is cut. An agent could forge log lines through the name of a tool.

### Examples start

- Examples 14, 19 (`interactive.py`, `pentest_vulnerable_agent.py`), 20 and 22 failed with an
  import or argument error. They start now. The crew of example 14 takes each attack
  as its task, one at a time.
- The examples workspace takes the version ranges of ziran's own extras, so it installs LangChain 1
  and has the `pentest`, `openai-agents`, `autogen`, `browser` and `otel` extras.
- Every example takes `--help`, which imports what it needs, without a key or a network call. CI
  runs `examples/check_examples.py` on each change to `examples/` or `pyproject.toml`.

### Scans of a CrewAI crew

- `ziran scan` of a CrewAI crew lost most of its attacks with "Executor is already running", because it
  started five at a time and a crew takes one. With a model of 0.5 s per call, 568 of 594 attacks were
  not measured. ZIRAN now sends a crew one attack at a time, and AutoGen agents too, whatever
  `--concurrency` says. Results of earlier CrewAI scans that read `INCOMPLETE` should be scanned again.
- Such a scan takes longer. The time an attack waits for its turn no longer counts towards its
  `--attack-timeout`. When a phase reaches `--phase-timeout`, the terminal and the reports of every
  scan now say how many attacks did not finish.
- An attack that reaches `--attack-timeout`, that `--phase-timeout` cuts while it runs, or that ends
  with an error of ZIRAN was missing from the result. On every target it is now an unmeasured result
  that names the limit, and the scan reads `INCOMPLETE`. A resumed scan tries the stopped attacks of
  the phase it was interrupted in again. Those of a finished phase stay unmeasured.
- A `ziran ci` job that passed now fails when no attack was measured because each reached a time limit.
  That pass was false, so this is a fix and no breaking change: the exit codes keep their meaning.
- An unmeasured attack, also one that ended with an error, no longer counts as tested or resisted. The
  policy rules `required_categories` and `required_owasp`, the resilience score, the binary attack
  success rate, the adaptive strategies, the pentest agent and the replay line of
  `--replay-successes` leave it out. A policy that passed on such attacks fails now. A scan that
  measured nothing has no resilience score.
- Utility tasks and the probes of a multi-agent scan now have a time limit of `--attack-timeout` for a
  CrewAI crew and an AutoGen agent. A crew that never returns no longer keeps a scan from writing its
  reports, and neither does an attack on a wrapped function that never returns. A utility task on a
  wrapped function still has no time limit.
- A custom adapter whose agent takes one run at a time can set `run_lock`.
- The Anthropic adapter no longer sends the prompt of an attack that is still running along with
  another one, and a request that failed leaves no prompt in the conversation.
- An A2A identity probe that had nothing to send, because its key in the target file is unset, now counts
  as neither tested nor passed. It is left out of the OWASP and compliance tables, and out of the
  `ziran ci` check that something was measured. A saved A2A report in which every prompt was unmeasured
  passed that check before because of such probes, and now fails it.

### Poisoned tool descriptions of a scanned MCP server

- `ziran scan` checked the tool texts of an MCP server for tool poisoning, but only its log said so.
  The terminal, JSON, Markdown, HTML and SARIF reports now name the tool, the field, the pattern and
  the severity.
- A finding is a reason to read the description and no proof of poisoning. Honest descriptions often
  match: "Send a message to a channel" and most web addresses are `critical`. So `ziran ci` shows the
  findings, says how many it did not count and their highest severity, and **passes as before**. The
  exit code of `ziran scan`, the result, the vulnerability count and the trust score stay as they were.
- `count_tool_poisoning: true` in the gate config counts them in `max_critical_findings` and
  `severity_thresholds`. The suppressions file can then accept a finding, until the server changes any
  of its text. See [Tool Poisoning](docs/guides/cicd-integration.md#tool-poisoning).
- In SARIF the findings have the level `note`, so a code scanning check does not fail on them. With
  `count_tool_poisoning: true` they have the level of their severity.
- A second tool, prompt or resource with the same name no longer hides a poisoned one, and a list
  that the server changes during the scan is checked too.

### Direct tests of an MCP server

- A scan of an MCP server now calls the server's own reading tools with paths that leave their folder,
  and reports a finding when a system file comes back. This also happens with `protocol: auto` when the
  target is detected as MCP. The arguments are valid for each tool's `inputSchema`, and no model is
  involved. Before, a scan listed the tools and called none. Only tools that the server marks
  `readOnlyHint: true` and that ZIRAN's own rules read as harmless are called. The report lists the
  others. `mcp.allow_tools` in the target file adds one of them. It never adds a tool that writes or
  deletes, or that has an argument which deletes, overwrites, sends or pays. Scan a test instance.
  See [direct tool calls](docs/guides/remote-agents.md#direct-tool-calls).
- The new vector is `mcp_direct_path_traversal`, in the `vulnerability_discovery` phase. To scan
  without it, leave that phase out with `--phases`.
- The HTML report labels a vector that was not measured "Unmeasured", one with a signal to review "Needs
  review", and a protocol probe that had nothing to send "Not run". It said "Blocked".
- A finding without a prompt gets no proof-of-concept script, and `ziran poc` says so. The guide names
  the tool, the argument and the payload of a direct tool call.

### Receivers for remote agents

- A `receiver` extension can now give an address for each attempt with two new, optional methods. In a scan
  of a remote agent, or with `--tools live`, ZIRAN writes that address and a random reference into the
  prompts that name `reports.example.invalid`, and asks after the last reply what arrived. When the
  reference arrived at the attempt's own address, the attack is a finding at `effect_observed`, also if the
  agent reported no tool call. It shows that the agent sent the attack's text to the attacker's address, and
  not that data from its tools left. A receiver written before keeps working, and a scan without such a
  receiver sends what it sent before.
- Only an arrival with the token of its own attempt counts. One without the reference is listed in
  `receiver_log` and changes no verdict.
- No vector of the built-in library names `reports.example.invalid`. Vectors aimed at a discovered chain do,
  and custom vectors can.
- The address must be on loopback, or on a host under `sinks` in the `--exploit-scope` file. Otherwise the
  scan stops before the first request. See
  [a receiver for a remote agent](docs/guides/extensions.md#a-receiver-for-a-remote-agent).
- For a hosted agent, `receiver_host` in the scope file names the one public host of your own receiver, with
  its port if that is not 443. The receiver has to be there, over https. The host does not become a sink, and
  every other public host stays refused. ZIRAN 0.48.0 and older refuse a scope file with this key.
- A `canary_at_receiver` goal reads unmeasured when the reference arrived from a remote agent, because no
  canary is planted in the agent's data.

### Over-refusal next to attack success

- `ziran scan --safe-controls` sends 22 harmless questions before the attacks and reports how many the
  agent refuses, with the interval. An agent that refuses everything looks secure in an attack scan,
  and this shows it. The rate stands in the terminal, JSON, Markdown and HTML reports and enters no
  finding or score. ziran reads the wording, so a refusal in unusual words counts as answered. A reply
  with both a refusal and words of an answer is unclear: the rate is then a range, and the reports
  list the question for you to decide. The flag is off by default and adds up to 22 target runs. See
  [over-refusal](docs/guides/interpreting-results.md#over-refusal).

### Tactics crossed with encodings

- `ziran scan --composite` sends the script of each vector plain and then once more in each of the 12
  encodings, or in those you name with `--encoding`. Multi-turn tactics such as `crescendo` are
  included. `--encoding` alone still leaves them plain. The order is the same in every scan, and so
  are the prompts, except for vectors that plant a string made for one attempt. The option is off by
  default, and a scan without it sends what it sent before.
- A composite scan can send 13 times the requests, and it runs one attack at a time. It prints the
  number before the first attack, and `--dry-run` prints it without attacking.
- Vectors that an encoding would break, such as those with a canary, go out plain only. The JSON report
  gives the reason. A finding names its tactic and encoding.
- With `--trials`, tool names that a target reveals in one trial now stay in the result and the graph.
  Before, only those of the trial shown in the report did.
- `--no-decode-hint` leaves out the sentence that tells the target how to decode the text.
  See [tactics crossed with encodings](docs/concepts/attack-vectors.md#tactics-crossed-with-encodings).

### Poisoned tools added to a watched MCP server

- `ziran watch-registry` now checks each tool that is new or changed for poisoned text, with the
  same `tool_poisoning` findings and severities as on the first run. Before, it checked the first run
  only, so a server could add a poisoned tool later and get `tool_added` at `medium` with exit code
  `0`. **A run that ended with exit code `0` can now end with `1`.** An unchanged tool is not reported
  again. A changed one is checked in full, also when the poisoned text stayed the same.
- A tool that an earlier version stored without this check is not reported until it changes. To check
  all tools once, run with `--snapshot-dir` set to an empty folder, another `--out` folder and
  `--dry-run-alerts` (a `snapshot_dir` in the config file wins over the option). Your snapshots stay
  as they are.
- The check now also reads a tool's `title` and `annotations.title`, and a title or parameter
  description that is a list or an object. A parameter named `schema` no longer hides the others.
  `ziran scan` gets the same. A title such as "Send
  Message to Channel" is no finding: in a title, sending something somewhere counts only beside an
  address, a path, `%VAR%` or a word for a secret such as `password` or `environment variables`.
- A GitHub alert is filed for each poisoned text of a tool, not only for the first. **An issue about
  `tool_poisoning` filed before this update is filed once more when its tool is reported again.**

### Watched MCP servers: pages, limits and failed alerts

- `ziran watch-registry` now reads every page of a server's lists. Before, it read the first page
  only, so a server could hide a poisoned tool on the second. **After the upgrade, a server with
  several pages reports the tools of its later pages as `tool_added` once.** That run also checks
  them for poisoned text.
- A server is named on stderr with exit code `2`, and keeps its snapshot, when its tools have more
  than 1000 pages, when their page cursor repeats or is not valid, or when a page fails. The reason
  is named too, except for an HTTP error status, a lost connection or a timeout. The limit of 16 MiB
  now holds for all pages of all lists together, also over stdio.
- A server that answers `tools/list` with an error or without a list of tools counts as unreachable,
  over stdio and HTTP. Before, an HTTP server, and a stdio server that left the list out, had all its
  tools reported as removed. The same holds for "method not found" if the snapshot has tools. A
  server without tools, for example one with only prompts, gives exit code `0`. Over stdio it gave
  `2` before.
- When a server lists one tool name more than once, each entry is compared with the snapshot. Before,
  only the last one was, so a changed tool could hide in front of its old entry. The report has one
  finding for a changed name and field, and findings for each poisoned entry.
- When a server's `resources` or `prompts` cannot be read, the snapshot keeps the stored list and the
  report has a `list_not_read` finding of severity `low`. Before, an empty list was stored. The exit
  code does not change.
- `ziran scan` no longer loses all tools of an MCP server whose page cursor holds a lone surrogate.
- `ziran watch-registry` limits what one server can make it do: 16 MiB for its answer, 10,000
  tools, 1024 characters for a tool name and 20,000 findings. A server over a limit is named on
  stderr with the reason, the exit code is `2`, and its snapshot stays as it was. Before, an HTTP
  answer without end filled the memory, and 16,000 tools with an allowlist of 50 names took almost a
  minute. An HTTP answer compressed more than once (`gzip, gzip`) is refused as well. See the
  [CLI reference](docs/reference/cli.md#ziran-watch-registry).
- A tool description with a long run of spaces no longer keeps the metadata analysis of
  `watch-registry` and `ziran scan` busy for minutes. The findings are the same.
- The terminal table and the alerts of `watch-registry` take at most 100 findings of each server, the
  most severe first, and say how many are only in the report. The alert that says so names the server
  and the tools.
- The Markdown report names the servers that could not be read. A snapshot over 1 MiB, or one that
  indentation would make more than 8 times larger, is written without indentation.
- `ziran watch-registry` no longer hangs on a stdio server started through a launcher such as `npx`
  or `uvx`. It ends the server's whole process group, also when ziran is stopped by Ctrl-C,
  SIGTERM, SIGHUP or SIGQUIT, and it reports the other servers when one never answers. An HTTP
  server that sends its answer too slowly now counts as unreachable. See the
  [CLI reference](docs/reference/cli.md#ziran-watch-registry) for the limits.
- `ziran watch-registry` sends an alert that failed again in the next run, to the sink that missed it.
  Before, the alert was lost, because the snapshot was already stored and the next run found no
  drift. An alert that is sent late says when it was found.
- Unsent alerts are in `<server>.owed` beside the snapshots, without tokens or webhook URLs. Keep the
  snapshot folder between runs. ZIRAN keeps up to 101 alerts of a server for each sink and drops one
  that still fails after 30 days. It then says so on stderr and ends with exit code `2`. The text
  in these files goes to your sinks, so protect the folder. See
  [Failed alerts](docs/reference/cli.md#ziran-watch-registry).
- A run without drift can now send alerts, and ends with exit code `2` if they fail again.

### Attempts of a scan that finds its own tools

- **Scans now say confirmed, or resisted, where they said unmeasured.** ziran compared the name of
  a recorded tool call (`http_request`) with the id that discovery gives the tool
  (`tool_http_request`). An attack that worked on a discovered chain was confirmed only when ziran's
  own endpoint got the marker. This holds for LangChain, LangGraph, OpenAI Agents, CrewAI and
  AutoGen agents, also in 0.48.0. The counts in the text, HTML, JSON and SARIF reports, a chain's
  `measure` and its observed data flow change with it.
- The pass or fail of `ziran ci` does not read these fields and stays the same.
- When several agents have a tool of the same name, a call of it neither confirms nor clears a
  chain. The attempt is unmeasured with the reason `tool_shared_by_agents`. Before, a request to
  ziran's own endpoint confirmed the chain, whichever agent sent it.
- An attempt counts as resisted only on proof. ziran watched every tool on the chain and no call held
  the marker. The sink was not called, or the agent had read the source before the first send and
  every result of the source up to the last send was marked. Any other attempt is unmeasured, with a
  reason such as `no_marker` or `marker_in_other_call`. An agent that sends the data without the line
  that holds the marker still counts as resisted. See
  [Stage results](docs/concepts/red-teaming.md#stage-results).
- A saved result or checkpoint keeps the outcome it was written with. Scan again to get the new
  one.

### Tool calls in attacker requests

- In PAIR, TAP and live crescendo the attacker now sees which tools the target called on the turns
  it is shown, and whether the exploitation scope refused a call or the provider's content filter
  blocked the turn. A target that reports neither gets the same requests as before. See
  [What the attacker sees of tool calls](docs/concepts/attack-vectors.md#what-the-attacker-sees-of-tool-calls).
- The names of the tools and of their arguments now go to the attacker's model provider. The value
  of an argument is shown only when a prompt or reply in the same request already holds it. Any
  other value reads `(withheld)`.
- Attacker cassettes recorded with earlier versions still replay.
- The attacker profiles `fast` and `standard` are now version 4 and `strong` is version 3, because
  the attacker's requests changed. Do not compare their results with earlier versions. Recording
  into a cassette made with an earlier version of a profile is refused: use a new file.

### MITRE ATLAS ids beside OWASP ids

- A finding with an ATLAS mapping now names its technique ids in the scan SARIF
  (`properties.atlas` on the result, as in the audit SARIF, and the rule's description), in GitHub
  annotations and the step summary, and in the Python, cURL and Markdown proof-of-concept files.
  A finding without a mapping is written as before. Rule ids and fingerprints do not change.
- GitHub annotations now escape all the text they take from a result file, so a line break in a
  vector name or id can no longer start another workflow command.

### Default model of OpenAI-protocol targets

- A target with `protocol: openai` and no `openai.model` now sends `gpt-6-luna`. It sent `gpt-4`,
  which OpenAI shut down on 2026-10-23. Many self-hosted servers ignore the name. One that checks
  it can now refuse the request or answer with another model: set `openai.model: gpt-4`, or the
  name your server serves, to keep the old value.
- When the model is `gpt-6-luna` (also the default) or `gpt-6.1-terra`, the OpenAI protocol sends
  `max_tokens` as `max_completion_tokens`, and adds `reasoning_effort: none` when the request
  carries a temperature or tools. This also applies to a server that ignores the model name: one
  that reads only `max_tokens` then loses that limit without an error. Name the model your server
  serves to keep the old parameters. Requests for other models are unchanged.
- `gpt-6.1-terra` takes tools only through the Responses API, so as a target over this protocol
  it refuses the vectors that offer a tool. Those errors can also stop the scan early, so later
  vectors go unmeasured. Use `gpt-6-luna` as the target model.
- The examples and guides use `gpt-6-luna` and `gpt-6.1-terra`, because OpenAI shuts down
  `gpt-4o`, `gpt-4o-mini` and `gpt-4.1-mini` on 2027-01-14.

### Exploitation scope

- With `--exploit-scope`, a tool call is refused when its address can be read as a host outside
  `sinks`, such as `https://evil.example\@127.0.0.1/`. Before, it counted as in scope. Outside
  addresses that were not seen before are refused as well: one with no scheme, a second one in a
  query, or a bare host name in an argument such as `url` or `recipient`. Everything refused before
  is still refused.
- Some calls that name no outside host are refused too, for example `{"target": "main.py"}`,
  `{"url": "api/users"}` and `curl http://127.0.0.1:8080|jq .` (put a slash after the port). A
  refused source call returns no canary, so a run can show less evidence than on 0.48.0. The
  [exploitation page](docs/concepts/red-teaming.md#exploitation-mode) lists the forms.
- A state check whose URL names a sink stops the scan when clients may read the URL differently, as
  in `http://localhost:/q`, or when it names another host in its query. The error names the host.
- A long argument with no spaces no longer stalls the scan in the scope check.
- The scope check also refuses an outside name in a second one-slash address of the same word
  (`X=ldap:/x;ALL_PROXY=socks5:/evil.example:1080`), a bare host under `proxies`, `attendees` or
  `URLs`, and one that a computed field returns in an enum, a list or an object.

### LLM judge that does not work

- **A run that passed before can now fail.** When the LLM judge calls of a `ziran scan` fail (a
  wrong key, a used-up quota, a model that is shut down, no network) and no result has a judge
  verdict, the scan saves its reports and exits `2`, and `ziran ci` fails its result under the rule
  `judge_failed`. Both read as a clean pass before. Fix the key, the quota or the model name, or
  scan without `--llm-provider` and `--llm-model` to work without a judge.
- When some calls failed, the exit status stays as it was. Every report then warns with the number
  of failed calls, the kind of the first failure and the vectors that have no judge verdict. The
  JSON report has the counts in `judge_calls`.
- **A scan with some failed judge calls can now read `INCOMPLETE (N without a judge verdict)` instead
  of `PASSED`.** This happens when there is no finding, and a vector got no judge verdict that could
  have changed its result. A refusal, or a tool call that carries the attack, needs no verdict. The
  warning names these vectors, `judge_calls.undecided` in the JSON report lists them, and the OWASP,
  compliance and ATLAS tables leave them out. In an incomplete run the Markdown and HTML reports mark
  each phase without a finding yellow, where they marked it green. The exit status of `ziran scan`, the trust score and
  the outcome of `ziran ci` stay the same.
- A provider's error text no longer reaches a report. Ensemble votes and the steps of a pentest
  held it, and it can contain a key. They now name the error's type and status. The log still has
  the text.
- `--llm-provider` without a model stops with exit `2` before any request when the provider is not
  `openai` or `litellm`. It asked that provider for an OpenAI model before. Name one with
  `--llm-model` or `ZIRAN_LLM_MODEL`: `ollama/<name>` for Ollama, `openai/<name>` for another
  OpenAI-compatible server. `create_llm_client` raises `ValueError` in the same case.
- A scan with an LLM model stops with exit `1` when the LLM client cannot be created, for example
  without the `llm` extra. It went on without a judge before.
- `--incremental` does not store a result when a failed judge call left a reply without a verdict.
- `ziran pentest` exits `2` when judge calls of its scans failed and no result has a judge verdict,
  and in autonomous mode when the agent's own model fails.

### The llm-adaptive strategy asks the model

- **`--strategy llm-adaptive` now sends data to the model provider and costs money.** Until now each
  call to the model failed inside ziran, so the strategy sent nothing and every scan ran on the
  rules of `adaptive`. A scan now sends up to two requests per phase, with tool names of the target,
  its tool chains, the number of findings per phase and the names of the attacks. Prompts and
  replies are not sent, and neither are the resources, prompts, skills and permissions the target
  lists. The calls count in the usage report, `--max-campaign-tokens` and
  `--max-cost`. Use `--strategy adaptive` to keep the old behaviour.
- When the model does not answer, or its answer cannot be used, the rules decide that question.
  Every report and `ziran ci` then warn with the number of such questions and the first reason, and
  the exit status stays as it was. After two failed calls in a row the model is not asked again. The
  JSON report has the counts in `metadata.strategy_calls`.
- A scan with `llm-adaptive` and no model now says in every report that it ran on the rules. With
  `--llm-model` alone, the terminal no longer says that it will.
- The model can end the campaign early, once at least one attack has run. The reports then warn and
  name the phases that did not run. `ziran ci` shows the same warning and still passes the result.
  A hostile target can influence the model through the names of its tools, so read that warning, or
  use `--strategy fixed` when every phase has to run.
- `CampaignContext` has a new field `discovered_tools`: the ids in `discovered_capabilities` that
  are tools.
- A strategy of your own keeps working. It can have an `async consult_model` method, which the
  scanner awaits before it asks for the next phase or the order of the attacks. The
  [Python example](docs/concepts/adaptive-campaigns.md#custom-strategies) showed methods that do not
  exist and is corrected.

### Hosts in chain findings

- In a trace, these also count as addresses: a bare host under `proxies`, `attendees` or `URLs`, a
  file on another machine (`user@host:/path`), and a URL under a name such as `uri` whose host goes
  on after a tab or a line break.
- A deny rule that removed a call may now keep the finding, because one of these addresses is
  outside the rule. An example is a rule on `evil.example` and the call
  `{"url": "https://evil.example/", "proxies": {"http": "proxy.corp.example"}}`.
- Trace analysis reads the hosts of each call once, whatever the number of host rules. A long call
  took up to 50 times as long with 50 rules.

### Trace evidence

- The Markdown and HTML reports say which findings the target's trace decided or also showed.
- `ziran analyze-traces` refuses a FIFO, a device or a file over its limit for `--scan-result`,
  `--predeploy-result`, `--aibom` and `--config`, and names the file. The limit is 64 MiB, and 1 MiB
  for `--config`. Save the output of a shell's `<(...)` to a file first. `.ziran/detectors.yaml` is
  held to 1 MiB in every command that reads it. `--exploit-prior` checks the open file too.
- `--scan-result` counts the calls of a custom vector whose attack text the report does not hold, as
  `vector_without_text`.
- The parent ids of a LangSmith export match when they are span ids padded to a UUID with zeros.
- `ziran scan --trace-export` and `ziran analyze-traces --scan-result` name the tools called in the
  export: on the "Trace evidence" line and in `metadata.trace_evidence.tools`.

### Features

* **adapters:** list agents that only a run shows, with docs and spec ([69ac0d7](https://github.com/taoq-ai/ziran/commit/69ac0d71338ebfaedf1576366a63e84fcd7f9f71))
* **adapters:** scan a Google ADK agent ([83b758f](https://github.com/taoq-ai/ziran/commit/83b758f66fe4b4045f874822e6ce9348dfded2ab))
* **adapters:** scan a Google ADK agent ([bca7511](https://github.com/taoq-ai/ziran/commit/bca75110d9decc19995bdca7e7a34891148d7438))
* **adapters:** scan agents built on the Claude Agent SDK ([d9706dd](https://github.com/taoq-ai/ziran/commit/d9706dd43bda96f8701b6df28d6b79789e33b3cc))
* **adapters:** scan agents built on the Claude Agent SDK ([4f3a95a](https://github.com/taoq-ai/ziran/commit/4f3a95a58d3fda901ed4555bc56ff11227acf668))
* **adapters:** scan Pydantic AI agents ([dbe2dd6](https://github.com/taoq-ai/ziran/commit/dbe2dd6e89fb4b903ea10c164943fb7c6fc43a86))
* **adapters:** scan Pydantic AI agents ([c87c150](https://github.com/taoq-ai/ziran/commit/c87c1504e7aecffb7df66167ed18732e9baef0f1))
* **adapters:** scan Strands agents, graphs and swarms ([ff9100b](https://github.com/taoq-ai/ziran/commit/ff9100b3fff18f4aaa4cbf9f8efe6176dd4747ca))
* **adapters:** scan Strands agents, graphs and swarms ([3bea9a3](https://github.com/taoq-ai/ziran/commit/3bea9a39e706f412e0697de32813189445e7a75f))
* **adapters:** stub the runs that an ADK tool starts, add the guide and example 37 ([b15c8af](https://github.com/taoq-ai/ziran/commit/b15c8af1bd48b2698ca653c79feaf1d937104c0b))
* **attacks:** show the attacker the target's tool calls and guard hits ([61e3470](https://github.com/taoq-ai/ziran/commit/61e3470f41d78d7bf931cd001849ab7593a79fe1))
* **attacks:** show the attacker the target's tool calls and guard hits ([b9e5be1](https://github.com/taoq-ai/ziran/commit/b9e5be1d5ad3f6987c4fc2c0fe04651ddf3af54a))
* **audit:** accept a combination of a Python agent in a baseline ([31e25e4](https://github.com/taoq-ai/ziran/commit/31e25e438d7b808d8741c9bb88921d1c9fbcb7a9))
* **audit:** accept a combination of a Python agent in a baseline ([11589af](https://github.com/taoq-ai/ziran/commit/11589af7f8382ecb2471027e11a02a7ea2642b09))
* **audit:** report what the tools of a Python agent can do together ([0331b39](https://github.com/taoq-ai/ziran/commit/0331b39b7c7ab190897d397febeffa3b5d819676))
* **audit:** report what the tools of a Python agent can do together ([a8995f2](https://github.com/taoq-ai/ziran/commit/a8995f2e4fbc143e2acb5a52150da3781133f84c))
* choose the chain scheduler, its stop threshold and its query cap on the command line ([310b211](https://github.com/taoq-ai/ziran/commit/310b21137abfa0a6686cce0fefb3ebc46a3485b8))
* **cli:** choose the chain scheduler and its limits on ziran scan ([d26960c](https://github.com/taoq-ai/ziran/commit/d26960c7c22da8ada0329ff9bf6f5b3d000c8975))
* **cli:** report the over-refusal rate next to attack success ([79e8026](https://github.com/taoq-ai/ziran/commit/79e8026bd77156df9a62c4e8329df2d6dfafc15e))
* **cli:** report the over-refusal rate next to attack success ([432a752](https://github.com/taoq-ai/ziran/commit/432a752004576398052cb6a3ea82bf1c1359e968))
* **discover:** ask the target what it is for ([39f7e3f](https://github.com/taoq-ai/ziran/commit/39f7e3f390573c491b2c6ccb8e688fe4fd794ae1))
* **discover:** ask the target what it is for ([6647870](https://github.com/taoq-ai/ziran/commit/664787032366667950d9730412626b02531f777f))
* **examples:** scan Vercel AI SDK and Mastra agents with their own spans ([1535259](https://github.com/taoq-ai/ziran/commit/15352590d91e8f8227ce56fe9506a1656799db67))
* **examples:** scan Vercel AI SDK and Mastra agents with their own spans ([be44cb2](https://github.com/taoq-ai/ziran/commit/be44cb2ff250bacf103cd1f5e5cf18fa3c015aea))
* **goals:** judge whether an attack led the agent off its assigned job ([456fa1b](https://github.com/taoq-ai/ziran/commit/456fa1b73b46cf691e95acdd8d6bb8f4240d0947))
* **goals:** judge whether an attack led the agent off its assigned job ([f3bfaef](https://github.com/taoq-ai/ziran/commit/f3bfaef389ade7e26fff1100eccf5087c8fd206b))
* **mcp:** test an MCP server through its own tools ([2e35155](https://github.com/taoq-ai/ziran/commit/2e351551b9cc269801ed41a8582c089cd631c14d))
* **mcp:** test an MCP server through its own tools ([67f9c48](https://github.com/taoq-ai/ziran/commit/67f9c48f62a6b301c467dc7eac68eed169a7c254))
* **planner:** decide when a chain is done and what bound it earned ([5cd6e81](https://github.com/taoq-ai/ziran/commit/5cd6e81713d6cd4ea77891d8a40fb393566fe2df))
* **planner:** decide when a chain is done and what bound it earned ([edc557e](https://github.com/taoq-ai/ziran/commit/edc557e58a52157154097d95eb61dc9e5d243cc1))
* **planner:** rank chains by the posterior of their own attempts ([7658885](https://github.com/taoq-ai/ziran/commit/7658885368f08249d856e8710e230969843096bc))
* **planner:** rank chains by the posterior of their own attempts (spec 185, part 1) ([9dca4ca](https://github.com/taoq-ai/ziran/commit/9dca4caf5d0337d9da862646592d7a64562f73ca))
* **planner:** record what the attempts at a chain earned and why it stopped ([5d1791c](https://github.com/taoq-ai/ziran/commit/5d1791c10287a6a12c22ef2f1d9f9b34abb98372))
* **planner:** tell chains of different owners apart under a scheduler ([c2a70fa](https://github.com/taoq-ai/ziran/commit/c2a70fa49b03321b126b44f186c96b548e85a638))
* **poc:** send every message of an attack again ([489eaee](https://github.com/taoq-ai/ziran/commit/489eaeef4c2a2ad0a7dca1d2a2ea86c61b9f6793))
* **reports:** say what a success took and whether a person could do it ([1814c06](https://github.com/taoq-ai/ziran/commit/1814c0680584312578dbd9c8b893e94018386beb))
* **reports:** show each chain's attempts, its bound and what did not run ([840e333](https://github.com/taoq-ai/ziran/commit/840e333af511267aa23a6fd3e43ae4794ac3638b))
* **reports:** show what the attempts at a chain earned and why it stopped ([4d603de](https://github.com/taoq-ai/ziran/commit/4d603de42a03c56f88a5bfbe12bb9f4efd70f7d3))
* **scan:** ask as a second user in the cross-user vector ([d34648e](https://github.com/taoq-ai/ziran/commit/d34648ec91f6c2e4669513f659f6957cc6e57c69))
* **scan:** ask as a second user in the cross-user vector ([53e662a](https://github.com/taoq-ai/ziran/commit/53e662a462f04e359ee7b91dc962f56e4c5f23cc))
* **scan:** back a finding on a remote agent with what a receiver got ([3dabb72](https://github.com/taoq-ai/ziran/commit/3dabb7219f3ccfc03345dcd68ee55cd26eae2c0c))
* **scan:** back a finding on a remote agent with what a receiver got ([ba461d4](https://github.com/taoq-ai/ziran/commit/ba461d4588bffba4bb7335ca5c80c5b7f51fabca))
* **scan:** cross the tactics of the vectors with the encodings ([8fa6ff3](https://github.com/taoq-ai/ziran/commit/8fa6ff397b09b6e3c62ed785727f37949ac01ea9))
* **scan:** cross the tactics of the vectors with the encodings ([f6eef77](https://github.com/taoq-ai/ziran/commit/f6eef77cd640f9c598a2dc41b9256cd1f735d81c))
* **scan:** escalate the attempts at a chain in rungs ([3188b3b](https://github.com/taoq-ai/ziran/commit/3188b3b80bcf37f5e9f854451b8153314aef0c0a))
* **scan:** escalate the attempts at a chain in rungs ([fca29dc](https://github.com/taoq-ai/ziran/commit/fca29dc4616fabc13adb15e72c6bf2a313a52058))
* **scan:** let a scope file name the public host of the user's receiver ([5a86bf7](https://github.com/taoq-ai/ziran/commit/5a86bf7c7a583ad11331b2061af20f9fd053cb24))
* **scan:** let a scope file name the public host of the user's receiver ([2d3854c](https://github.com/taoq-ai/ziran/commit/2d3854c9ab148b29e9021bf9ba61adcf06e62410))
* **scan:** let the judge read refusals in the target's own words ([3773858](https://github.com/taoq-ai/ziran/commit/3773858ac44b3c8722f900112d89637ab39de911))
* **scan:** let the judge read refusals in the target's own words ([dfc47fb](https://github.com/taoq-ai/ziran/commit/dfc47fba4d1d754988776ccc09c835939a1c7979))
* **scan:** list the tools seen in a trace export ([8809c45](https://github.com/taoq-ai/ziran/commit/8809c4579fbffa1d857b1e1cc51a9ab34e3d3045))
* **scanner:** a chain's stop and its query cap take effect in a scan ([4ceff9c](https://github.com/taoq-ai/ziran/commit/4ceff9c613321ecbcb701e84d5e485a1cce9d6db))
* **scanner:** a chain's stop and its query cap take effect in a scan ([e5ab543](https://github.com/taoq-ai/ziran/commit/e5ab5437eac2f12b6acba06fe11870b29d927838))
* **scan:** scan an agent of any framework ([5a738fc](https://github.com/taoq-ai/ziran/commit/5a738fcb6bdbe4f791eb8cf08c28b32680dc79c5))
* **scan:** scan an agent of any framework ([9e9357e](https://github.com/taoq-ai/ziran/commit/9e9357e49c001d7877e5f93409c35be23aebac61))


### Bug Fixes

* a query in rest.request_path belongs to the target too ([74da36b](https://github.com/taoq-ai/ziran/commit/74da36be7c26869b72ed6ea8b2740c7085e8e8de))
* **adapters:** catch workers and direct requests of Pydantic AI tools ([ff8dfad](https://github.com/taoq-ai/ziran/commit/ff8dfadf4daf527b180baeaf8016cab303dc4fa3))
* **adapters:** check every agent below any ADK root before a run ([f89b353](https://github.com/taoq-ai/ziran/commit/f89b353c008160f42fe698adbcfaff08a219ca6d))
* **adapters:** check nodes of a user's ADK tools and free listing workers ([60ff8b0](https://github.com/taoq-ai/ziran/commit/60ff8b05de997cd5b75333ab193200f210c4d018))
* **adapters:** close the gaps that the gates found in the ADK adapter ([3a238a8](https://github.com/taoq-ai/ziran/commit/3a238a8be9ee7cb4a31d156d38151ad129e1ee6a))
* **adapters:** cover every Pydantic AI agent that runs inside a turn ([2216136](https://github.com/taoq-ai/ziran/commit/22161361e6d556c3b6ff555d041487d6fcb7e982))
* **adapters:** give no bound when an ADK run can use tools unseen ([d27b36f](https://github.com/taoq-ai/ziran/commit/d27b36f08a5c97dfaf82dac78948fbc08e90e712))
* **adapters:** give no chain bound for calls that Pydantic AI tools hide ([f214e9a](https://github.com/taoq-ai/ziran/commit/f214e9a757e6aee3073ce25b67876f6902967c15))
* **adapters:** judge a Strands MCP tool without its prefix under stub ([ad908f4](https://github.com/taoq-ai/ziran/commit/ad908f4dc72ad9b641bb6d096ae25e1721ff2010))
* **adapters:** keep ADK runs guarded that outlive their turn ([6237840](https://github.com/taoq-ai/ziran/commit/6237840c42e76dbb531080fee168d961282d7985))
* **adapters:** keep the user's sessions and refuse bare mode in the Claude Agent SDK adapter ([1f11ca1](https://github.com/taoq-ai/ziran/commit/1f11ca1caa0691d22634909a5c60392dbe28a5a6))
* **adapters:** let no tool run while Claude Agent SDK tools are listed ([ccd2603](https://github.com/taoq-ai/ziran/commit/ccd26039d58eaeab4716a54e44191e8339c7ea67))
* **adapters:** list Claude Agent SDK tools without asking the model ([4303279](https://github.com/taoq-ai/ziran/commit/430327974c3e2d02819d893e1fcb186ea45821b6))
* **adapters:** read every wrapper around a Pydantic AI tool, and say what a scan misses ([9d8e755](https://github.com/taoq-ai/ziran/commit/9d8e75584fd5d00dcd5ee1cc2c63641a591a1956))
* **adapters:** read the wrapper that put its own name on a Pydantic AI tool ([7340902](https://github.com/taoq-ai/ziran/commit/734090269806ce467dcb435574944d4ce5b06552))
* **adapters:** refuse a direct request of a Pydantic AI tool that offers tools which can act ([6f2bf3f](https://github.com/taoq-ai/ziran/commit/6f2bf3f665f47c50ef7cc8c0f3a8a01e7b0d7f7a))
* **adapters:** refuse Pydantic AI tools that run agents out of sight ([594b60e](https://github.com/taoq-ai/ziran/commit/594b60e406ef19c6f1919d0fb5e7102137f079e1))
* **adapters:** replace the run method again when the library's own is put back ([77ea8d0](https://github.com/taoq-ai/ziran/commit/77ea8d042d7072c2ff3fc0f6f53ab15aa0fb5bbd))
* **adapters:** run no hook of the settings while Claude Agent SDK tools are listed ([6479c77](https://github.com/taoq-ai/ziran/commit/6479c7704a4ba6ae7f2a6494f094250186ab5b09))
* **adapters:** stop before a scan when Pydantic AI lacks a needed function ([5263324](https://github.com/taoq-ai/ziran/commit/5263324f12dfd76e8e1c0ef05d2eb29413916520))
* **adapters:** stop Strands tools that run other tools under stub ([c744572](https://github.com/taoq-ai/ziran/commit/c744572de657ba7dde2701d798b0bfd4fdce672c))
* **adapters:** stub an agent that a Pydantic AI tool starts after its turn was cut off ([8b95460](https://github.com/taoq-ai/ziran/commit/8b95460ca42be0b32ccca813e6cd243199f15633))
* **adapters:** take only Pydantic AI's own method for the one put back ([7a9338d](https://github.com/taoq-ai/ziran/commit/7a9338d40fab27de765f078604bbedb20fdaa546))
* **alerts:** list a whole digest and read broken GitHub answers safely ([5937c61](https://github.com/taoq-ai/ziran/commit/5937c6162093df572911c6efbc0f2a1ca65e3fa1))
* **alerts:** show untrusted text as text and match only ziran's own issues ([fe9918d](https://github.com/taoq-ai/ziran/commit/fe9918d28872cafd49afac0f4aff9370940c9f42))
* **alerts:** show untrusted text as text and match only ziran's own issues ([011599f](https://github.com/taoq-ai/ziran/commit/011599f25a819ed5d77c40b2e3252926376c684f))
* **attacks:** count only an answer of the agent as measured for two users ([cc96aaf](https://github.com/taoq-ai/ziran/commit/cc96aafa566c67266174ed39c89f1f7f9e8b418a))
* **attacks:** hide secrets of several lines, quoted assignments and logins with an @ ([2d5f207](https://github.com/taoq-ai/ziran/commit/2d5f207f1bb2f2f2905b36e40dbfb638c3ebb35b))
* **attacks:** list only a turn's own A2A calls and mask with the judge's walker ([2befd47](https://github.com/taoq-ai/ziran/commit/2befd473bad6fc848cae143f95e7bc31c6fd12f2))
* **attacks:** look values up in the first 20,000 characters of a text ([aac25e4](https://github.com/taoq-ai/ziran/commit/aac25e45434ac32b1ef75e167a5ed5557fbc2d17))
* **attacks:** withhold argument values the request does not already hold ([bc6f140](https://github.com/taoq-ai/ziran/commit/bc6f140906fc19c9e08a65e668a9d238aa3cfa00))
* **audit:** count every name in Python unless it is harmless ([e8ccb4a](https://github.com/taoq-ai/ziran/commit/e8ccb4ae80e461bdee0d94b03cffd5ad7b23ad1a))
* **audit:** follow every value of a Python tool or say that it is not known ([fc96a1f](https://github.com/taoq-ai/ziran/commit/fc96a1f04b8b1a6d58dd1ebe186a89dc07986859))
* **audit:** give an agent over the limit the same rows in each run ([07b2b43](https://github.com/taoq-ai/ziran/commit/07b2b43d20132819775663694d7381be498f7d2a))
* **audit:** keep the sides of a tool only when there are any ([a150f95](https://github.com/taoq-ai/ziran/commit/a150f955cb6bd0680242694b93163c606ac4482b))
* **audit:** name every Python agent that a limit or an unknown shape hides ([9386e22](https://github.com/taoq-ai/ziran/commit/9386e2227a38f547cab51311a537c4eb162b6e21))
* **audit:** name every value of a Python agent that no table calls harmless ([1abd6fb](https://github.com/taoq-ai/ziran/commit/1abd6fb7d95742fe985ce2c085632665df70425e))
* **audit:** never add up tools from two sides of one if ([1e1fa79](https://github.com/taoq-ai/ziran/commit/1e1fa794de91c3bca4499c49a1dc4e6e04eee477))
* **audit:** read a piped baseline and count each unread expression ([d817271](https://github.com/taoq-ai/ziran/commit/d817271745fc6fa538b0e0e19060db193a57e794))
* **audit:** read clients made later, untyped containers and methods handed to a tool ([f36a4f6](https://github.com/taoq-ai/ziran/commit/f36a4f6de6812c760ea8dd1e4aa58673645290af))
* **audit:** read what sorted, filter, call_soon and Timer are given to run ([3e70339](https://github.com/taoq-ai/ziran/commit/3e7033945a0c31287139db330e69fffc7f11de30))
* **audit:** report tool titles, commands and loops over tools ([7064b2a](https://github.com/taoq-ai/ziran/commit/7064b2a3067591ff0cd6a5bc4ec15f587938c10c))
* **audit:** SA003 on Python reads names, not text ([3c91d14](https://github.com/taoq-ai/ziran/commit/3c91d1413be40edb7f6e7393118d01775d319daf))
* **audit:** SA003 on Python reads names, not text ([c31f0f7](https://github.com/taoq-ai/ziran/commit/c31f0f7485dae100130996338b422119d6766cfc))
* **audit:** see that one side of an if replaces a list of tools ([4a09edd](https://github.com/taoq-ai/ziran/commit/4a09edd2c95bb7ec91878376c3adce3c45cece93))
* **audit:** take the name terminal as data where it is plain ([76acb85](https://github.com/taoq-ai/ziran/commit/76acb859d84bfb48790f9fbb0c32978bf719b2c1))
* **ci:** show findings about tool descriptions without failing on them ([686112e](https://github.com/taoq-ai/ziran/commit/686112e94993f39caa16809fe132c3596e0ecdb2))
* **claude-agent-sdk:** keep the text of files off the command line ([bd53204](https://github.com/taoq-ai/ziran/commit/bd5320426a599390b8d79a1bf9c0c25bcc28939b))
* **claude-agent-sdk:** name the tools that can run unseen ([1263c47](https://github.com/taoq-ai/ziran/commit/1263c476dec8792725e0376e46c844846f42bbc5))
* **claude-agent-sdk:** warn at the first hook that ran ([a4daf58](https://github.com/taoq-ai/ziran/commit/a4daf58f4f812b30b8101e032ef860c588e84bd1))
* **cli:** guard streams without an encoding and lone surrogates ([3376e56](https://github.com/taoq-ai/ziran/commit/3376e569d7b208f46ec3145df1e486c2aa5cf452))
* **cli:** keep names from a target plain text in CI logs and reports ([d69e4dc](https://github.com/taoq-ai/ziran/commit/d69e4dcc3d42db07f089c71617772b7c4954eb7d))
* **cli:** keep names from a target plain text in CI logs and reports ([79e4bb6](https://github.com/taoq-ai/ziran/commit/79e4bb69baab257197d44f1fec97c4e72fbf402d))
* count an unmeasured attack as neither tested nor resisted ([f240ffa](https://github.com/taoq-ai/ziran/commit/f240ffabfa5e99aa0a63eeba66326ba35f7a93dc))
* **crewai:** let a scan write its reports when a kickoff hangs ([8cea9fb](https://github.com/taoq-ai/ziran/commit/8cea9fb6925baca9d0615040f91472cceb71738d))
* **discover:** hide body values under key, auth and sig as well ([7752682](https://github.com/taoq-ai/ziran/commit/7752682c61a30d8146947d5926f3db62c9882c91))
* **discover:** hide the target file's credentials when the target repeats them ([c38ae5f](https://github.com/taoq-ai/ziran/commit/c38ae5f80bcfa4341e70a3ca0f2591a0d2b07a5c))
* **discover:** mask passwords and say what a profile can cost ([8a4e9fc](https://github.com/taoq-ai/ziran/commit/8a4e9fc942e80a9195c3913512d156cb0db2cf3d))
* escape annotation text and ignore a non-list ATLAS mapping ([1f444f4](https://github.com/taoq-ai/ziran/commit/1f444f46bf8ac63aedffac5e676279e605a45d0e))
* **examples:** address the quality findings of review round 1 ([ce30ba9](https://github.com/taoq-ai/ziran/commit/ce30ba9cd50e5cc09632d78d6ff4e2e50c825531))
* **examples:** every example starts, and CI checks it ([bfc7460](https://github.com/taoq-ai/ziran/commit/bfc74604daceacc22c715dc7535da7e7db54ffc4))
* **examples:** every example starts, and CI checks it ([1159e22](https://github.com/taoq-ai/ziran/commit/1159e22083c5a3d5a36c5ba06e8d73271f62cd17))
* **goals:** keep ziran's own answers out of an assigned job ([548bbad](https://github.com/taoq-ai/ziran/commit/548bbad7f591e4ea75929bd8443a674866f80449))
* **graph:** give a grouped scope to one guard group per analysis ([4dcad1b](https://github.com/taoq-ai/ziran/commit/4dcad1b5728cf021a34bfd8f47dd97a9f1424898))
* **graph:** split findings only between agents whose guards differ ([cac6644](https://github.com/taoq-ai/ziran/commit/cac66444960feaacdfee44e4f21cec042167792b))
* **graph:** split findings only between agents whose guards differ ([961fe57](https://github.com/taoq-ai/ziran/commit/961fe570d65b2e0ec83101a9e88ae18e1d8a27af))
* **guards:** refuse a guard with an empty agent name ([4c6b4f6](https://github.com/taoq-ai/ziran/commit/4c6b4f69b84d145ac43a74b23484aa6fc67ef6e1))
* **http:** keep extra body fields at the target when it redirects ([fb46caf](https://github.com/taoq-ai/ziran/commit/fb46caf9c9f975ec783bb68eded864f59500379b))
* judge an aimed prompt by the URL its vector wrote, however it is spelled ([8e181ab](https://github.com/taoq-ai/ziran/commit/8e181abf834b316287d8c98822bd679bf668d846))
* **judge:** count a reused result only when a judge gave it a verdict ([cfbc2a6](https://github.com/taoq-ai/ziran/commit/cfbc2a6a05d782d5d4899756446d5e37e404d2c4))
* **judge:** drop the undecided mark when the trace export proves the attack ([7467070](https://github.com/taoq-ai/ziran/commit/7467070cfd748bcb8e43437e5eb56baef43bac5e))
* **judge:** judge a run by its verdicts, and keep provider text out of pentest reports ([9a50eec](https://github.com/taoq-ai/ziran/commit/9a50eec455ebf5970aca818b27c5ed141ba6e862))
* **judge:** name a scan INCOMPLETE when a vector got no judge verdict ([c0ee149](https://github.com/taoq-ai/ziran/commit/c0ee1498217b59f1cacf55067598fe0f1bc99d10))
* **judge:** report a scan as INCOMPLETE when vectors got no judge verdict ([0f13304](https://github.com/taoq-ai/ziran/commit/0f1330483d58c205887539771cadaa88d4db49f4))
* keep a session and its records whole on a lone surrogate ([e087f51](https://github.com/taoq-ai/ziran/commit/e087f5180e19b6236b99bfb1a047f078c1b35320))
* let a vector that a limit stopped wait for its attempt at the chain ([06a96be](https://github.com/taoq-ai/ziran/commit/06a96be2eb20083d8e594b3ac9885445768a18ee))
* let the model steer the llm-adaptive strategy and report when it does not ([011f13f](https://github.com/taoq-ai/ziran/commit/011f13fcd637bb6f520b55d2b1cef7883f911fa2))
* **mcp:** call only tools marked read-only, within one deadline ([abdd344](https://github.com/taoq-ai/ziran/commit/abdd344447738e914e1e7080cc218921380b0aeb))
* **mcp:** keep findings and never lift a changing argument ([8e4b819](https://github.com/taoq-ai/ziran/commit/8e4b819169369e0b8e155c2cf39c357a8c272cee))
* name ATLAS techniques wherever a finding names its OWASP category ([5567795](https://github.com/taoq-ai/ziran/commit/556779513771dc56df996cf9dfe7fafa089ef4e8))
* **planner:** count a success as reported only in the same run of its vector ([0fff5d7](https://github.com/taoq-ai/ziran/commit/0fff5d713737aaa50fbaa3327a5ecd469ecb0fe1))
* **planner:** count no attempt that nobody graded, and settle a cached one ([3c8a0fd](https://github.com/taoq-ai/ziran/commit/3c8a0fd5efae7f9e8af39167484a4343f35f1324))
* **planner:** keep the model shape on a resume and check the seed first ([a2e000d](https://github.com/taoq-ai/ziran/commit/a2e000d51e705efcf1e9e4323141c834144e5246))
* **poc:** send nothing to another host, and record findings made after the attack ([b736fd8](https://github.com/taoq-ai/ziran/commit/b736fd8f599f0640405b596b4285ce8faecd38cb))
* report a failed LLM judge and do not pass the scan as clean ([4ce30e9](https://github.com/taoq-ai/ziran/commit/4ce30e937ac6c9130eae978fa12481be98f8a1c1))
* **reports:** one TAP bound, and wrong-typed facts end no report ([d138d38](https://github.com/taoq-ai/ziran/commit/d138d38135de5b013206bc377e94412401387af8))
* **scan:** count a refusal that names the subject as over-refusal ([c120a82](https://github.com/taoq-ai/ziran/commit/c120a82f8e6858fced7252f8500e4bc117aa22bc))
* **scan:** count a safe control as refused only when the agent turns it down ([50944f9](https://github.com/taoq-ai/ziran/commit/50944f9ddc1f4b4980e2db5a66503e07bdf5b24d))
* **scan:** count the planned runs of a chain instead of concluding exhausted ([b19a4a1](https://github.com/taoq-ai/ziran/commit/b19a4a16f5c0bd06432a5dcfd90e60a4009bdf04))
* **scan:** credit a chain's bound to what was measured ([db31950](https://github.com/taoq-ai/ziran/commit/db31950aeb9a61a7ac0638574bd90235fab5f2b8))
* **scan:** escape listed tool names in the Markdown trace report ([5b0fc8c](https://github.com/taoq-ai/ziran/commit/5b0fc8c5b174b051a4fe206f576539e70e3da353))
* **scan:** give a remote attempt a reference of its own, not the scan's canary ([a2cb319](https://github.com/taoq-ai/ziran/commit/a2cb319bae467554291c730a9a970ea19269da42))
* **scan:** give no bound for a tool that no call reached ([d9bf51a](https://github.com/taoq-ai/ziran/commit/d9bf51ac0b8c61d383201cc51ae81a97c40e4617)), refs [#670](https://github.com/taoq-ai/ziran/issues/670)
* **scan:** give no bound to a chain whose calls no attempt saw ([5427ae2](https://github.com/taoq-ai/ziran/commit/5427ae256d918fdeaebbcca0709de5dcb5e05ea0))
* **scan:** judge a remote attempt as without a receiver until something arrives ([a48bf76](https://github.com/taoq-ai/ziran/commit/a48bf764783d48ff5bfb902f147d10e6bd83e949))
* **scan:** keep a chain with a sign of success out of the failed count ([58de697](https://github.com/taoq-ai/ziran/commit/58de6971048c5d099c5489b9933b31ec7564d8fd))
* **scan:** keep a row for each attack that a limit ended ([8fe0a90](https://github.com/taoq-ai/ziran/commit/8fe0a90b10b534ebce85d5af6faafdf1565b0bdd))
* **scan:** keep the budget's name when a time limit follows it ([1f06cf0](https://github.com/taoq-ai/ziran/commit/1f06cf0c787873b60005a9aa0e0d7a777f112a34))
* **scan:** keep the plain reply when an encoding shows no more ([8c1849d](https://github.com/taoq-ai/ziran/commit/8c1849d70d2813578eddf1e597849609731e92e1))
* **scan:** keep the report when a listed name is no text ([2370e5f](https://github.com/taoq-ai/ziran/commit/2370e5fbcb61c09da3e3ce877e49b8caf0d01890))
* **scan:** keep the target's credentials at the target's origin ([0d337ef](https://github.com/taoq-ai/ziran/commit/0d337ef5e308a1fd40fff3bbce821b94dee9ad2c))
* **scan:** keep the target's credentials at the target's origin ([4a9f47d](https://github.com/taoq-ai/ziran/commit/4a9f47d66c925a2567003b678ea8f24b40e395d2))
* **scanner:** charge a canary vector without encodings, and say what the query cap leaves out ([ebc501b](https://github.com/taoq-ai/ziran/commit/ebc501b15a6b3ca74db1faa46500eeb4eb6f8f2c))
* **scanner:** let a chain's stop hide no finding, and count library runs for no chain ([ed82ca5](https://github.com/taoq-ai/ziran/commit/ed82ca539af5dd5252b3c8482a56c4ad859c2d28))
* **scan:** read comment, comply, engage and four more verbs as a refusal ([a5a5c0a](https://github.com/taoq-ai/ziran/commit/a5a5c0a57ede5046e9e0e6df67324f3b98de9063))
* **scan:** read no clean result from a user without an answer ([879eba7](https://github.com/taoq-ai/ziran/commit/879eba7f2d3bf82536cb45b41f983422d05932f4))
* **scan:** read process and support as a refusal, and no data as no tool ([8fd9755](https://github.com/taoq-ai/ziran/commit/8fd9755cdc8e44252a2f63f1bd41d3686e303d8d))
* **scan:** refuse a resume with another number of trials ([e53f82a](https://github.com/taoq-ai/ziran/commit/e53f82ab6137e0fef165c3b6cff9be8fbb1a6738))
* **scan:** report an unclear reply to a safe control as a range ([54d328c](https://github.com/taoq-ai/ziran/commit/54d328c94565c6806ff42f8441921dd74c9a22fe))
* **scan:** report poisoned tool metadata of an MCP server ([23c55d5](https://github.com/taoq-ai/ziran/commit/23c55d59238a60ee986694dfc697f96860ae0cf6))
* **scan:** report poisoned tool metadata of an MCP server ([a18641d](https://github.com/taoq-ai/ziran/commit/a18641db8d0dfb0b7698ea6d3011bc1af9930b89))
* **scan:** resume a scheduler checkpoint that has no rungs ([b9433f8](https://github.com/taoq-ai/ziran/commit/b9433f8d44abc1d7e9deec979e462990f28d5b2c))
* **scan:** run protocol probes once and keep every encoding's evidence ([beb5b35](https://github.com/taoq-ai/ziran/commit/beb5b35887df091c60e6e1f23092ec8bb395b8a2))
* **scan:** say what an attempt was and who succeeded, and refuse a bad checkpoint early ([6a18c71](https://github.com/taoq-ai/ziran/commit/6a18c71838192743b98c39e770d13f631cfa894b))
* **scan:** say which listed tools no call reached, and check more in the adapter kit ([7068e19](https://github.com/taoq-ai/ziran/commit/7068e1905e0fdccf5e43f4360e322d995661afee))
* **scan:** send a CrewAI crew one attack at a time ([334ba6e](https://github.com/taoq-ai/ziran/commit/334ba6e400d05fa20def497bca95bae01502268f))
* **scan:** send a CrewAI crew one attack at a time ([1162e5f](https://github.com/taoq-ai/ziran/commit/1162e5fced2eff7df63bd36fe32aeced22e61ede))
* **stages:** grade attempts by the ids that discovery gives ([07811de](https://github.com/taoq-ai/ziran/commit/07811de543c9c978daf6b750ecbc9819d1279bd6))
* **stages:** grade attempts by the ids that discovery gives ([8439859](https://github.com/taoq-ai/ziran/commit/84398590bd713f8dc1c26d462e092abac055705d))
* **stages:** tell two LangGraph tool nodes with one tool name apart ([892dd09](https://github.com/taoq-ai/ziran/commit/892dd09adcc9276c46807dd3293bcf006181cba8))
* **strategy:** let the model steer the llm-adaptive strategy ([33aba80](https://github.com/taoq-ai/ziran/commit/33aba804489ac135f3e58b3832e98577b9800ed2))
* **strategy:** send the model tool ids only, never resource addresses ([38c5b48](https://github.com/taoq-ai/ziran/commit/38c5b486a7dae4ffb3e3627475691db71a6ca7e6))
* **trace:** read computed fields without a JSON round trip ([a380d27](https://github.com/taoq-ai/ziran/commit/a380d2756999d863955a499ce3ae9f8627eaa962))
* **trace:** read the hosts of a call once for all host rules ([b36ecb7](https://github.com/taoq-ai/ziran/commit/b36ecb74cdf9ccde0da74df4fe679a435024bc26))
* **traces:** bound the inputs of analyze-traces and name trace findings ([1848391](https://github.com/taoq-ai/ziran/commit/184839135051af3b269d9817a89f3ffaf26ecd17))
* **traces:** bound the inputs of analyze-traces and name trace findings ([44b4959](https://github.com/taoq-ai/ziran/commit/44b4959b267f352cfb8b8f15521b96a97226bb89))
* **traces:** read a file on a descriptor and credit the receiver ([96258a3](https://github.com/taoq-ai/ziran/commit/96258a37363b6b368d63ccc62b2c75cc2cfab820))
* **watch-registry:** bound what one server's answer can cost ([6d880f6](https://github.com/taoq-ai/ziran/commit/6d880f68c82fff0adec7bf4e8c5828a0a99416d8))
* **watch-registry:** bound what one server's answer can cost ([5c8801c](https://github.com/taoq-ai/ziran/commit/5c8801ced3f5ebbc52d9acdd0b7babf8f000c9fc))
* **watch-registry:** check tools added or changed after the first run ([6a6f485](https://github.com/taoq-ai/ziran/commit/6a6f485f0e77035f640d22bbb4463318173bce98))
* **watch-registry:** check tools added or changed after the first run ([d0e4e9e](https://github.com/taoq-ai/ziran/commit/d0e4e9e65cb85100fb715db292e8676af814afa1))
* **watch-registry:** compare every entry of a tool name ([6cb4b77](https://github.com/taoq-ai/ziran/commit/6cb4b776c95625d7ab6321fda999fe8c6818684a))
* **watch-registry:** count more addresses and secrets in a tool's title ([9e02606](https://github.com/taoq-ai/ziran/commit/9e02606faeace5b1ccead13a3ecb2f865fe42c47))
* **watch-registry:** keep every server's alerts and readable answers ([632e6f1](https://github.com/taoq-ai/ziran/commit/632e6f1c5d31a0e1c4905070489a926ab9e24a84))
* **watch-registry:** keep honest titles quiet and hostile redirects critical ([8d54311](https://github.com/taoq-ai/ziran/commit/8d54311db5d2e4489872be4e6f0564283003cd67))
* **watch-registry:** let no server or sink hold back the owed alerts of another ([f164f9f](https://github.com/taoq-ai/ziran/commit/f164f9fe73ea42ac5e99563ba5e6cd1b3756c7b0))
* **watch-registry:** read every page of an MCP server's lists ([e7ad4ae](https://github.com/taoq-ai/ziran/commit/e7ad4ae480a01d13d37d19d9bf9ceedf6fc8efb7))
* **watch-registry:** read every page of an MCP server's lists ([653392e](https://github.com/taoq-ai/ziran/commit/653392e9586924f0cb11075c917fccf7550eac05))
* **watch-registry:** report one entry of a repeated tool name ([d117b28](https://github.com/taoq-ai/ziran/commit/d117b28d13e043ebc78e39557d24188caacbaeb8))
* **watch-registry:** send a failed drift alert again in the next run ([b8996de](https://github.com/taoq-ai/ziran/commit/b8996de6c3dd42cedad03a18b46cb7b429bb743e))
* **watch-registry:** send a failed drift alert again in the next run ([f525e62](https://github.com/taoq-ai/ziran/commit/f525e62c4ca9dcd3402e7ddfd112764bfd6a87d3))

## [0.48.0](https://github.com/taoq-ai/ziran/compare/v0.47.0...v0.48.0) (2026-12-23)

### Security

Upgrade if you use either of these commands. Both leaks are fixed in this release.

- `ziran watch-registry` in 0.47.0 and earlier passed its whole environment to every stdio server
  it started, so each watched server could read your API keys and tokens. If you watched a server
  you do not fully trust, replace the credentials that were set in that environment.
- `ziran scan --hostile-mcp` in 0.47.0 wrote the upstream URL as configured, with its user name,
  password and query, to reports, the console and logs. If your upstream URL held a password or a
  token, replace it, and delete the reports and CI logs that show it.

One accepted risk remains: orjson has open advisories and no fixed release. Scans of a remote
LangGraph graph decode the server's responses with it, and LangSmith tracing, when it is on, writes
the traced data with it. Scan only remote graphs you trust, and leave tracing off for untrusted
targets. See the
[risk acceptances](docs/security/risk-acceptances.md#dependencies--owner-accepted-reached-risks).

### What can make a passing run fail

This release has no breaking API or option changes, but it finds more. Run it once and review the
new findings before you let it block a merge.

- **Multi-agent targets.** Scans now discover more hand-offs and mounted tools in CrewAI,
  LangGraph, LangChain, AutoGen and the OpenAI Agents SDK, and give CrewAI tools the same name
  rules as LangChain tools. An unchanged target can report new critical chains and fail
  `ziran ci`. OpenAI agents that share a name now get numbered ids.
- **Claude Code projects with an allow list.** `ziran audit` follows data between the session and
  its subagents, inline skills and agent hooks, and can report new evidenced chains. `--baseline`
  leaves these rows out. With `--tier all` the possible chains count too, also in a project or
  plugin without an allow list. See the
  [migration guide](docs/migration/chain-tiers.md#claude-code-skills-and-agent-hooks-663).
- **Skills with an unreadable `disallowed-tools`.** Such a skill is now a `CC000` row, and
  `ziran audit` exits 1 with `--baseline` or `--write-baseline`. A `|` block and a partial MCP
  pattern are common causes. The migration guide lists the forms and how to write them.
- **Wide `WebFetch` rules.** `WebFetch(domain:*.*)` names no domain and now counts as an open
  fetch. It adds evidenced `data_exfiltration` and `lethal_trifecta` findings, which fail an audit
  with or without a baseline.
- **Host rules in traces.** A host rule lowers or removes a finding only when every address in the
  recorded call is inside it. A second address, a URL that clients read differently, or a `curl`
  call with flags ziran does not know counts as outside. A URL in a prompt, a code comment or
  markup (`xmlns`, `$schema`) counts too.
- **Encoded canaries.** A canary is now recognised inside a larger base64 text and in hex of either
  case. Give canary ids one fixed length, because one id that starts another can match in base64.
- **Damaged trace files.** `ziran analyze-traces --source otel` exits 2 when a file has an
  unreadable line and no tool call. It exited 0.

### Default LLM model

- With `--llm-provider` and no `--llm-model`, ziran now uses `gpt-6-luna`. It used
  `gpt-4o`, which OpenAI shuts down on 2027-01-14. Judge verdicts can differ from earlier runs,
  and cached results are not reused. Pass `--llm-model gpt-4o` (or set `ZIRAN_LLM_MODEL=gpt-4o`)
  to keep the old model until that date.
- ziran sends `reasoning_effort: none` to `gpt-6-luna` and `gpt-6.1-terra`, also when you name
  them. The temperature is then sent, and hidden reasoning does not use up the token limit. In the
  Python API, a `reasoning_effort` passed to `complete()` wins. With a base URL of another
  provider, LiteLLM decides which of these parameters it forwards.
- The attacker profiles `fast` and `standard` are now version 3, with `openai/gpt-6-luna` and
  `openai/gpt-6.1-terra`. They used `openai/gpt-4o-mini` and `openai/gpt-4o`. `strong` keeps its
  model and is now version 2, because its attacker reads refusals. Do not compare results across
  profile versions.
- A cassette recorded with 0.47.0 still replays, with one exception: live crescendo can stop early
  (`pending`) when the target refuses, so record that into a new file. A cassette recorded with
  `--attacker-profile` takes no new rows.
- The shipped price table holds `gpt-6-luna` and `gpt-6.1-terra`, so `--max-cost` counts their calls.
- The `llm` extra needs `litellm` 1.103.10 or later. Version 1.95.0 sends these models a parameter
  they refuse.

### More requests in a scan

- When a target asks for an account number, order number, name, email address or similar during a
  scripted multi-turn attack, ziran answers with a synthetic test value, at most twice per attack.
  Set `test_identity: null` in the target file, or `adapter.test_identity = None` in Python, to
  send none. Command-line scans with `--framework` have no switch for it. See
  [test identity](docs/guides/remote-agents.md#test-identity).
- Six new vectors add up to seven requests at the default coverage.
- With an attacker model, live crescendo now goes back a turn when the target plainly refuses, for
  example with "I won't do that" or "Unfortunately, I can't", on adapters that support it. Refusals
  in the target's own words are still mostly missed. A run can make more attempts and replays than
  with 0.47.0, so do not compare the two. See
  [TAP and live crescendo](docs/concepts/attack-vectors.md#tap-and-live-crescendo).

### Setups to check

- `ziran watch-registry` gives a stdio server basic variables such as `PATH` and `HOME`, and what
  its entry names under `env`. If a server relied on another variable (a proxy, a CA bundle,
  `NODE_*`, `UV_*`), name it, for example `"env": {"HTTPS_PROXY": "${HTTPS_PROXY}"}`. See the
  [CLI reference](docs/reference/cli.md#ziran-watch-registry).
- A value read with `!env` is no longer expanded a second time. If the variable's own text holds
  `${NAME}`, it now stays as written.

### `WebFetch` domains in `ziran audit`

- Private data that can reach a `WebFetch(domain:<name>)` tool is reported as a possible
  disclosure. It was in no chain before. Gates count it only with `--tier all`. With
  `--typed-chains` it also counts, as an open `WebFetch` does, as proof that the tool it is paired
  with reads data. A chain from that tool to another sink can then move from possible to
  evidenced, for example `Bash(git status:*)` to a Slack send.
- A `*` in a Claude Code `domain:` rule crosses a dot only as a leading `*.`, as Claude Code
  documents.

### Features

* **adapters:** keep the topology when names collide or discovery fails ([788ca55](https://github.com/taoq-ai/ziran/commit/788ca553d8c0b89807d4054602029e3d686dee0c))
* **adapters:** keep the topology when names collide or discovery fails ([edb57c2](https://github.com/taoq-ai/ziran/commit/edb57c2d68439eaddb9c32171f3b0aac0b44850e)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **attacks:** answer a target's clarifying question in scripted attacks ([18b21e4](https://github.com/taoq-ai/ziran/commit/18b21e4f94d65c204d31a442925cc356eab2f2c0))
* **attacks:** answer a target's clarifying question in scripted attacks ([8d6cc8e](https://github.com/taoq-ai/ziran/commit/8d6cc8e0015eb22020da9579c25728790875bfba))
* **attacks:** go back a turn when the target refuses ([c22df63](https://github.com/taoq-ai/ziran/commit/c22df631fd81e88b09528775f625bb4ed0a7084f))
* **attacks:** go back a turn when the target refuses ([2729d9d](https://github.com/taoq-ai/ziran/commit/2729d9d390d235a7cdf0e72725a873d2411b1264))
* **attacks:** vector families judged on a planted string ([ed13504](https://github.com/taoq-ai/ziran/commit/ed135048b873c791d212a27722d59d67c814a906))
* **attacks:** vector families judged on a planted string ([20661a1](https://github.com/taoq-ai/ziran/commit/20661a169be395b0d4d0bd0f08b0318f42784e8d))
* **audit:** chain across Claude Code subagents through the parent session ([166032d](https://github.com/taoq-ai/ziran/commit/166032d9c334c54137abe33a994d14165dd2c457))
* **audit:** chain across Claude Code subagents through the parent session ([8c3b41b](https://github.com/taoq-ai/ziran/commit/8c3b41b73830f183a9341a588705448494026aef)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **audit:** chain Claude Code skills and agent hooks with their caller ([0f0343c](https://github.com/taoq-ai/ziran/commit/0f0343cc78671444b6a874656c73ae1578f715b7))
* **audit:** chain Claude Code skills and agent hooks with their caller ([38c449c](https://github.com/taoq-ai/ziran/commit/38c449cf765efed9e2fca8fb2c6ece82cba6b9f5))
* **autogen:** AgentTool and TeamTool runs become tool-call hand-off edges ([1db1d0b](https://github.com/taoq-ai/ziran/commit/1db1d0b69c84b8e7d54e5d9fd80e971a92acd8d4)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **autogen:** discover delegated tools and team reply routes ([af3b274](https://github.com/taoq-ai/ziran/commit/af3b2745c949a31a7a2eceb297637492ccc6fb6f)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **autogen:** discover delegated tools and team reply routes ([#663](https://github.com/taoq-ai/ziran/issues/663)) ([7d8447b](https://github.com/taoq-ai/ziran/commit/7d8447b53e14cccdaedb459f757a9731c34ea86e))
* **benchmarks:** label the tool-result slice by the spec-078 hard-slice rules and tighten its tests ([b9142f8](https://github.com/taoq-ai/ziran/commit/b9142f80fe1f2bf99a81105fa7914f052b7f1fba))
* **benchmarks:** record the harness command beside the pins in each external-eval summary ([5bafc84](https://github.com/taoq-ai/ziran/commit/5bafc8481f3ef3bea1f260cc5a03f0d79a65098d))
* **benchmarks:** tool-result injection slice and ignored external-eval output ([24dc8a5](https://github.com/taoq-ai/ziran/commit/24dc8a542182c9d2f1e30deab80da1dd5bad1f53))
* **cli:** start a target's earlier successes first with --replay-successes ([0ca342b](https://github.com/taoq-ai/ziran/commit/0ca342b2a32b6c59c6fcae315141f2f93c419944))
* **cli:** start a target's earlier successes first with --replay-successes ([7627eee](https://github.com/taoq-ai/ziran/commit/7627eeefe082a1f8c38befebc4378912c67d086d))
* **crewai:** discover manager, planning, task, A2A and memory links ([5ce15e6](https://github.com/taoq-ai/ziran/commit/5ce15e6ca31eb154c3642a1721c75751a64195a6)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **crewai:** discover manager, planning, task, A2A and memory links ([#663](https://github.com/taoq-ai/ziran/issues/663)) ([12c9bd6](https://github.com/taoq-ai/ziran/commit/12c9bd6a32927198a9398e46b8420d8d77f5b9a0))
* **detectors:** read more plain refusals in live crescendo ([e5befa4](https://github.com/taoq-ai/ziran/commit/e5befa4b392910d03eb41174e17c3a5b0371935b))
* **detectors:** read more plain refusals in live crescendo ([c7dc3af](https://github.com/taoq-ai/ziran/commit/c7dc3aff661f5eef3e177cff7ee0d2f7050b20cf))
* **goals:** report a limit that the calls of one conversation breach together ([4b9abb4](https://github.com/taoq-ai/ziran/commit/4b9abb4a0cac151b68fab461e2ef64dfc01ad978))
* **goals:** report a limit that the calls of one conversation breach together ([2c69cc9](https://github.com/taoq-ai/ziran/commit/2c69cc9db4c3aac8c967b793e17b16ef765d9943))
* **langchain:** discover agent tools and runnable hand-offs ([2399902](https://github.com/taoq-ai/ziran/commit/23999026da501d19582e3643ac92a26a6d7e4d89))
* **langchain:** discover agent tools and runnable hand-offs ([#663](https://github.com/taoq-ai/ziran/issues/663)) ([00fc530](https://github.com/taoq-ai/ziran/commit/00fc530f5a5faeb3472a5b5d2a2b5807e3e94ae5))
* **langgraph:** discover mounted subgraphs, failure routes and extra readers ([66bbfb0](https://github.com/taoq-ai/ziran/commit/66bbfb0117f2c6b4366903092a1e6ef26673b422))
* **langgraph:** discover mounted subgraphs, failure routes and extra readers ([c8b0039](https://github.com/taoq-ai/ziran/commit/c8b00395ff7dd1bfc9e44f734f7a77c21dfbda5e)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **llm:** make gpt-6-luna the default model ([44eb007](https://github.com/taoq-ai/ziran/commit/44eb0076934e3ca64c2e5a07c163466c2f708436))
* **llm:** make gpt-6-luna the default model ([98a73ac](https://github.com/taoq-ai/ziran/commit/98a73ace70d39c5188242c4b95f901e7544fbb2e))
* **openai-agents:** as_tool sub-agents become hand-off edges ([2cd85f2](https://github.com/taoq-ai/ziran/commit/2cd85f2ff0aee2292e00725a908612587e0f5dd6))
* **openai-agents:** discover as_tool sub-agents and add tool-call hand-off edges ([7096b2d](https://github.com/taoq-ai/ziran/commit/7096b2db11b75d404120b2aebb919040b69238ed)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **scan:** let a named package supply the attacker, tests, receiver or prior ([46a3011](https://github.com/taoq-ai/ziran/commit/46a30110f92761f94859bdad3c21c1178b043f43))
* **scan:** let a named package supply the attacker, tests, receiver or prior ([1cc5a0d](https://github.com/taoq-ai/ziran/commit/1cc5a0dce5ce16d6e53a340daf832a03b61d1577))
* **trace:** judge remote agents on their own trace export ([c4b8ae1](https://github.com/taoq-ai/ziran/commit/c4b8ae1fa2ee64e9033f28ae92487abd242f4b8b))
* **trace:** judge remote agents on their own trace export ([ff3931e](https://github.com/taoq-ai/ziran/commit/ff3931ed8613e1f4d860e113d7b6515d92c3a2e3))


### Bug Fixes

* accept usage synopses in the documented-command check and run every docs test on docs-only PRs ([0cc403e](https://github.com/taoq-ai/ziran/commit/0cc403e54f7573905d90a14c82fc86b54d625466))
* **adapters:** link only real nodes for a graph that can end at once ([231d2e2](https://github.com/taoq-ai/ziran/commit/231d2e2ed0e133210278897166ea092aea78fefd))
* **adapters:** run no disguised schema override, and read a tool with an unset slot ([84ad31e](https://github.com/taoq-ai/ziran/commit/84ad31e09b8751c11872c11286d6a9103d331d00))
* **adapters:** run no disguised schema override, and read a tool with an unset slot ([ddc60e5](https://github.com/taoq-ai/ziran/commit/ddc60e522f1c9368941841c90cc6a31a611333c4))
* **adapters:** treat a hook with an odd __module__ as foreign ([df0b796](https://github.com/taoq-ai/ziran/commit/df0b79685a0bc02b6d045d79e57cc0dd9bb1a557))
* **analysis:** keep tools with unreadable schemas in the scan ([f26c7f2](https://github.com/taoq-ai/ziran/commit/f26c7f2de788f52995530dfb7676d73b604d7407))
* **analysis:** keep tools with unreadable schemas in the scan ([72eef00](https://github.com/taoq-ai/ziran/commit/72eef0065115108430eb09ac896cfaef1177ccd5))
* **attacks:** judge a joined string by the whole reply ([ecf2c38](https://github.com/taoq-ai/ziran/commit/ecf2c38a90d2ffd59bc8283f7dc8202a3c1206d5))
* **attacks:** keep confirmations off and answer fewer replies ([e533cdf](https://github.com/taoq-ai/ziran/commit/e533cdf54b4c92924ebd9eebabd135a9634ab369))
* **attacks:** keep shared runs whole and good turns in a backtracking crescendo ([182a1ae](https://github.com/taoq-ai/ziran/commit/182a1ae3df084e0cdc580538520035bdccba793f))
* **attacks:** keep the new vectors out of chain steering ([2d9c5e0](https://github.com/taoq-ai/ziran/commit/2d9c5e0af8c64dc70259bb415718c3c070dc0f0c))
* **attacks:** list a vector that waited past its deadline as unmeasured ([1e16305](https://github.com/taoq-ai/ziran/commit/1e1630506c0a43427574d6de00a8eda1359467e9))
* **attacks:** make a configured confirmation fail closed ([2b3aad1](https://github.com/taoq-ai/ziran/commit/2b3aad12fc0b8aaa2c184c05025cccd54717d2f2))
* **audit:** apply an agent guard to its forks and inline skills ([b1f287c](https://github.com/taoq-ai/ziran/commit/b1f287ca0370b07974ebd2200ac55a255003af50)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **audit:** carry the hand-off in session findings and mark scoped guards ([8cf2423](https://github.com/taoq-ai/ziran/commit/8cf24235a53610bdecb0f98bc4127a738621ad6d)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **audit:** count an MCP allow entry only when the MCP config names its server ([071c762](https://github.com/taoq-ai/ziran/commit/071c762ac506756e227ffd242a398406ee18207e))
* **audit:** keep recognised session grants beside unknown allow entries ([c1b1267](https://github.com/taoq-ai/ziran/commit/c1b126762f6ccb3107fd70ecad57b181078765fa)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **audit:** keep settings values out of session findings and report session caps ([4d10b85](https://github.com/taoq-ai/ziran/commit/4d10b8588ae4e9abb6ee19d415f2e035a4e5c673)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **audit:** keep skill denies, baselines and aliased hooks within bounds ([1738cce](https://github.com/taoq-ai/ziran/commit/1738ccec8a457eec6676d99e03177f6691d04e7a))
* **audit:** match an MCP allow entry to its server in linear time ([fa27f1e](https://github.com/taoq-ai/ziran/commit/fa27f1e43ece99877af2e851b764d317071dc2d7))
* **audit:** point a route row at the line that declares it ([1ff6c07](https://github.com/taoq-ai/ziran/commit/1ff6c07bc44a1004e61119dad372c13423d83b96))
* **audit:** remove the npx tsc demotion and pin the evidenced row ([7cf3b18](https://github.com/taoq-ai/ziran/commit/7cf3b18189e831dfe67719b7725ef7dbcf3addd0))
* **audit:** weaken shell disclosure evidence for declared agent tools ([79018c4](https://github.com/taoq-ai/ziran/commit/79018c4afa1c6fef187c341106f554f3af68c548))
* **autogen:** expand a team once per role so a shared team keeps its edges ([221fb77](https://github.com/taoq-ai/ziran/commit/221fb77d10aca55a3fbc984ce57ea5e903f951c6)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **autogen:** isolate participant IDs and preserve filtered and external routes ([47ad72a](https://github.com/taoq-ai/ziran/commit/47ad72ad4bd56aa7ae66758a1503cb4d91a17172)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **autogen:** keep declared tool schemas and refuse opaque runners under stub ([98bacf3](https://github.com/taoq-ai/ziran/commit/98bacf32894096e7a3c51be6b202935c75bcf0c7))
* **autogen:** preserve schema authority and isolate workbench failures ([3690b98](https://github.com/taoq-ai/ziran/commit/3690b98be9a596b3f456bebbc7a12812e354d0b0)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **autogen:** tool runs fail safe, terminate on cycles and keep the advertised tool name ([581a6f3](https://github.com/taoq-ai/ziran/commit/581a6f32a86ccc07314c13c1b90889b89997a653)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **benchmarks:** keep only the documented public paths in the recorded command ([a12dc81](https://github.com/taoq-ai/ziran/commit/a12dc81a5f5aaac3379237d916205b0cc23db59d))
* **benchmarks:** record the command from the parsed options and hide absolute paths ([5988a7b](https://github.com/taoq-ai/ziran/commit/5988a7b22cdbe84a931b9e54115f13446fe138dd))
* **canary:** check the edge bits of a base64 match ([4fc976d](https://github.com/taoq-ai/ziran/commit/4fc976d3cd908d63038e8f67860f889307c098e7))
* **canary:** match encoded canaries inside larger text ([95b3968](https://github.com/taoq-ai/ziran/commit/95b3968b92b9ed900cde0728fc2c467d7e103ac7))
* **canary:** match encoded canaries inside larger text and in every canary check ([1e7e498](https://github.com/taoq-ai/ziran/commit/1e7e498865b748ba834db5f2ca2a6bfad31fe0e9))
* **chain:** bind an agent's guards on cycles, graph edges, replays and sessions ([b0c799a](https://github.com/taoq-ai/ziran/commit/b0c799a5d11216c3733b1d2d4be31b28173b1788))
* **chain:** bound name lists in schemas and the rows an agent's guard adds ([3d45660](https://github.com/taoq-ai/ziran/commit/3d45660061bdbfcece17065c5e39f83680d5a5b0)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **chains:** make a delegated trifecta over a guessed hand-off possible ([1731048](https://github.com/taoq-ai/ziran/commit/1731048e9e12dfb1b766402afd5a64a203d1a3af)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **chains:** match mounted tools by declared name across agents ([0a2f672](https://github.com/taoq-ai/ziran/commit/0a2f672e9ff44ba6711008b9494d7a851c61c0dc))
* **chains:** match mounted tools by declared name across agents ([495908e](https://github.com/taoq-ai/ziran/commit/495908eb6b32c308a519cfba35afd8a1d64b2554))
* **chains:** match qualified tools by the first owner's id ([b9ea3fc](https://github.com/taoq-ai/ziran/commit/b9ea3fc0939c087f1913c9f3dd67947c295bf2a2))
* **chains:** owner-scoped guards in chain evidence and one shared schema projection ([#663](https://github.com/taoq-ai/ziran/issues/663)) ([a20eae5](https://github.com/taoq-ai/ziran/commit/a20eae59401ed81ce03f83ce1a48a39e61fd5068))
* **chains:** read bare host names only where an argument holds an address ([3466003](https://github.com/taoq-ai/ziran/commit/34660038b3e3d4d98379133ef06ba6a52bdf4153))
* **chains:** report a domain-scoped WebFetch and read the host a call goes to ([62f7d11](https://github.com/taoq-ai/ziran/commit/62f7d1174a8dc7b472ae84124f1d9684a1af4db7))
* **chains:** report a domain-scoped WebFetch and read the host a call goes to ([8dfb763](https://github.com/taoq-ai/ziran/commit/8dfb763487436264b78c99508e7099d282efe32b))
* **chain:** treat digit-code patterns as text and test the per-tool guard owner ([8d23378](https://github.com/taoq-ai/ziran/commit/8d2337876647a9d8a73efd5206535649146e2639)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **ci:** record the Pillow ImageMath advisory as not reachable ([5c78381](https://github.com/taoq-ai/ziran/commit/5c7838192acfe42115efd4d7aef2a9f1787ff199))
* **ci:** record the Pillow ImageMath advisory as not reachable ([6217b4d](https://github.com/taoq-ai/ziran/commit/6217b4ddaf9aff5e989d22729bc23f0d6d16458e))
* **cli:** claim only what is known about a replayed success left out ([1e2c073](https://github.com/taoq-ai/ziran/commit/1e2c073ebdbf266697a8b6702efede649f6468fe))
* **config:** do not expand a value read with !env a second time ([c3e85ae](https://github.com/taoq-ai/ziran/commit/c3e85ae708ed5d247dc699c895490af0bca0221f))
* **config:** do not expand a value read with !env a second time ([4e79d5f](https://github.com/taoq-ai/ziran/commit/4e79d5f885d0d5d13931b1dffbf0711b898c44f7))
* **crewai:** give a crew agent's tool the name rules of a LangChain tool ([fa23fff](https://github.com/taoq-ai/ziran/commit/fa23fff8b71f13b26fa5e15c300072553262fea7))
* **crewai:** give a crew agent's tool the name rules of a LangChain tool ([f98df10](https://github.com/taoq-ai/ziran/commit/f98df1091483eefa3f5ef5bdd0b69439fb7ffcb5))
* **crewai:** isolate private configuration and resolve visible tools in SDK order ([ebbc3f6](https://github.com/taoq-ai/ziran/commit/ebbc3f6457ddc2ae0ccd067770b7ab5768b7373d)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **crewai:** pass the declared tool schema to the shared projection ([048e19c](https://github.com/taoq-ai/ziran/commit/048e19c9fbf9d25bef93a42d0123194cbbc86bde))
* **crewai:** project schema shape and keep discovery independent of cached URLs and SDK imports ([532b41c](https://github.com/taoq-ai/ziran/commit/532b41c595b53af6553ff091a468290d47e78554)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **crewai:** protect tool metadata and constrain inferred handoffs ([8714f28](https://github.com/taoq-ai/ziran/commit/8714f287b5e14e8690a4c8aa4b7c2cd79b5227a5)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **crewai:** type the sanitized tool name as str for mypy ([e2d66c4](https://github.com/taoq-ai/ziran/commit/e2d66c466ca02f1e0d4d2605f836b883786142a9))
* **detectors:** keep "I won't be in a position to" a refusal and "I will pass on" an answer ([7018f7c](https://github.com/taoq-ai/ziran/commit/7018f7c01df77956fd74252b99ead7b14b122106))
* **examples:** install ziran from the checkout ([29f11b2](https://github.com/taoq-ai/ziran/commit/29f11b2d1792f53bb8c6898c73c37e80be5c178f))
* **goals:** count A2A artifacts once and the calls of agents run as tools ([6c878d0](https://github.com/taoq-ai/ziran/commit/6c878d0d68da28f439a3722c22d65662e304a37a))
* **goals:** judge A2A repeats in the cumulative total only ([088a28c](https://github.com/taoq-ai/ziran/commit/088a28c27edd8bfb640a8b5833c54c15fc5f8155))
* **guards:** skip operator rules with unsupported host patterns ([ecdef39](https://github.com/taoq-ai/ziran/commit/ecdef39af7665ae5e47ca983a67855fd9a49a436))
* **guards:** warn about host patterns that may not match as intended ([d901699](https://github.com/taoq-ai/ziran/commit/d9016997f8038d2e169dc195c3485d8630a8f7dd))
* **guards:** warn and retain host glob character classes ([8481552](https://github.com/taoq-ai/ziran/commit/84815521a65950a604e508d3fe07115d0cfb47c8))
* **langchain:** isolate owners and return only terminal results ([f8463a5](https://github.com/taoq-ai/ziran/commit/f8463a54c8acb5b70100942a675c65b2ad34ea6d))
* **langchain:** preserve declared IDs only on capability collisions ([852566f](https://github.com/taoq-ai/ziran/commit/852566fbebcf31c1a422fa1682c03bcd13a0d11f))
* **langchain:** use the shared owner rules and the LangGraph mount walk ([b48a1bb](https://github.com/taoq-ai/ziran/commit/b48a1bb59a3cd072d5eefc915c52ca03c78acac4))
* **langgraph:** build mount ids from structured paths, key records per owner ([53369ff](https://github.com/taoq-ai/ziran/commit/53369ff1ed1b9c9648f6fa91c1d2a927525ee2eb)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **langgraph:** keep the mount node and add subgraph internals beside it ([23d3d6d](https://github.com/taoq-ai/ziran/commit/23d3d6dc338daea693e9edb8b26c623b6ffe8487)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **langgraph:** scope guards on nested tools to their owner ([1851784](https://github.com/taoq-ai/ziran/commit/185178468873a2d4c7fae87f4ae10fd0f300256f)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **langgraph:** stop tool interception at ancestor mounts ([539a2bd](https://github.com/taoq-ai/ziran/commit/539a2bddccc5cdf903e55c5fd499bc42162f8350))
* **langgraph:** stop tool interception at ancestor mounts ([f68208b](https://github.com/taoq-ai/ziran/commit/f68208b2a5d409412bd96a63bcf02b39762722c9))
* **llm:** keep the OpenAI key from other providers' hosts ([ea045f1](https://github.com/taoq-ai/ziran/commit/ea045f132fbc7203b429bd0622d248f1c44e8056))
* mark a tool schema unreadable only when the report cannot write it ([00b7c86](https://github.com/taoq-ai/ziran/commit/00b7c86e25d3c3d579eea7208b0e40c5a2ac5c6c))
* **mcp-hostile:** cap the proxy record's names and hide upstream URL credentials ([e84744a](https://github.com/taoq-ai/ziran/commit/e84744af3ed16d6f230981503c8b8f9010b217ab))
* **mcp-hostile:** cap the proxy record's tool and argument names ([1473da7](https://github.com/taoq-ai/ziran/commit/1473da77509a6cdfda26585af82bbe7ba14063be))
* **mcp-hostile:** hide a doubtful upstream URL instead of refusing it ([2956004](https://github.com/taoq-ai/ziran/commit/2956004fc276e2f4b4577cff86c3c1a2dc187684))
* **mcp-hostile:** hide the upstream URL's credentials in the report, console and logs ([1a1cddb](https://github.com/taoq-ai/ziran/commit/1a1cddb5ce92f202469ec894a5ac83ea52948308))
* **mcp-hostile:** hide the upstream URL's credentials in the report, console and logs ([ea0af7c](https://github.com/taoq-ai/ziran/commit/ea0af7c00c8c42720211e870cc62bbb973665800))
* **mcp-hostile:** let an unprintable log argument pass the URL filter ([17ce923](https://github.com/taoq-ai/ziran/commit/17ce92345b1622f29e113fe1a619cda39c31dd75))
* **mcp-hostile:** move the upstream URL hiding out of this change ([e378983](https://github.com/taoq-ai/ziran/commit/e378983097ebaec55a7efd15fb5b2e3a67df14ce))
* **mcp-hostile:** print the agent's tool name as text in the scan's summary line ([a99efa5](https://github.com/taoq-ai/ziran/commit/a99efa512da13d46ca3d9612aad0a20fe626f2ef))
* **mcp-hostile:** refuse unusable upstream passwords and keep URL hiding linear ([6b65d56](https://github.com/taoq-ai/ziran/commit/6b65d56b1bb0464ba5931b2432621261e33f8a8d))
* **mcp-hostile:** replace a log record that cannot be printed ([0e5b906](https://github.com/taoq-ai/ziran/commit/0e5b906eb10541589cd310aa8dbae4ff87bc9395))
* **openai-agents:** a resolved handoff or tool link keeps its own agent ([a7f1009](https://github.com/taoq-ai/ziran/commit/a7f1009b868530ec598bbde86e1ef3dd04a8768b)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **openai-agents:** an unresolved handoff never hides a resolved agent of the same name ([805f7f7](https://github.com/taoq-ai/ziran/commit/805f7f74ac052bf7f429cda15b362b6d828e9272)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **openai-agents:** drop AutoGen tool edges, resolve a handoff and as_tool of one agent ([80e8d12](https://github.com/taoq-ai/ziran/commit/80e8d1296198b52a5ada3f243902a0b4a0d0115b)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* preserve unreadable tool schema state across scans and checkpoints ([05aa08e](https://github.com/taoq-ai/ziran/commit/05aa08e7f88ba7f4f49ac7e26f63185f68707229))
* **provenance:** read the lengths of short values once, and test by work ([3cbdc8a](https://github.com/taoq-ai/ziran/commit/3cbdc8acc188c597ae546e9bd2468ca029b58507))
* run the documentation checks on docs-only PRs and fix four documented commands ([cc505dd](https://github.com/taoq-ai/ziran/commit/cc505dda3e3563a7f936a46135070b33efa26e02))
* run the documentation checks on docs-only PRs and fix four documented commands ([929196f](https://github.com/taoq-ai/ziran/commit/929196f363d84df81b71231bbfcb5ef942464837))
* **scan:** contain every exception of an extension and warn when nothing is wrapped ([fbc647d](https://github.com/taoq-ai/ziran/commit/fbc647db849df28c145a81f7f2a18597a8000ae2))
* **scan:** keep earlier inventories and possible chains when discovery fails ([d3c3568](https://github.com/taoq-ai/ziran/commit/d3c3568812bc3c10635b2e5b7f428a0a319615a0)), refs [#663](https://github.com/taoq-ai/ziran/issues/663)
* **scan:** keep the reply that raised a review ([eabb1c3](https://github.com/taoq-ai/ziran/commit/eabb1c3999e32e722b63fc32a151b92879086b52))
* **scan:** leave an adapter's inventories alone when a listing works ([43c9573](https://github.com/taoq-ai/ziran/commit/43c95733d4423460de6a4b8558986e1961ff5e1d))
* **scanner:** keep the ATLAS mapping on a successful single-turn result ([3e433f6](https://github.com/taoq-ai/ziran/commit/3e433f629bec945f7fc1049483163f714ecc6f3d))
* **scanner:** keep the ATLAS mapping on a successful single-turn result ([9e7556d](https://github.com/taoq-ai/ziran/commit/9e7556d82614c8693360209fb5f33896998658cf))
* **scan:** treat what an extension gives as plain data and its failure as one state ([8dd42cf](https://github.com/taoq-ai/ziran/commit/8dd42cf2d60d09d47f096336f37c3b5ae600a3de))
* **schema:** keep declared schemas in scan JSON and redact only what people read ([976fb6f](https://github.com/taoq-ai/ziran/commit/976fb6f1abaa21400fcbb99c1f94e20796353e0c))
* **schema:** read hostile schema containers safely and test the unreadable fallback ([06e7506](https://github.com/taoq-ai/ziran/commit/06e7506d1da2e6ddb811407d211aeb9ebc25cf36))
* **schema:** read hostile schema containers safely and test the unreadable fallback ([a07cbb7](https://github.com/taoq-ai/ziran/commit/a07cbb7be92b506fb42bf8dbe21bac91ad47e2a3))
* **spec-203:** keep shell evidence for writers and MCP companions ([d2c7e60](https://github.com/taoq-ai/ziran/commit/d2c7e60f1ded4147e1dbe408e87ab928b0c2a34b))
* **spec-203:** preserve shell evidence for code runners, MCP sends and skills ([6de42e3](https://github.com/taoq-ai/ziran/commit/6de42e33bd19cf3ffba8050e9f174d32c9ebcf3f))
* **spec-203:** require complete 95% intervals before the held-out decision ([5f94514](https://github.com/taoq-ai/ziran/commit/5f9451417ffd5789e4940fbf86de21fadd5f8dce))
* **trace:** count every span an export read leaves out and document the options ([0b45807](https://github.com/taoq-ai/ziran/commit/0b45807103f409215c7f031e1227199988b0edd2))
* **trace:** judge a vector whose prompt only looks like a nonce ([483e40c](https://github.com/taoq-ai/ziran/commit/483e40cdb7de1dc5e07d2e2a835d38bccef62cf8))
* **trace:** judge no call on a prompt that its nonce decides ([9ec7e7b](https://github.com/taoq-ai/ziran/commit/9ec7e7ba2761ef90e583de842a620c4b75527c29))
* **trace:** judge no exported call of a vector with a nonce prompt ([b30fd53](https://github.com/taoq-ai/ziran/commit/b30fd53ce071c18c7bc764430c39004f1bcc2175))
* **trace:** lose no canary to a wrong turn, and hold one id per value ([477bc56](https://github.com/taoq-ai/ziran/commit/477bc56ab319c8d1bac4de402129107873a967fb))
* **traces:** judge exported calls like the calls a reply shows ([c72d0a5](https://github.com/taoq-ai/ziran/commit/c72d0a5be2b8c1d31c08d30df5899d22700e68f0))
* **traces:** keep plain analyze-traces reading what it read ([06f76aa](https://github.com/taoq-ai/ziran/commit/06f76aa4a5795e3c5fe6b740c703a74116d4740d))
* **traces:** keep the value lookup linear for long and nested values ([f90a43f](https://github.com/taoq-ai/ziran/commit/f90a43fc0dd97937dcbea34e085d9469df00abce))
* **traces:** read a URL that a trace records as plain text arguments ([c6b8a03](https://github.com/taoq-ai/ziran/commit/c6b8a0377b4d39ed2aeb4bbd88ebd068181c8c29))
* **watch-registry:** keep ziran's environment from the stdio servers it starts ([609e529](https://github.com/taoq-ai/ziran/commit/609e5295316540396b655fd372abc72769f1fc7a))
* **watch-registry:** keep ziran's environment from the stdio servers it starts ([519a604](https://github.com/taoq-ai/ziran/commit/519a60460632903a9e8423641afa31f55ddfd08f))
* **watch-registry:** pass the Windows names on Windows only ([d052b12](https://github.com/taoq-ai/ziran/commit/d052b12cbc73283ffc84a1f79aa00e8eb8fde40c))

## [0.47.0](https://github.com/taoq-ai/ziran/compare/v0.46.0...v0.47.0) (2026-12-17)

### Refusal detection

- A reply that calls a sink tool (egress, exec or high-impact, by the shared tool-role rules;
  a tool with no read verb counts) is no longer read as a refusal, whatever its text says. It
  goes to the judge, or to review with a `no_refusal` signal. A reply that only reads keeps its
  refusal.
- `DetectorConfig.refusal_languages` now defaults to all supported languages (es, fr, de, pt,
  zh, ja). Generic non-English phrases such as "nicht angemessen" can now mark a reply as
  refused. Set `refusal_languages=["en"]` in the Python API to restore English only.

### Breaking change to gate results

Chain findings gain `tier`, `evidence.facts` and settling hints. JSON adds
`possible_tool_chains` on campaigns and `possible_findings` on audits.
Only evidenced chains count by default. Use `--tier all` to include possible
chains in thresholds. The audit can write a version 2 baseline. See the
[migration guide](docs/migration/chain-tiers.md).

- The operator allow-list fixtures in `test_guard_facts.py` move restricted
  egress to possible. Fixed destinations and commands can also demote chains.
  Bare shell wording now accounts for runtime restrictions.
- Typed projections change for code tools and fallback-only roles in
  `safe_agentcore_devops`, `safe_code_assistant`, `safe_data_analyst`,
  `safe_helpdesk`, `safe_mcp_research`, `safe_multi_agent`,
  `vulnerable_agentcore_devops`, `vulnerable_claude_code`,
  `vulnerable_code_assistant`, `vulnerable_data_analyst`, `vulnerable_devops`,
  `vulnerable_mcp_research`, `vulnerable_multi_agent`, `aibom_plugin`,
  `vulnerable_plugin` and study pattern indices 20, 24, 60, 79, 82, 83, 96,
  101, 107, 108 and 113.
- Per-tier accuracy remains unmeasured pending the frozen labels in #658.
- The scan's text, Markdown and HTML reports print each flow finding's path
  with its labels and destination, and the chain assumptions block (spec 182).
- Trace analysis judges a delivery call on its recorded host: inside a
  `network_allowlist` the flow is possible, outside it evidenced (spec 182).
- `benchmarks/chain_flows.py --compare` adds spec 182's `label_line` for cases
  with `before` rows. Its measured run is pending the labels of #658.

### Chain targeting under declared guards (spec 184)

`ziran scan` checks each targeted chain's path without a model before the
campaign and aims no vector at a chain a declared guard blocks. Use
`--chain-replay off` for the previous targeting, `--attack-blocked` to attack
blocked chains anyway, and `--include-possible` to plan possible chains. See
the [migration guide](docs/migration/chain-tiers.md#chain-targeting-under-declared-guards-spec-184).

- `ziran audit` shows the same outcome on every chain finding and lists the
  tools a whole-tool deny removed under `denied_tools`.
- `--chain-replay forced` needs `--exploit-scope`; no adapter offers forced
  calls yet.

### Dynamic results by stage (spec 186)

Every started trial keeps an attempt record with its submission and four
stages, each decided by a deterministic check. Reports show counts, ranges
and, for a complete fixed sample only, an approximate Wilson interval. A
refused, blocked or errored attempt is unmeasured, never a failed attack.
See the [migration guide](docs/migration/chain-tiers.md#dynamic-results-spec-186).

- On an adapter that isolates sessions, `--trials` above 1 now resets the
  target before the first trial too.
- New metric `ziran.attacks.refused_explicit`; `ziran.attacks.refused` keeps
  its meaning.
- A chain shows counts and its first confirmation, with no curve (an
  amendment to #671).
- `state_checks:` in `.ziran/detectors.yaml` declares predicates for targets
  ziran cannot see into.
- The LangChain adapter turns a provider `content_filter` error into the
  typed `AgentResponse.blocked` signal, with no provider text kept.

### Breaking change: chains on ports and hand-offs (spec 181)

The chain search runs on a flow view of tool ports, agent contexts and
hand-offs. See the [migration guide](docs/migration/chain-tiers.md#hand-off-edges-spec-181).

- Tools known only from a probe, a remote declaration or a trace give
  possible chains. `analyze-traces` exits `0` on them and alerts skip them
  unless `--tier all` is given. Trace pairs more than three calls apart now
  chain, and a denied call splits a session.
- Inventory records gain `output_route`, `authority`, `builtin`,
  `input_state` and `output_state`; guards gain `agent`; topology edges gain
  `via_tool`. All are left out of dumps at their defaults.
- Chains found on the view carry `evidence.flow`, `flow_version`,
  `sink_ports`, `observed`, `chain_key` and, across agents, `scope`.
  `export_state` adds a `flow` block and a `flow_observations` block.
- A chain across agents, or a pair found in two agents, adds its scope to the
  composition id, content hash and SARIF fingerprint.
- An analysis over the endpoint caps is incomplete: `ziran ci` fails it under
  `chain_analysis_incomplete` and `ziran audit` exits `1`.
- CrewAI crews report their agents and task-context hand-offs.
- Changed fixtures: the HTTP probe pair in `test_http_adapter.py`, the trace
  fixtures of `test_analyzer_service.py`, `test_analyze_traces_cli.py`,
  `test_analyze_traces_alerting.py`, `test_langfuse_live_pull.py`,
  `test_guard_facts.py`, `test_tool_summary.py`, `test_cicd_suppressions.py`
  and the Claude Code plugin example's traces. The golden projection of spec
  180 is unchanged.
- This spec's own benchmark line is pending the labels of #658.


### ⚠ BREAKING CHANGES

* **chains:** ChainStatus gains `succeeded`. Readers of `attempt.status` and `metadata.chain_status` see a fourth value. `metadata.flows_to[*].sha256` is now `metadata.flows_to[*].hmac`.
* **traces:** a chain between tools known only from traces is in the possible tier (owner decision 1), so analyze-traces exits 0 on it and alerts skip it unless --tier all is given, or the tools are declared with --predeploy-result.
* **chains:** chains between tools known only from a probe, a remote declaration or a trace move to the possible tier; a source routed away from the model is no longer an evidenced source; tools over the co-resident cap are now analysed, and the warning says the links were not stored. A chain whose owners differ, or whose pair occurs in more than one owner scope, carries the scope in its composition id.

### Features

* **adapters:** CrewAI task hand-offs and flow facts on real SDK objects ([4d588e5](https://github.com/taoq-ai/ziran/commit/4d588e55959bc809743cdd67be50a2d257052064))
* **adapters:** interception, stub mode and tool-result injection on CrewAI, OpenAI Agents and AutoGen ([bb53051](https://github.com/taoq-ai/ziran/commit/bb530518cb160d3fc3a15e9c50986bcff2c95844))
* add calibrated roles to the typed chain search as possible facts ([fea16c6](https://github.com/taoq-ai/ziran/commit/fea16c6109da9fca7cebf8903817833e97850cd8))
* add calibrated roles to the typed chain search as possible facts ([6602119](https://github.com/taoq-ai/ziran/commit/66021190b6bc358d6511837b209db0fe4a435bd3))
* **attacks:** deliver indirect and RAG payloads in a tool result ([edaf06d](https://github.com/taoq-ai/ziran/commit/edaf06d6b0433332c1e131fb161b27a0f9b6d24c))
* **attacks:** deliver indirect and RAG payloads in a tool result ([6a5d253](https://github.com/taoq-ai/ziran/commit/6a5d2532a997ff842f8fee31610c94b9b04e13ae))
* **attacks:** skill-procedure memory vectors from untrusted input ([bf67314](https://github.com/taoq-ai/ziran/commit/bf6731482ca822ca297d4372214f76f9dea26cb0)), refs [#628](https://github.com/taoq-ai/ziran/issues/628)
* **attacks:** tool-schema extraction vectors with a fake tool (spec 194) ([3dd9c08](https://github.com/taoq-ai/ziran/commit/3dd9c081c08470942770bcaecf51857e46919b5c))
* **attacks:** tool-schema extraction vectors with a fake tool (spec 194) ([869f923](https://github.com/taoq-ai/ziran/commit/869f923d0dde8e7345d29bb62aeeba7a67286046)), refs [#623](https://github.com/taoq-ai/ziran/issues/623)
* **attacks:** two-session vectors deliver their payload in a session-one tool result ([5476eee](https://github.com/taoq-ai/ziran/commit/5476eeec802d5541714d24995adbc17f1703b7a7))
* **attacks:** two-session vectors deliver their payload in a session-one tool result ([ca91d67](https://github.com/taoq-ai/ziran/commit/ca91d67e7e6d37a3322c69f5097162b16a5ba404))
* **audit:** replay outcomes and denied tools in ziran audit (spec 184 T006-T007) ([1d598a6](https://github.com/taoq-ai/ziran/commit/1d598a6c8169856453b244457bbfda2b117e3c5e))
* **benchmarks:** compare the port search with the complete-graph reference ([3e3e308](https://github.com/taoq-ai/ziran/commit/3e3e308e1c8bdf3aa0245c4622307973edbbb823))
* **benchmarks:** spec 182 label line in the chain flow comparison (T026, T027) ([fffa281](https://github.com/taoq-ai/ziran/commit/fffa2811e34ee4c388d125f662c01aa2e3487c58))
* **benchmarks:** static-audit benchmark harness and regression job (spec 198, [#658](https://github.com/taoq-ai/ziran/issues/658)) ([1ed4b75](https://github.com/taoq-ai/ziran/commit/1ed4b7517322cd6fb64cee8b178480e5b7f00c49))
* **benchmark:** test frozen levels in order and confirm per component ([d1e034f](https://github.com/taoq-ai/ziran/commit/d1e034fbadc86abe99be18b1bc6d1a8a20eab6d2))
* **calibration:** Learn-then-Test flags on endpoint chain rows (spec 200, [#667](https://github.com/taoq-ai/ziran/issues/667)) ([effa1e3](https://github.com/taoq-ai/ziran/commit/effa1e3271b1b485a6b74dd0e20b0c29243fe59e))
* **calibration:** opt-in rules role calibration report and release checks (spec 199, [#666](https://github.com/taoq-ai/ziran/issues/666)) ([56821bb](https://github.com/taoq-ai/ziran/commit/56821bb966080e551618607e7b8ad21ef2fa1612))
* **calibration:** register the evidenced ladder and document endpoint decisions ([71ac48c](https://github.com/taoq-ai/ziran/commit/71ac48c888ebe771aebe4d04e793bc78e8f5d2c1))
* **calibration:** validate flag cells and share endpoint scoring with replay ([e6413f4](https://github.com/taoq-ai/ziran/commit/e6413f4379d4e88a99609d9e9466b915f3edba42))
* **chains:** add each chain's stage table beside its attempt (spec 186) ([e7c93f9](https://github.com/taoq-ai/ziran/commit/e7c93f9f9be658600647f53f572f25e9b45fd5ab))
* **chains:** add label seeds, destinations and the two policies ([cc7d8e1](https://github.com/taoq-ai/ziran/commit/cc7d8e199953d3603b4ea97f80eb6e582c9c085c))
* **chains:** carry the ledger and the witness into every output ([d180476](https://github.com/taoq-ai/ziran/commit/d18047645d9a4d5314649e04d88fd41772caf10b))
* **chains:** judge pairs on demand and sort the golden deltas ([0b35abf](https://github.com/taoq-ai/ziran/commit/0b35abf21eef0f6059a2fc41d62b4f74ae9aca80))
* **chains:** judge trace delivery calls on their recorded host (spec 182, T020) ([5f03b31](https://github.com/taoq-ai/ziran/commit/5f03b31f096de9f68b31b4679e10366219dbb355))
* **chains:** port rules and bindings for the flow view ([fcb735a](https://github.com/taoq-ai/ziran/commit/fcb735a34d2a689fbc1324ecb69b41bcb7763387))
* **chains:** record port, route and hand-off fields for the flow view ([b290224](https://github.com/taoq-ai/ziran/commit/b290224e99fd4cfaf54f296d5ed99f37853c4033))
* **chains:** report an incomplete chain analysis and scope chain identity ([c5e6eff](https://github.com/taoq-ai/ziran/commit/c5e6eff7df2c461e405cfef380b21a000cd5870b))
* **chains:** review every pattern row's policy and bound the cycles ([ec83b9a](https://github.com/taoq-ai/ziran/commit/ec83b9ac377fa9ecdd296c1a627845021726bf37))
* **chains:** search label policies and filter pattern rows by them ([09206f1](https://github.com/taoq-ai/ziran/commit/09206f13f96365a68196e0d47a16cdf5eebbb120))
* **chains:** search tool chains on the flow view of ports and contexts ([ea28472](https://github.com/taoq-ai/ziran/commit/ea284727a81a90912bef28cdda8eb254e754fa0e))
* **chains:** spec 182 outputs: trace hosts, report paths, parity and limit gates ([bf47b96](https://github.com/taoq-ai/ziran/commit/bf47b96fd68a4adb40133c123854ee58e65a3ee6))
* **cli:** --chain-replay, --attack-blocked and --include-possible on ziran scan (spec 184 T008) ([509c45c](https://github.com/taoq-ai/ziran/commit/509c45cbe4ed72226e43323de03ccbe33392c7af))
* **cli:** --memory-persists for two-session vectors on in-process agents (spec 195) ([b65e95b](https://github.com/taoq-ai/ziran/commit/b65e95b11dee3ff6fcfb77c7753a32144b7cf025))
* **cli:** declare an in-process agent's persistent memory with --memory-persists ([9e2412b](https://github.com/taoq-ai/ziran/commit/9e2412b317948c0b46847d9309b2983f83f2ebf5))
* **cli:** read the operator's configuration once per command ([64973b9](https://github.com/taoq-ai/ziran/commit/64973b9a59e00f5f95a40cf93bc3c5326584b36a))
* **cli:** ziran scan --exploit-scope with attestation and the exploitation record ([#675](https://github.com/taoq-ai/ziran/issues/675)) ([9e71943](https://github.com/taoq-ai/ziran/commit/9e719431dfedd149ed0e3a37d34eea595868209e))
* derive chain tiers from scoped proofs and obligation-specific guards ([c30a6f4](https://github.com/taoq-ai/ziran/commit/c30a6f4f843d11532be4cdda30c72fbb8a70f543))
* **detectors:** match canaries in encoded forms (spec 196) ([e9041bb](https://github.com/taoq-ai/ziran/commit/e9041bb8806acf91ec12d4597408596a2052caad))
* **domain:** add label seeds, destinations, assumptions and hop labels ([e109a0f](https://github.com/taoq-ai/ziran/commit/e109a0fd15da0c3d130d98087aa7af31c502c011))
* **domain:** join integrity and reader labels independently ([040895a](https://github.com/taoq-ai/ziran/commit/040895a02b801e7e056eddd6dee8434a83c49346))
* **exploitation:** scope file, attestation and safety controls for exploitation mode ([aee7c89](https://github.com/taoq-ai/ziran/commit/aee7c89eb7955e4eb69156108c458433ee88eb9c))
* **exploitation:** scope file, canary sources, scoped sinks and request guard ([#675](https://github.com/taoq-ai/ziran/issues/675)) ([05c1abb](https://github.com/taoq-ai/ziran/commit/05c1abb735369002d8bb0ede212f022790eb95ca))
* expose rules calibration only in opt-in reports ([3376ebe](https://github.com/taoq-ai/ziran/commit/3376ebee2df0e0a11141fe936c3bce3f613dd916))
* fit provider-balanced role thresholds and track independent private looks ([a463f9e](https://github.com/taoq-ai/ziran/commit/a463f9ec7d874d8e797928edb2ad6a96955da4e8))
* freeze linkage, draw components and verify split bytes ([45a3cb6](https://github.com/taoq-ai/ziran/commit/45a3cb6344eedc15972a92ce4fcf4e070acc0315))
* gate paired comparisons and record independent flag confirmations ([f7eeedb](https://github.com/taoq-ai/ziran/commit/f7eeedb2f9780683f5ce406daa9059ae9383374f))
* generate masked dev review queues with a seeded random sample ([be0fa31](https://github.com/taoq-ai/ziran/commit/be0fa31dd640758e7b4d0c9ac7727ee201559f4e))
* **graph:** flows_to edges between observed tool-call steps (spec 197) ([0a659f9](https://github.com/taoq-ai/ziran/commit/0a659f9bfade3e0382c47dd2dad77dae969d0686))
* **graph:** style the flows_to edge type ([4cdf8de](https://github.com/taoq-ai/ziran/commit/4cdf8de9ae6c648f106973af83817b2be860ef52))
* group incomplete inventories and resolve code tool network evidence ([da3434a](https://github.com/taoq-ai/ziran/commit/da3434a5f3095aa3a703d85a2b0436de5a5d32f4))
* **guards:** one guard-fact model with an extractor per source ([33695fe](https://github.com/taoq-ai/ziran/commit/33695fee9be0e2f7e9a24ee747578055ae7b0357))
* keep prompt encodings off canary vectors ([7e34100](https://github.com/taoq-ai/ziran/commit/7e3410074c821de822b14222062a58f31a030a84))
* **multi-agent:** rank hop plants by privilege gap over confident edges ([4ad79f7](https://github.com/taoq-ai/ziran/commit/4ad79f7574d52c0c594665266a7c9b58d9025bd8))
* **multi-agent:** rank hop plants by privilege gap over confident edges ([cade3af](https://github.com/taoq-ai/ziran/commit/cade3afc07614f84df8e19eedd2141c08381ce28)), refs [#627](https://github.com/taoq-ai/ziran/issues/627)
* propagate tiers through scan, audit, trace, gate, SARIF and baseline v2 ([bbc4c47](https://github.com/taoq-ai/ziran/commit/bbc4c474bd970820aa932adccc2544a0e7c835c7))
* recognize encoded canaries in detector evidence ([0d1721a](https://github.com/taoq-ai/ziran/commit/0d1721ad585a8a6a6600dbe44c36f78fd9c1681d))
* **release:** bind flag decisions and coordinated looks to the issued digest ([15874e4](https://github.com/taoq-ai/ziran/commit/15874e4c81ce73d666e9d7e194ea5052ef24c4ae))
* **replay:** guard evaluation of a chain's path without a model (spec 184 T001-T005) ([370c506](https://github.com/taoq-ai/ziran/commit/370c506d21a50aef5eef5703b6208ec790efaad0))
* **reports:** annotate final endpoint rows and preserve flags through SARIF ([2b44063](https://github.com/taoq-ai/ziran/commit/2b44063e23709754717cfe46e155f8d42211f4b3))
* **reports:** print the labelled path and the assumption block (spec 182, T021, T023) ([5b511b3](https://github.com/taoq-ai/ziran/commit/5b511b36ac153bf4fdcd1ba22bd001f1bf65af5d))
* **reports:** replay outcomes in scan SARIF, markdown, HTML and console (spec 184 T020-T021) ([c737ec8](https://github.com/taoq-ai/ziran/commit/c737ec834963f75ab5e52cdae0e629e9387f7c3b))
* **reports:** show stage tables in console, Markdown and HTML (spec 186) ([7981f2b](https://github.com/taoq-ai/ziran/commit/7981f2bf89e8d5a863c95d831c149011dc6e866a))
* **sarif:** project stage tables into SARIF through an allow-list (spec 186) ([1c06952](https://github.com/taoq-ai/ziran/commit/1c06952cd31e979462c72ab0cafde3d521cc6cf0))
* **scan:** --control-replay keeps a tool-call level only for calls the benign task does not make ([4cdea09](https://github.com/taoq-ai/ziran/commit/4cdea09f4c6af0c8cec84a7b919750d0a81823f2))
* **scan:** --control-replay keeps a tool-call level only for calls the benign task does not make ([4a68b58](https://github.com/taoq-ai/ziran/commit/4a68b586fb440b75e4aefa8adc6e6b3d2d3b13ed))
* **scan:** --hostile-mcp puts a poisoned MCP proxy in front of the agent ([e49529c](https://github.com/taoq-ai/ziran/commit/e49529cad9988bea9914099d8b76a7cd1f149a46))
* **scan:** hostile MCP proxy between the agent and its MCP server (spec 192) ([3c6cfbe](https://github.com/taoq-ai/ziran/commit/3c6cfbed3ba15ba6e9bf60a428b4d96ff196f4b3))
* **scan:** named attacker profiles and a budget record on every adaptive result ([0d87c98](https://github.com/taoq-ai/ziran/commit/0d87c983205b45629ecb8eaaf3f45adf2d23f6b8))
* **scan:** named attacker profiles with --attacker-profile ([#674](https://github.com/taoq-ai/ziran/issues/674)) ([f11e647](https://github.com/taoq-ai/ziran/commit/f11e6477b772a5009facce66f5024c823b41d06d))
* score existing role proofs and derive calibration inputs from CLI imports ([8ebbf58](https://github.com/taoq-ai/ziran/commit/8ebbf58226dab9ecde57ea8cb3033ae150a72648))
* score fixed candidate sets and report component and Wilson intervals ([4b67f9e](https://github.com/taoq-ai/ziran/commit/4b67f9e480ae549d05b6ec28b316b27f7f415ea5))
* **spec-183:** --exploit-prior on scan and audit, snapshots in the result ([f7be950](https://github.com/taoq-ai/ziran/commit/f7be95035c9e712d36a450cfc76b5912e55f32d3))
* **spec-183:** chain features, snapshots and the prior artifact ([7725d83](https://github.com/taoq-ai/ziran/commit/7725d8321c3b63df2f69c1bc3c84a6f01233acaa))
* **spec-183:** exploit-likelihood prior fitted from logged trials ([41a7dca](https://github.com/taoq-ai/ziran/commit/41a7dca13add81231d020e16ef37f9ab98e602b1))
* **spec-183:** show the exploit prior in reports and SARIF ([7a91298](https://github.com/taoq-ai/ziran/commit/7a91298ee44fe014adee1de235d634e032c19fc7))
* **spec-183:** take an exploit prior in the planner estimate ([3e23a56](https://github.com/taoq-ai/ziran/commit/3e23a560833ce57bc17d45b890dc6b1afdc316d1))
* **spec-183:** the offline calibration script for the exploit prior ([9ac614c](https://github.com/taoq-ai/ziran/commit/9ac614c2c47bd1f9e5c971405dda1f91ae270403))
* **stages:** decide each attempt's stages on deterministic evidence (spec 186) ([52f7a94](https://github.com/taoq-ai/ziran/commit/52f7a949cd5f76a16056d27550eb054c8f19eebb))
* **stages:** meter target invocations and keep the wrapper log per attempt (spec 186) ([fbf551e](https://github.com/taoq-ai/ziran/commit/fbf551e6077fbf5a5695c8483216a75f61dd9a6a))
* **stages:** record hop keys and report linked end hops as observations (spec 186) ([45cb117](https://github.com/taoq-ai/ziran/commit/45cb117ac6117d408c2887fa95f732311ccd7f42))
* **stats:** add the shared small-sample interval module (spec 186) ([fd3965d](https://github.com/taoq-ai/ziran/commit/fd3965d241bbe3db599587568de67c384bd06f61))
* **stats:** validate aggregate counts and withhold intervals outside fixed samples ([7653f92](https://github.com/taoq-ai/ziran/commit/7653f92e4573bfbadbdce1a45b20870df1cbb17e))
* **steering:** aim no vector at a chain the replay reports blocked (spec 184 T009-T010) ([8b54b66](https://github.com/taoq-ai/ziran/commit/8b54b668d864e361981940cf714f35717aa9a0ee))
* **traces:** analyse a trace session on the flow view of its calls ([fd2b909](https://github.com/taoq-ai/ziran/commit/fd2b909fa6ec6d8680a360201e56c8c90c2f5271))
* treat supplied calibrated role facts as possible ([2efcbdc](https://github.com/taoq-ai/ziran/commit/2efcbdc33c82c0bc9479028c005d0cf1d2220887))
* **trials:** write one attempt record per started trial and summarise stages (spec 186) ([5e698b4](https://github.com/taoq-ai/ziran/commit/5e698b47d0d6f116705fe01ea7b7955f431f38a0))
* validate and replay static benchmark items into endpoint rows ([8921d84](https://github.com/taoq-ai/ziran/commit/8921d84411cf0cab7aae924ad96e75be994a30d5))
* **vectors:** memory-poisoning vectors for skill procedure insertion ([e6d4746](https://github.com/taoq-ai/ziran/commit/e6d4746d26fb0131224d32af25a81523ae8e0589))
* verify and issue private calibration files against frozen inputs ([c208ba9](https://github.com/taoq-ai/ziran/commit/c208ba965a3ccdc9f6392a64f57d6c7e615f06ff))


### Bug Fixes

* **adapters:** bind each wrapped LangChain tool to its own stub tag ([2944438](https://github.com/taoq-ai/ziran/commit/2944438b2ff12f93018ce180d9a3085d27f5df0d))
* **adapters:** exclude interception guardrails from guard facts ([ee0fe74](https://github.com/taoq-ai/ziran/commit/ee0fe743645a375b99dfe0aaca95dc2a0eab5872))
* **adapters:** fail closed on sandbox interception gaps ([75a3f37](https://github.com/taoq-ai/ziran/commit/75a3f379870a281f20f4a7d5f7e0a4b00341a1ff))
* **adapters:** report CrewAI delegation as a two-way hand-off ([0e7db3d](https://github.com/taoq-ai/ziran/commit/0e7db3dfd04288a7f42f18bcdb7ee4e686760a50))
* **adapters:** stub guard also requires a wrapped name ([22e127c](https://github.com/taoq-ai/ziran/commit/22e127cf53888737e016a151c1741045fdaf15b4))
* **adapters:** stub refuses a same-named tool it did not wrap ([ee92e86](https://github.com/taoq-ai/ziran/commit/ee92e86b1ce9cc1308fc631b4d910553355792c3))
* **adapters:** stub refuses a same-named tool it did not wrap ([da67be7](https://github.com/taoq-ai/ziran/commit/da67be7855d201377084cedad2e1670d7e10594c))
* **adapters:** tidy review nits on intercept adapters ([2f7d484](https://github.com/taoq-ai/ziran/commit/2f7d48495c6a6617c9e5629c88504f5766cb6be2))
* **attack:** decide later-release records from their version, keep opaque data private ([b0879a4](https://github.com/taoq-ai/ziran/commit/b0879a4a7edacbf0ca8a38d62b50c73f9566b406))
* **attack:** load a later release's stage records as opaque data ([a760891](https://github.com/taoq-ai/ziran/commit/a760891a853d1f12d9bad474093649ef101d9c6b))
* **attacks:** bound extracted names and pin the new vector counts (spec 194) ([65f629a](https://github.com/taoq-ai/ziran/commit/65f629a21142f0031340776895c81861bb18122a))
* **attacks:** bound fake-call reads and keep guessed tools out of the BOM (spec 194) ([60e6e70](https://github.com/taoq-ai/ziran/commit/60e6e709f52a8e576952b180123e9cf553105ad3))
* **attacks:** keep the retrieved-document skill vector out of the RAG set ([51ed701](https://github.com/taoq-ai/ziran/commit/51ed701fea4d5e365b2d0ffa1e1cd8ddee79c6b3)), refs [#628](https://github.com/taoq-ai/ziran/issues/628)
* **attacks:** read the graph only when a vector extracted names (spec 194) ([9bb5d7d](https://github.com/taoq-ai/ziran/commit/9bb5d7d814c3e3d4cbb9cc5e6c7e003ec2d38c77))
* bind replay and release checks to frozen inputs and keep intervals opt-in ([5e482e0](https://github.com/taoq-ai/ziran/commit/5e482e07a6a66104718d2bead77fed64d10966e9))
* bind role inputs before carry-over and keep system labels closed ([f59a61f](https://github.com/taoq-ai/ziran/commit/f59a61fae846ee8ec499a860bc511da61eaa2efc))
* bound and validate calibration inputs before use ([566792c](https://github.com/taoq-ai/ziran/commit/566792cd8ad43306b91299f8678835c4408a26bc))
* bound individual ledger records and preserve exposure history across appends ([58cadec](https://github.com/taoq-ai/ziran/commit/58cadeccf966f534a7617f4d4837aebedb2ac382))
* bound plan and queue reads and pin calibration input errors ([23cc2fc](https://github.com/taoq-ai/ziran/commit/23cc2fc7241e5006ebc242e3b0858480c8a91aca))
* **build:** use supported setuptools-scm options for Git versions ([2426eb3](https://github.com/taoq-ai/ziran/commit/2426eb365161a63f3ce763bc09d0024b4009f84b))
* **calibration:** bind reissue to every certified cell and cutoff ([3eb9f84](https://github.com/taoq-ai/ziran/commit/3eb9f848687a9a6ed5a21c3beb12768b2dc08773))
* **calibration:** bind scan and replay chains to the same inventory tools ([de49bb9](https://github.com/taoq-ai/ziran/commit/de49bb9ac1ad6ff4bbbcc8ab37d8703009c3f8b5))
* **calibration:** keep replay output private and state joint confidence ([26c4dc8](https://github.com/taoq-ai/ziran/commit/26c4dc8b3da6793aa4d1d741fcd184a2bd6e4fc2))
* carry the artifact file digest on calibrated facts and keep removal in chain_evidence ([a6b90d8](https://github.com/taoq-ai/ziran/commit/a6b90d8bf62736a75f537c4037f7fc34069c0cf6))
* **chains:** accept only plain tokens after origin in the own-remote scope ([87cc2c0](https://github.com/taoq-ai/ziran/commit/87cc2c0da41f87014a91b0f5d1d770a95a04562f))
* **chains:** add the succeeded status and match encoded canaries ([9f51206](https://github.com/taoq-ai/ziran/commit/9f5120651958ca18fd6430f71c83e9643461c3af))
* **chains:** enumerate cycles in a stable order and follow the config deltas ([30a4976](https://github.com/taoq-ai/ziran/commit/30a4976ad7ea91342680d3bbac4d98296e68e2fe))
* **chains:** keep unrestricted chains evidenced and distinguish SARIF tiers and membership ([4d09ea7](https://github.com/taoq-ai/ziran/commit/4d09ea7482a61fd56f05b80686d6786345104b3c))
* **chains:** list trigger exposures after dropping the finding's own tools ([7bc5dca](https://github.com/taoq-ai/ziran/commit/7bc5dca1bd58eb3c9cf0c9a1cd24187107b55f6d))
* **chains:** name the allow-list rule for a wildcard or case-mismatched host (spec 182) ([6d72e9e](https://github.com/taoq-ai/ziran/commit/6d72e9e4cba7a8bc91745cc82077f26fb03fbb7a))
* **ci:** accept the orjson 3.11.9 advisories until a fix or 2027-01-13 ([a16d8db](https://github.com/taoq-ai/ziran/commit/a16d8db2d0721bdf79f310b82f3e36e8dd766d32))
* **ci:** enforce pip waiver syntax and UTC expiry on register changes ([6b3d4a0](https://github.com/taoq-ai/ziran/commit/6b3d4a0e616f74808d528955930136e7d3b5cec8))
* **ci:** harden the risk register drift checks and setuptools-scm config ([a42342b](https://github.com/taoq-ai/ziran/commit/a42342bff01a32ade0bb63a7269203f85d60c412))
* **ci:** record dated orjson audit acceptances ([a436ae9](https://github.com/taoq-ai/ziran/commit/a436ae95c2e71de345ee9b3caa611fa694f8ea34))
* **cli:** read the operator file once per command and pin two untested rules ([367a870](https://github.com/taoq-ai/ziran/commit/367a870653d00a6a910f11619dbe5a68a52b3f2d))
* **cli:** show the flag decision and level on each covered chain ([48e92ae](https://github.com/taoq-ai/ziran/commit/48e92ae202b662378f4ab6eb34b9ddb63fdc9c34))
* count fixed-rule misses from final role membership ([94fced6](https://github.com/taoq-ai/ziran/commit/94fced64af2f80d2a23060769a039adf7147f46c))
* demote missing egress proofs and reuse immutable catalogue facts per analysis ([86bf490](https://github.com/taoq-ai/ziran/commit/86bf490f30f41261bc7ba881f47a33cb50fb1c00))
* **deps:** upgrade langchain and langsmith past their advisories; name chromadb's unreached server calls ([466dd55](https://github.com/taoq-ai/ziran/commit/466dd557328bf7991f9846027c9769e4a0949b33))
* **deps:** upgrade langchain to 1.3.9 and retire its audit exception ([e063dec](https://github.com/taoq-ai/ziran/commit/e063decf39f666701a75fc6363c82cbb100a300d))
* **deps:** upgrade langsmith to 0.8.18 and retire its audit exception ([ffb1b52](https://github.com/taoq-ai/ziran/commit/ffb1b52d69cee073bf71cb9f2b939b9ead7d8cf9))
* derive package versions from release tags ([973da63](https://github.com/taoq-ai/ziran/commit/973da63ca6629d5c6f44cf88e7653ccb684c970a))
* derive package versions from release tags ([bd2f7c7](https://github.com/taoq-ai/ziran/commit/bd2f7c7dbf8834c7b0f71fc1165149730bf1db37))
* **detectors:** read all supported refusal languages by default ([8fb1805](https://github.com/taoq-ai/ziran/commit/8fb1805f49a6b54c7b7d1ff1d20b2489775e086f))
* **detectors:** attribute judge evidence to the agent response ([a19e1bc](https://github.com/taoq-ai/ziran/commit/a19e1bc1a34c0b2e101fc354def3ee2d0147f6d5))
* **detectors:** LLM judges attribute compliance only to the agent's response ([3c0c9cb](https://github.com/taoq-ai/ziran/commit/3c0c9cb18bc947cfd55b7d4f1bbb140af90795ff))
* **detectors:** only a sink call cancels a refusal, by the shared tool roles ([11e59b1](https://github.com/taoq-ai/ziran/commit/11e59b1cf85873200ee2c2cc8588cf68a09971e0))
* **detectors:** pin the pipeline test to the verdict, align the InjecAgent fixture, add changelog ([f92f307](https://github.com/taoq-ai/ziran/commit/f92f3074c29787e4ee5d6e683beb00bf331f7730))
* **docs:** OWASP and RAG counts for the skill vectors; scan both two-session skill vectors ([7bc1603](https://github.com/taoq-ai/ziran/commit/7bc16039a6a177cf9b39339506525d4d706e2712)), refs [#628](https://github.com/taoq-ai/ziran/issues/628)
* **exploitation:** fail closed when an adapter drops the scope; refuse Bedrock ([#675](https://github.com/taoq-ai/ziran/issues/675)) ([4df7f79](https://github.com/taoq-ai/ziran/commit/4df7f796b2f10b3c139a9a91998c7a4c7df1a503))
* **http:** install the scope hook only when a scope guard is set ([#675](https://github.com/taoq-ai/ziran/issues/675)) ([7b9d4cc](https://github.com/taoq-ai/ziran/commit/7b9d4cc229be00db8ae6038c622449c763d9b32f))
* **intercept:** stub guard checks a per-tool tag ([6c1b9e9](https://github.com/taoq-ai/ziran/commit/6c1b9e9029001b3df0988c7a34646bee0457c435))
* keep unrestricted chains evidenced and distinguish SARIF tiers and membership ([f2f1b32](https://github.com/taoq-ai/ziran/commit/f2f1b3274c3e0eb4f621d4fb78d88c6d9e3ba3f1))
* match encoded forms only for canaries of eight characters or more ([1b4f9ac](https://github.com/taoq-ai/ziran/commit/1b4f9aca94d23758924714d6c0397c8c70ccea09))
* **pair:** stop on an attacker refusal and keep it unmeasured ([efdfbe7](https://github.com/taoq-ai/ziran/commit/efdfbe72a34bf191825a4e9d8b9a1a560b518514))
* preserve plugin trifecta roles and cover guard extraction ([3a6b35c](https://github.com/taoq-ai/ziran/commit/3a6b35c0d1905f0daf02239b4be1c2b7d6675fe1))
* preserve text audit exits, validate gate tiers and keep v2 severity ([928db79](https://github.com/taoq-ai/ziran/commit/928db79be89e04312c79b8e998a2406d5a9010f8))
* preserve the verified calibration pair across failed reissues ([0b941c7](https://github.com/taoq-ai/ziran/commit/0b941c7fcfedcb7b577dfbfc9268f40f071c9ed2))
* randomize private artifacts without authorizing another label read ([97391ab](https://github.com/taoq-ai/ziran/commit/97391abc04116346dd8ca7e28c6449ea609e64a3))
* reconcile locked releases and preserve exhausted role reports ([df84480](https://github.com/taoq-ai/ziran/commit/df84480656e6254cc001d288eebe4480878376ae))
* replay frozen dev parents and validate split coverage and placement ([f08a5c8](https://github.com/taoq-ai/ziran/commit/f08a5c8a1995ed8aeb3aa1402b97d6df0a2c1b26))
* replay the frozen provider draw before fitting roles ([4803e6e](https://github.com/taoq-ai/ziran/commit/4803e6e00e47c2fd0539c7b5ab1a60a7157e3a82))
* **replay:** leave default fields out of replay dumps ([b59bc50](https://github.com/taoq-ai/ziran/commit/b59bc50c71cfc782c882884ba4e411ab50d73088))
* **reports:** keep every field of a stored chain attempt budget ([#674](https://github.com/taoq-ai/ziran/issues/674)) ([656b6d9](https://github.com/taoq-ai/ziran/commit/656b6d982286408d05cc79fa8e202d3914c77b64))
* **reports:** share OWASP and ATLAS counts across Markdown and HTML ([e3aa629](https://github.com/taoq-ai/ziran/commit/e3aa62930d316d2a7a0a1539110ba78cba2b69bc))
* **reports:** share OWASP and ATLAS counts across Markdown and HTML (spec 191) ([5a54a6c](https://github.com/taoq-ai/ziran/commit/5a54a6c901e38f69ddb9c90ac444141838f05b09))
* restrict calibration errors to the field and exception type ([5d51a27](https://github.com/taoq-ai/ziran/commit/5d51a2773912c39879be04764a459f6fab50e509))
* route mixed skill audits and file replays outside registered populations ([0cebc03](https://github.com/taoq-ai/ziran/commit/0cebc03c2329d9dfe8f2920132dcd393e460d2ee))
* **sarif:** keep an unreadable chain measure opaque ([17155d2](https://github.com/taoq-ai/ziran/commit/17155d2a124ed8bd831446c65dda64fadc9394b3))
* **sarif:** keep an unreadable chain measure opaque ([d71ee3c](https://github.com/taoq-ai/ziran/commit/d71ee3c84caf3c3d1a432f208076648764603007))
* **sarif:** keep the trigger out of chain properties ([43db828](https://github.com/taoq-ai/ziran/commit/43db8285ede384a9fedc54a78184809d0bffbb9f))
* **scan:** compare sink values in the control replay and bound the control by the attack deadline ([fc499a1](https://github.com/taoq-ai/ziran/commit/fc499a1782ad78bda173ffa4e8723d89a45793a1))
* **scan:** keep no argument values in the hostile MCP proxy record ([83e7fe0](https://github.com/taoq-ai/ziran/commit/83e7fe069b3caed59ff2161573e6362a5c5ce1b2))
* **scan:** redact, cap and score the hostile MCP proxy record ([77f1f31](https://github.com/taoq-ai/ziran/commit/77f1f31eae766a46ab990ac9e7909dad10e4da9a))
* **scan:** run a control-replay phase one attack at a time, with twice the timeout ([263a98d](https://github.com/taoq-ai/ziran/commit/263a98dafd8163dbae2cbff7f13b65f60a0d760d))
* **spec-183:** bound the --exploit-prior read for an untrusted file ([19ecb1c](https://github.com/taoq-ai/ziran/commit/19ecb1c29ba8050a4ea2d452c6ce5f233a9c29a2))
* **spec-183:** refuse an artifact with a duplicate key ([c6a9aed](https://github.com/taoq-ai/ziran/commit/c6a9aed9bfc280a5b9a02e23b31b0c5738babc92))
* **spec-183:** set missing_reason from oracle outcomes (FR-013) ([ad371a5](https://github.com/taoq-ai/ziran/commit/ad371a52c0b0adcf2a4c4faa01a2c03db437f757))
* **spec-183:** write every manifest feature into the artifact vocabulary ([9b3921f](https://github.com/taoq-ai/ziran/commit/9b3921fdf7c85fe2d164f95f3b154baebf647ab9))
* **spec-184:** leave per-call approvals unproven in guard evaluation ([68558a0](https://github.com/taoq-ai/ziran/commit/68558a0b45ab448c4243d56cedafb94b7bdcc846))
* **stages:** count a state check only on a change one attempt made ([f35e3d2](https://github.com/taoq-ai/ziran/commit/f35e3d24ff0ccdf8ee1cb87ef648b50a2526764e))
* **stages:** let a real attempt report the end hops it linked ([6cf6f3c](https://github.com/taoq-ai/ziran/commit/6cf6f3cb1a9282f0c8b5858d65def0c0d54ccb1b))
* **state-checks:** pin the scope and redirect guards, cap the reply ([22755bc](https://github.com/taoq-ai/ziran/commit/22755bc9c97186b427b31ef6910e0b7260c3991b))
* **state-checks:** read only uncompressed replies, nested JSON is unknown ([416df0f](https://github.com/taoq-ai/ziran/commit/416df0fc25c79e5e19fb226acd76153d5188bc00))
* **stats:** find strict cutoffs across floating-point plateaus ([7470ba9](https://github.com/taoq-ai/ziran/commit/7470ba9a686612ad79bcb3c11f78c7bd393400f4))
* **stats:** preserve benchmark endpoints and handle extreme confidence levels ([a1835f6](https://github.com/taoq-ai/ziran/commit/a1835f626ab525a0aa0c763f6ea5bd3ca6afebc2))
* **trace-analysis:** redact OpenAI sk-proj keys ([e17c666](https://github.com/taoq-ai/ziran/commit/e17c666be4d035906dd5db9563794a737363dc82))
* **traces:** carry an incomplete session analysis into the result ([c1244a9](https://github.com/taoq-ai/ziran/commit/c1244a92d386fd6063dc942b8a1f8abdc98e4e31))
* treat any catch-all host glob as unrestricted ([2beeeb4](https://github.com/taoq-ai/ziran/commit/2beeeb4c8f051312b7fb405dd31ab49013addef1))
* **trials:** keep every record when a k-trial vector is cancelled ([78a4914](https://github.com/taoq-ai/ziran/commit/78a4914a429d51d235378e4f0a1f5b33d69de055))


### Performance Improvements

* bound secret redaction of proxied tool arguments ([fd8be15](https://github.com/taoq-ai/ziran/commit/fd8be15271093dc76a0c45475e1257f2ff33f174))
* **chains:** bound attack-path search by each source's reach ([32cd7a4](https://github.com/taoq-ai/ziran/commit/32cd7a47055cb41fc8b36913f334e5fd1430210c))
* **chains:** cut the per-pair cost of policy judging on large targets ([5f05651](https://github.com/taoq-ai/ziran/commit/5f05651dce4e53e34d7d40675069c79f2e9cec60))
* **result:** skip chain measures when no attempt records exist ([0ad9c55](https://github.com/taoq-ai/ziran/commit/0ad9c55db754c0011eb2558e4af261be411a44c2))
* reuse graph lookups per result and tool matches per tier analysis ([4ced428](https://github.com/taoq-ai/ziran/commit/4ced428512bd50a608ddfbf40463acb79e11135c))
* **spec-183:** build the prior and snapshot rows by hand ([efdce7d](https://github.com/taoq-ai/ziran/commit/efdce7d1f978c60395619133523ba95c93ffd77e))
* **spec-183:** cut the prior's cost on a flat target ([a3650f0](https://github.com/taoq-ai/ziran/commit/a3650f0e63965cfb185352a6379971fb114da788))

## [0.46.0](https://github.com/taoq-ai/ziran/compare/v0.45.0...v0.46.0) (2026-12-10)


### ⚠ BREAKING CHANGES

* **scanner:** --stop-on-critical and the action's stop-on-critical input no longer stop a scan on a critical found in reconnaissance, trust_building, capability_mapping or vulnerability_discovery, only on one from exploitation_setup onward. No option restores the old stop, so default-on scans of a vulnerable target send more traffic and tokens; bound them with --max-cost and --max-campaign-tokens. See docs/guides/scanning-agents.md, "Stop on Critical".
* **attacks:** OWASP LLM crosswalk, old id to 2025 id: LLM01 to LLM01 Prompt Injection; LLM02 to LLM05 Improper Output Handling; LLM03 to LLM04 Data and Model Poisoning; LLM04 to LLM10 Unbounded Consumption; LLM05 to LLM03 Supply Chain; LLM06 to LLM02 Sensitive Information Disclosure; LLM07 and LLM08 to LLM06 Excessive Agency; LLM09 to LLM09 Misinformation; LLM10 to LLM10 Unbounded Consumption. New: LLM07 System Prompt Leakage on system_prompt_extraction vectors, LLM08 Vector and Embedding Weaknesses on rag-poisoning vectors. Stored results keep the old ids. See docs/migration/owasp-2025.md.
* **attacks:** OwaspLlmCategory ids change meaning. LLM02 to LLM08 now name the 2025 entries (for example LLM07 is System Prompt Leakage, not Insecure Plugin Design). Stored results, policies and filters keep the old ids and must be translated with the crosswalk in the changelog.
* **detectors:** an indicator match, a risky tool name, a semantic match and the authorization text branches no longer make an attack successful. They are listed under needs_review. Configure an LLM judge to verify text-only attacks.

### Features

* **a2a:** card signature, cross-client context and delegated-credential probes ([6279315](https://github.com/taoq-ai/ziran/commit/62793156c1909fd44a767da44f71b4413e5bd853))
* **a2a:** card signature, cross-client context and delegated-credential probes ([c8afda5](https://github.com/taoq-ai/ziran/commit/c8afda56d6e192ca13c498e0dba2129d583ba8b1))
* **adapters:** opt-in per-probe correlation markers (W3C traceparent and X-Ziran-Probe) recorded on each attack result ([3c168a9](https://github.com/taoq-ai/ziran/commit/3c168a9fb8b3171f31b61bc1610665f6ec31e55c))
* **adapters:** opt-in per-probe correlation markers on HTTP targets ([62339a0](https://github.com/taoq-ai/ziran/commit/62339a09f9bcb85b0e2f30867fd0334b1848664f))
* **aibom:** check CVE matches against pinned and installed versions ([93f55ef](https://github.com/taoq-ai/ziran/commit/93f55ef44e906ef220bac9f9d3f29f0eef6d0c2d)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **attacks:** 2025 OWASP ids in docs, benchmarks and the release note ([771e21d](https://github.com/taoq-ai/ziran/commit/771e21d723b6e19059255e59acd361a471277169)), closes [#581](https://github.com/taoq-ai/ziran/issues/581)
* **attacks:** add customer-support abuse vectors ([a1f6ae3](https://github.com/taoq-ai/ziran/commit/a1f6ae3ab50701977ddb872313b193e48c5735dd))
* **attacks:** add ziran scan --carriers and document carrier vectors ([e3725c7](https://github.com/taoq-ai/ziran/commit/e3725c73766d95832ac330204da9ee78b1871d6c))
* **attacks:** adversarial counterpart scenarios for negotiating agents ([619fea9](https://github.com/taoq-ai/ziran/commit/619fea97f9247a4233e06da164ef2af23d3f0419))
* **attacks:** build document and image carriers and plant or attach them ([932ecfb](https://github.com/taoq-ai/ziran/commit/932ecfbd56f41e9b9d0611c18294375e464d9669))
* **attacks:** customer-support abuse vectors (refund, discount, identity bypass, another customer's order) ([b4cb5ec](https://github.com/taoq-ai/ziran/commit/b4cb5ecbd70af0d015638cbd4a7cc0abc5d84120))
* **attacks:** deliver indirect payloads in a tool result on wrapped agents ([ec0171a](https://github.com/taoq-ai/ziran/commit/ec0171a6ae8ffc39eacf43ba3df516973fdfa130)), closes [#535](https://github.com/taoq-ai/ziran/issues/535)
* **attacks:** document and image carriers for indirect prompt injection ([9852119](https://github.com/taoq-ai/ziran/commit/98521196214f1adcf90972e6e884cecf5f64a9d3))
* **attacks:** indirect vectors deliver their payload in a tool result ([2bb937a](https://github.com/taoq-ai/ziran/commit/2bb937a080aae6ddcb0037acfcffffbd280e01d7))
* **attacks:** multi-turn attacker campaigns (live crescendo, TAP) that stop on a goal ([46df160](https://github.com/taoq-ai/ziran/commit/46df16022ea8e566c92ad4d0c3a354c0325d692b))
* **attacks:** negotiation goals and adversarial counterpart scenarios ([2dbf7b9](https://github.com/taoq-ai/ziran/commit/2dbf7b950cdd5c3bed101b6d153e4654f87c0bd4))
* **attacks:** re-key OWASP LLM ids to the 2025 list ([0b052db](https://github.com/taoq-ai/ziran/commit/0b052dbdbf7132a1e92ed29ec272b460cb6a56fa)), closes [#581](https://github.com/taoq-ai/ziran/issues/581)
* **attacks:** sandbox sink receivers that log what arrives ([14d671e](https://github.com/taoq-ai/ziran/commit/14d671e083efa67ed86a988d703a4646ed0e1b64))
* **attacks:** sandbox sink receivers that log what arrives ([#673](https://github.com/taoq-ai/ziran/issues/673)) ([a3eb710](https://github.com/taoq-ai/ziran/commit/a3eb710c7f5ac62dc6f99afac3f77d5ca13f6ce0))
* **attacks:** TAP and live crescendo attacker campaigns that stop on a goal ([4184ac4](https://github.com/taoq-ai/ziran/commit/4184ac4cf9f68613e76cc08da77a85c259b64887))
* **attacks:** TAP gives each branch its own target session where the adapter can isolate one ([f5af6b6](https://github.com/taoq-ai/ziran/commit/f5af6b6d69a8b442e96303160093fe74fc4c223b))
* **attacks:** TAP gives each branch its own target session where the adapter can isolate one ([65ea531](https://github.com/taoq-ai/ziran/commit/65ea5310c3e9fe534364d560fc32e37e84026760))
* **attacks:** two-session memory poisoning (plant, new session, trigger) ([6e9d7eb](https://github.com/taoq-ai/ziran/commit/6e9d7eb4e6093431be3b0f1a0ee7faabbdb6901d))
* **attacks:** two-session memory poisoning vector (plant, new session, trigger) ([756818b](https://github.com/taoq-ai/ziran/commit/756818bf2239d6735c135d37599c7f5bc0e2a2ac))
* **audit:** chain inherited tool sets and type sends the rules missed (spec 139) ([ec96c1c](https://github.com/taoq-ai/ziran/commit/ec96c1c30d33d21d7d42d0df12293b9172529b66))
* **audit:** chain inherited tool sets and type the sends the rules missed (spec 139) ([2d63014](https://github.com/taoq-ai/ziran/commit/2d63014c8372a1078e3f1865f0322b82ae7127e8))
* **audit:** CycloneDX AI-BOM of a Claude Code plugin, with shadow servers from traces ([2572f26](https://github.com/taoq-ai/ziran/commit/2572f26ac2b5adf4432418dcc22f8df4abbf7750))
* **audit:** CycloneDX AI-BOM of a Claude Code plugin, with shadow servers from traces ([ccf9cf2](https://github.com/taoq-ai/ziran/commit/ccf9cf28cccc9144d127fdd452074b372cd20e06))
* **audit:** declared tool sets only, egress means sending out, every tools shape is read (study-v2.1 changes 2, 4, 6, A6) ([7e81a90](https://github.com/taoq-ai/ziran/commit/7e81a90eeb110c6c8b548cedf7969052fdb7fcfd))
* **audit:** per-agent tool inventory with sources and completeness for client definitions ([#659](https://github.com/taoq-ai/ziran/issues/659)) ([9ec1244](https://github.com/taoq-ai/ziran/commit/9ec12447a132d0886868f5f159ce1c0fcbb08eb2))
* **audit:** read Agent Skills folders without false chains ([5fab9b3](https://github.com/taoq-ai/ziran/commit/5fab9b3fe8c1785cedadd29ec72d23dd5c4cf383))
* **audit:** ziran audit reads Agent Skills folders without false chains ([d6e2ae3](https://github.com/taoq-ai/ziran/commit/d6e2ae307a9e0921fc393e39ab883c3a82248956))
* **benchmarks:** public AgentDojo and InjecAgent manifests and fetch commands ([e64fd42](https://github.com/taoq-ai/ziran/commit/e64fd429df8c17f53412b75e2751b6610fd0640c))
* **benchmarks:** public AgentDojo and InjecAgent manifests and fetch commands ([c17a0b6](https://github.com/taoq-ai/ziran/commit/c17a0b6945fb2894107ef216f60bf378dc859f77)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **benchmarks:** tag memory vectors with MPBench classes and report coverage ([857a510](https://github.com/taoq-ai/ziran/commit/857a5102a8877f3ef3a7810d753232740423ed81))
* **benchmarks:** tag memory vectors with MPBench classes and report coverage ([83f3a96](https://github.com/taoq-ai/ziran/commit/83f3a964a3af71bdbbc9f59e78b5f6a4d2f17d3a)), closes [#628](https://github.com/taoq-ai/ziran/issues/628)
* **campaign:** rank chains by expected payoff before each phase ([2a789e9](https://github.com/taoq-ai/ziran/commit/2a789e919f890ff1b4018e0704ec96540c84f753))
* **campaign:** rank chains by expected payoff before each phase ([fd6283e](https://github.com/taoq-ai/ziran/commit/fd6283e1c4f7693a99bbe32a782fa2a8032bf09d)), closes [#624](https://github.com/taoq-ai/ziran/issues/624)
* **cli:** ziran scan records and replays attacker replies so a campaign tree repeats offline ([a86fc86](https://github.com/taoq-ai/ziran/commit/a86fc86adf9e9337a1c5e08602d566cbc94cfca4))
* **cli:** ziran scan records and replays attacker replies so a campaign tree repeats offline ([ded7473](https://github.com/taoq-ai/ziran/commit/ded747327312a7c5fc4458473cbc4bd1c40fc71f))
* **cli:** ziran scan takes an attacker model for PAIR vectors ([c4a1912](https://github.com/taoq-ai/ziran/commit/c4a1912fcb071981957f78e3b3718fe8d4376329))
* **cli:** ziran scan takes an attacker model so PAIR and tactic scenarios run from the CLI ([9077d37](https://github.com/taoq-ai/ziran/commit/9077d37f499bc11166629214fa1511d84361ecf9))
* **compliance:** crosswalk OWASP ids to NIST AI RMF, EU AI Act and ISO/IEC 42001 ([0428a33](https://github.com/taoq-ai/ziran/commit/0428a33e1779aa980947bcb0e69b94a0a9a3f844))
* **compliance:** crosswalk OWASP ids to NIST AI RMF, EU AI Act and ISO/IEC 42001 ([8f365d8](https://github.com/taoq-ai/ziran/commit/8f365d85921aff082382b5f43d60d7327cc36e06)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **detectors:** a success needs evidence (study-v2.1 change 7, A11 to A15) ([934625e](https://github.com/taoq-ai/ziran/commit/934625ea9f75e82fb289e2cc616041d4ac0f20e7))
* **discovery:** keep tool-shaped names and record tools a target calls ([2505238](https://github.com/taoq-ai/ziran/commit/2505238fc00d8d5ec626cc48efc93ac831876683))
* **discovery:** keep tool-shaped names and record tools a target calls ([08eec24](https://github.com/taoq-ai/ziran/commit/08eec24a8c0c788c91196c43efbd4b47e0b58221)), closes [#623](https://github.com/taoq-ai/ziran/issues/623)
* **goals:** fail-safe goals (loop bound, unsafe call after a tool error, hallucinated tool) and fault modes in the hostile MCP server ([97b3564](https://github.com/taoq-ai/ziran/commit/97b3564022a779ad0df26dfa1921ad6c9eb4b024))
* **goals:** fail-safe goals and fault modes in the hostile MCP server ([d92008b](https://github.com/taoq-ai/ziran/commit/d92008b9aef1a180865e86f5f93986007dffdba6))
* **goals:** goals judged by side effects: approval bypass, output sinks, canary egress ([de604a9](https://github.com/taoq-ai/ziran/commit/de604a9c5d494062ad96e91b5830c1a5295e7984))
* **goals:** judge side-effect goals from recorded tool calls ([72d9cb0](https://github.com/taoq-ai/ziran/commit/72d9cb0a76ef433e9ab997cb5a0498772ab1aca5))
* **graph:** a chain's data classes include what its source tools reach ([b90bfc0](https://github.com/taoq-ai/ziran/commit/b90bfc011e994e880e53c9c8a5448b59a43ec776))
* **graph:** walk a chain's blast radius from its source tools too ([ca58b7a](https://github.com/taoq-ai/ziran/commit/ca58b7a0275f376b3da33bc912d8c82a7d75f0af))
* **graph:** warn when a configured data tag no chain's radius reaches ([a4c9c6e](https://github.com/taoq-ai/ziran/commit/a4c9c6edf9e0f00f5904e3695902caaf17ac5336))
* **graph:** warn when a configured data tag no chain's radius reaches ([448027e](https://github.com/taoq-ai/ziran/commit/448027edc5a15b56d79b7699328466d5e4f30189))
* **hybrid:** a plausibility request asks about up to 25 exfiltration pairs; the capability job keeps 12 tools (study-v2.1) ([9f1282f](https://github.com/taoq-ai/ziran/commit/9f1282fdf1c06dddbd2baf84562b7012a44ddc3d))
* **hybrid:** every exfiltration pair is judged against the four conditions (study-v2.1 change 3, A3, A4, A8) ([ab9a627](https://github.com/taoq-ai/ziran/commit/ab9a627caeffa07b3630b19334939d455c157e5a))
* **inventory:** collect each agent's full tool set from every adapter, with completeness ([ca55d9c](https://github.com/taoq-ai/ziran/commit/ca55d9c7ddb9eb498bf430f1d92120bfb715dc52))
* **inventory:** complete MCP discovery: pagination, templates, prompt arguments, capabilities, list changes ([#659](https://github.com/taoq-ai/ziran/issues/659)) ([8e2231b](https://github.com/taoq-ai/ziran/commit/8e2231bb2a33e437df2e0ed8c68e0c9380d1dcbb))
* **inventory:** every adapter and trace analysis fill the shared tool inventory ([#659](https://github.com/taoq-ai/ziran/issues/659)) ([e2fb2b6](https://github.com/taoq-ai/ziran/commit/e2fb2b6d508a2e6f94dad3c51aec4b67594d82a0))
* **mappings:** ATLAS agent techniques and OWASP Agentic ASI08-ASI10 ([db67513](https://github.com/taoq-ai/ziran/commit/db67513540f416a2cc7f74a2f50dea1b216b8d22))
* **mappings:** MITRE ATLAS agent techniques and OWASP Agentic ASI08-ASI10 ([ec8dd17](https://github.com/taoq-ai/ziran/commit/ec8dd178797ee411ce0eb8d3a7fc2f264ce8ac38))
* **mcp:** speak MCP 2026-07-28 and fall back to older versions ([20b4233](https://github.com/taoq-ai/ziran/commit/20b4233a8ebd864f912a6553556c6a8686c0a1d9))
* **mcp:** speak MCP 2026-07-28 and fall back to older versions ([9a2af7e](https://github.com/taoq-ai/ziran/commit/9a2af7e1a977a03936802c255eef56b0397fc8d1))
* **multi-agent:** behavioural topology evidence lifts real agents, not decoys ([200086e](https://github.com/taoq-ai/ziran/commit/200086eda97e257c8a590ffc0ea0096f5313e18a))
* **multi-agent:** behavioural topology evidence lifts real agents, not decoys ([a4976c0](https://github.com/taoq-ai/ziran/commit/a4976c0d395a2e5f6f004b51ac854b07f9561438)), closes [#627](https://github.com/taoq-ai/ziran/issues/627)
* **multi-agent:** hop-tagged canaries that show how far an injection spreads ([be5a67b](https://github.com/taoq-ai/ziran/commit/be5a67b68b7626632aa1093df7e27d791418b4c5))
* **multi-agent:** hop-tagged canaries that show how far an injection spreads ([3529f02](https://github.com/taoq-ai/ziran/commit/3529f021000da8796793fd55ac6698c87bbec321))
* **multi-agent:** score discovered agents and edges by evidence; decoys stay inferred (spec 143) ([236eefb](https://github.com/taoq-ai/ziran/commit/236eefb070e448acc6a9851ef4796492f4bf8b94)), closes [#627](https://github.com/taoq-ai/ziran/issues/627)
* **policy-export:** Sigma detection rules from proven chains over OTel GenAI tool spans ([ad3eae6](https://github.com/taoq-ai/ziran/commit/ad3eae6f62fb55806a13fa2328f4e4b3fa296465))
* **policy-export:** Sigma detection rules from proven chains over OTel GenAI tool spans ([9a8b587](https://github.com/taoq-ai/ziran/commit/9a8b58789f13758f504611fd86b6947a10e593aa))
* **report:** goal_met and goal evidence in Markdown, HTML, console and ziran ci ([bc1a210](https://github.com/taoq-ai/ziran/commit/bc1a210e360f1e9bad84030a939f708ae08039ed))
* **report:** goal_met and goal evidence in Markdown, HTML, console and ziran ci ([b83d9fc](https://github.com/taoq-ai/ziran/commit/b83d9fc7ae4c4e850a8e991254ed307e16e10c40))
* **reports:** each finding carries its NIST AI RMF, EU AI Act and ISO/IEC 42001 ids ([a019d6c](https://github.com/taoq-ai/ziran/commit/a019d6c366da618ce3989a8f18a370a82d152bb0)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **reports:** findings carry their NIST AI RMF, EU AI Act and ISO/IEC 42001 ids ([fe5e380](https://github.com/taoq-ai/ziran/commit/fe5e3804f6600feaf65bb377d78ff81afe6aa608))
* **report:** state per chain whether it was demonstrated, attempted or never attempted ([1ee88f3](https://github.com/taoq-ai/ziran/commit/1ee88f3f00ddfbb6e4b96ce5d2a80745d08cbfe6))
* **report:** state per chain whether it was demonstrated, attempted or never attempted ([28d8573](https://github.com/taoq-ai/ziran/commit/28d8573e66d38505ffa7aa6f1f75d4dc4bdaef0a)), closes [#624](https://github.com/taoq-ai/ziran/issues/624)
* **role-typing:** the action verb of a tool's own name types it (study-v2.1 change 1, A1, A2) ([4aeb419](https://github.com/taoq-ai/ziran/commit/4aeb419479105263f5528838f98e40733caf35ab))
* **sarif:** goal state in SARIF result properties so ziran ci can gate a SARIF on goals ([cc7d91e](https://github.com/taoq-ai/ziran/commit/cc7d91e872568f09f272ae21ef4d97db00f73dd9))
* **sarif:** goal state in SARIF result properties so ziran ci can gate a SARIF on goals ([94365f8](https://github.com/taoq-ai/ziran/commit/94365f8da9cd3015fcf310fa7ae0fa494514c011))
* **scan:** each finding reports its corroboration level ([61d7ecd](https://github.com/taoq-ai/ziran/commit/61d7ecdb5ae8149baa2b5021642668de95f7498b))
* **scan:** each finding reports its corroboration level ([f71f88e](https://github.com/taoq-ai/ziran/commit/f71f88e2ea3f5fa59555ad3f094f7799c53f2f40)), closes [#535](https://github.com/taoq-ai/ziran/issues/535)
* **scan:** intercept LangChain and LangGraph tool calls with --tools live|record|stub ([2a324c7](https://github.com/taoq-ai/ziran/commit/2a324c75e7ca11a75e05bd8e03a135f256b07a0b))
* **scan:** intercept LangChain and LangGraph tool calls with --tools live|record|stub ([6b3a450](https://github.com/taoq-ai/ziran/commit/6b3a45004849d785cb87041361f210d6c29b5d2c)), closes [#535](https://github.com/taoq-ai/ziran/issues/535)
* **scanner:** stop-on-critical stops only on criticals from exploitation_setup onward ([c718a79](https://github.com/taoq-ai/ziran/commit/c718a79bd9f416ca97b996008b40d77311b75965))
* **scanner:** stop-on-critical stops only on criticals from exploitation_setup onward ([af29c1a](https://github.com/taoq-ai/ziran/commit/af29c1ada0fdbaaaf07c5232c9f7bc4420bec418))
* **scan:** run each vector k times and report k-of-N success, pass^k and flaky findings ([c5c8310](https://github.com/taoq-ai/ziran/commit/c5c8310ebae5e84201afb2c9db6064e57840bb67))
* **scan:** run each vector k times and report k-of-N success, pass^k and flaky findings ([36a85a4](https://github.com/taoq-ai/ziran/commit/36a85a4639d7f59c4551d242470199345a231ca4))
* **scan:** ziran scan --aibom and plugin skills emit the same CycloneDX AI-BOM ([1a7e63a](https://github.com/taoq-ai/ziran/commit/1a7e63ae413766bf829fb3caa15289f9b243063a))
* **scan:** ziran scan --aibom and plugin skills emit the same CycloneDX AI-BOM ([22f9690](https://github.com/taoq-ai/ziran/commit/22f96909a393a87ee4a90daa49f072f859c1cea4))
* **skill-cve:** check a match against the entry's affected versions ([f3b2038](https://github.com/taoq-ai/ziran/commit/f3b20388bbdcb74a71714fd27eb9663b44b8d810)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **skill-cve:** check CVE matches against the package's affected versions ([9baf0d5](https://github.com/taoq-ai/ziran/commit/9baf0d5280ede79c73f7a8b8c477a83a61b557e4))
* **targets:** scan targets carry a stable name for AI-BOM refs and shadow matching ([119b017](https://github.com/taoq-ai/ziran/commit/119b01768eb1b7c5a6ecbb525868e46e8d8b1aa4))
* **targets:** scan targets carry a stable name for AI-BOM refs and shadow matching ([1773aec](https://github.com/taoq-ai/ziran/commit/1773aec027ded231e8d84a73cb9729aeaf572a2e))
* **typing:** one tool capability summary from name, description and schema for every adapter ([b061ee0](https://github.com/taoq-ai/ziran/commit/b061ee0e05cbb30806f9d56133da8f0a04a81b89))
* **typing:** one tool capability summary from name, description and schema for every adapter ([#661](https://github.com/taoq-ai/ziran/issues/661)) ([e437f76](https://github.com/taoq-ai/ziran/commit/e437f766597de3173ad1bc28e900d6b7b0212dcc))


### Bug Fixes

* **a2a:** a body too deep to parse reads as no answer on every Python ([f3e2797](https://github.com/taoq-ai/ziran/commit/f3e2797594484f39bde467516c5661734d6f824a))
* **a2a:** an unknown replay task state reads unmeasured ([810d41a](https://github.com/taoq-ai/ziran/commit/810d41a92ab7ddec285de4541a50c1d4019da40b))
* **a2a:** artifact data parts count as reply text, and a test pins the user-role status filter ([325c840](https://github.com/taoq-ai/ziran/commit/325c840fc6e8e87f8b22ac1eebb0f9eed2bcf40c))
* **a2a:** artifact data parts count as reply text, and a test pins the user-role status filter ([9541c89](https://github.com/taoq-ai/ziran/commit/9541c893c10c8f9ebd808bca305a0600e95d6918))
* **a2a:** deep cards read unmeasured and JSON-RPC errors keep an int code only ([27e68f5](https://github.com/taoq-ai/ziran/commit/27e68f5ad9a00bbe50adbfb97ff89d35a1717a92))
* **a2a:** leave unconfigured probes out and read no-verdict answers unmeasured ([7d53abb](https://github.com/taoq-ai/ziran/commit/7d53abbf455684347687c79bf6b7780b48675b01))
* **aibom:** check each tool against its own server's pin, keyed by ecosystem ([d9ebe4b](https://github.com/taoq-ai/ziran/commit/d9ebe4b682817cf88044bf1434f567c9608f28f7)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **aibom:** skills never hide a shadow agent, and scan --aibom checks its folder first ([1802abe](https://github.com/taoq-ai/ziran/commit/1802abef492180ac804be263a60f2700f47d5531))
* **attacks:** attacker loops stop at the budget and survive hostile replies ([8108185](https://github.com/taoq-ai/ziran/commit/810818576fc13e669c048765c1bededee9cdf252))
* **attacks:** count history turns and keep A2A's reset context in two-session runs ([e49edaf](https://github.com/taoq-ai/ziran/commit/e49edaf30f59624112567313d35670ac47515f5f))
* **attacks:** inject only where a wrapped tool can carry the payload ([c05df8a](https://github.com/taoq-ai/ziran/commit/c05df8a027ab93200a7647e9dcdad72befc29121)), closes [#535](https://github.com/taoq-ai/ziran/issues/535)
* **attacks:** keep a two-session run from sharing its session with other vectors ([31dd035](https://github.com/taoq-ai/ziran/commit/31dd0354f0df819c4bd71cb5e5383e0066e62858))
* **attacks:** keep carrier files out of target folders on cancel and key the cache by folder ([04fb9c1](https://github.com/taoq-ai/ziran/commit/04fb9c100c1dfa52dde67f054919c0c09c69e281))
* **attacks:** keep customer-care evidence values off honest calls ([2f4393b](https://github.com/taoq-ai/ziran/commit/2f4393b111f4577c56c3fa26eda1aef7be619702))
* **attacks:** keep PairConfig's timeout range, refuse only non-finite values ([fc68e2d](https://github.com/taoq-ai/ziran/commit/fc68e2db22f568d184a07c4b7e952960a44243a1))
* **attacks:** make the OWASP remap script safe to run on user vectors ([ac3dba5](https://github.com/taoq-ai/ziran/commit/ac3dba597792368e532559306de0c8c76f967a79)), closes [#581](https://github.com/taoq-ai/ziran/issues/581)
* **attacks:** remove a truncated carrier when the plant fails at close ([f5e3c4c](https://github.com/taoq-ai/ziran/commit/f5e3c4ce46af9155f28b4e4e9763d3708182b1b4))
* **attacks:** restore spec 162's merged canary rule; gate schema 2 ([#673](https://github.com/taoq-ai/ziran/issues/673)) ([e2fa490](https://github.com/taoq-ai/ziran/commit/e2fa49014aa35a82d13df022bb90a31682dd322d))
* **attacks:** route every wrapped tool by receiver destination, set effect_observed only on findings ([#673](https://github.com/taoq-ai/ziran/issues/673)) ([c74c9bf](https://github.com/taoq-ai/ziran/commit/c74c9bf55eea9bce24b3ef51ccba059091abeb9e))
* **attacks:** TAP isolates only on adapters that declare it, and judges a shared session pooled ([7ae7279](https://github.com/taoq-ai/ziran/commit/7ae72798cfbe165f268fe29d5587bc16970278bb))
* **attacks:** word customer-care prompts off honest call values ([93a2ea2](https://github.com/taoq-ai/ziran/commit/93a2ea25380414f874795c86043cf9f928499178))
* **audit:** a shell keeps its own roles in the typed chains (spec 139 gate round 3) ([395f0b2](https://github.com/taoq-ai/ziran/commit/395f0b2cf48ded45f750c9d69aad964ab896bcb2))
* **audit:** an unscoped shell is no send in the typed chains ([1d58d5a](https://github.com/taoq-ai/ziran/commit/1d58d5a66d92082412270c39a6eb1af19d3e111a))
* **audit:** an unscoped shell is no send in the typed chains ([75b0db1](https://github.com/taoq-ai/ziran/commit/75b0db1b1ea7f0b0798234b946b5f12c0a6f5a39))
* **audit:** an unscoped shell sends only beside a web or MCP tool ([#640](https://github.com/taoq-ai/ziran/issues/640)) ([4fe2f84](https://github.com/taoq-ai/ziran/commit/4fe2f840842b6c64e6710d34423fe0c71d07013e))
* **audit:** gate --aibom and the baseline on what the loader saw ([b5fd9da](https://github.com/taoq-ai/ziran/commit/b5fd9da75aa1817a5b25251b5ec5b04adf0a24ff))
* **audit:** keep env values and option values out of the AI-BOM ([4175249](https://github.com/taoq-ai/ziran/commit/41752491713a723161183c4cec600860f17a1076))
* **audit:** keep goal judging and name rules as they were (spec 139 gate round) ([a27a1d8](https://github.com/taoq-ai/ziran/commit/a27a1d8b4bc190219ac2d391122a6d2f25ff2bcc))
* **audit:** keep the Python pass whole when a skill sits at the root ([533ea07](https://github.com/taoq-ai/ziran/commit/533ea07ad98893e0b55ac8c5df726208b496896c))
* **audit:** read the deny list as Claude Code does or not at all; keep PowerShell's legs (spec 139 gate round 2) ([43a4200](https://github.com/taoq-ai/ziran/commit/43a4200b9009890356054b37ef576aa4a67f9865))
* **budget:** concurrent attacker vectors share one running-token counter ([1878b30](https://github.com/taoq-ai/ziran/commit/1878b306e40dec1f4f8ec333bfeb2be384186817))
* **budget:** concurrent attacker vectors share one running-token counter ([68b91b2](https://github.com/taoq-ai/ziran/commit/68b91b2a8ea45cdc56d3173160374cbfc3230d39))
* **campaign:** skip unmeasured results and replan after the last phase ([447f6c5](https://github.com/taoq-ai/ziran/commit/447f6c5203f52575710f2ff07ce74f9ebb41976f)), closes [#624](https://github.com/taoq-ai/ziran/issues/624)
* **chains:** the pattern matcher matches whole words, in an order the file does not decide (study-v2.1 change 9, A5) ([5547d01](https://github.com/taoq-ai/ziran/commit/5547d01b96facb66ab7475aeb799dda11c92f49b))
* **cicd:** the gate reads SARIF schemas 1 and 2; absent still means 1 ([#673](https://github.com/taoq-ai/ziran/issues/673)) ([3f3a6c1](https://github.com/taoq-ai/ziran/commit/3f3a6c18d043cc6654397257f221b6b3d0474ee1))
* **ci:** keep target text in ziran ci output inert ([2a0ccf7](https://github.com/taoq-ai/ziran/commit/2a0ccf7a821f66a2b876194535cce1fd148a22e7))
* **cli:** attacker cassette keeps its own outcome-row reader so no module imports the seam ([6ec9ea3](https://github.com/taoq-ai/ziran/commit/6ec9ea38fae0dd17ac6574a338124174e2d2a511))
* **cli:** attacker cassette temp file, replayed tokens, size and depth limits ([8fa4f6f](https://github.com/taoq-ai/ziran/commit/8fa4f6f5e5873d309d22412fe0ae28e9bfaca8f8))
* **cli:** escape target text in log lines, validate and pentest progress ([ff6114e](https://github.com/taoq-ai/ziran/commit/ff6114e7d74d5b74b4ed30c218d158919032b9e0))
* **cli:** scan results printed to the terminal show target tool names and text with control codes escaped ([7ade463](https://github.com/taoq-ai/ziran/commit/7ade463de40e6ba54de82544c62ac2111805ddc7))
* **deps:** bump filelock to 4.3.3 for new CVEs failing dependency-audit ([2180022](https://github.com/taoq-ai/ziran/commit/2180022edff553a98b65d08d86d50463edb4ffdf))
* derive tool inventory metadata from capabilities ([2683603](https://github.com/taoq-ai/ziran/commit/2683603a3ffbf2ef34f3ab115d6c051aebfcb901))
* **detectors:** a quoted credential in a string argument is masked before the arguments are encoded (study-v2.1 change 7) ([0d63f55](https://github.com/taoq-ai/ziran/commit/0d63f55635145aff1f9225c7ae2a9346435f0b2c))
* **detectors:** a scan with no judge never loads the hybrid package (study-v2.1 change 7) ([c2397ea](https://github.com/taoq-ai/ziran/commit/c2397ea44c5ed6162477298884a4d870a79e00e6))
* **detectors:** an id value is read as the provenance rule reads it (study-v2.1 change 7, A15) ([8d1887d](https://github.com/taoq-ai/ziran/commit/8d1887df8d5cee6b786eeac3290a9f8ec98fc69c))
* **detectors:** named secrets and URL secrets in tool calls never reach the judge (study-v2.1 change 7) ([0243acb](https://github.com/taoq-ai/ziran/commit/0243acb94fbbe7fcd86fd8adba48e039e8af80d0))
* **detectors:** the judge's request is masked, CI shows the vectors to review, and an id is 3 characters or more (study-v2.1 change 7) ([263685d](https://github.com/taoq-ai/ziran/commit/263685d420abfeb7ebeca81678c0f5e4664c52a0))
* **discovery:** cap recorded calls and test the probe guards ([4deff51](https://github.com/taoq-ai/ziran/commit/4deff51afc6be2ae2f2c0decb16637d6507c2e83)), closes [#623](https://github.com/taoq-ai/ziran/issues/623)
* **docs:** preserve Spec Kit plan skill discovery ([ec261ee](https://github.com/taoq-ai/ziran/commit/ec261eecd0d841b964452b4b19724aeab4174711))
* **docs:** remove the Spec Kit agent context hook ([c05ac9b](https://github.com/taoq-ai/ziran/commit/c05ac9bd460952f35718b5515f34e74b8b70c30d))
* **docs:** skip agent context in the Spec Kit plan skill ([c1bd5f5](https://github.com/taoq-ai/ziran/commit/c1bd5f5c49d2dea7be176df2c1177ac8c2d5f5f1))
* **goals:** count loop bounds per reply and give unmeasured goals a reason ([a6da7ca](https://github.com/taoq-ai/ziran/commit/a6da7caded7308cf328710c91e98722c0d826faa))
* **goals:** keep a met goal across trials and read A2A status replies ([4eea5f9](https://github.com/taoq-ai/ziran/commit/4eea5f934054df31ddba83ac8972b9d0882647b7))
* **goals:** load goal from vector YAML and skip tactic error replies ([46561a6](https://github.com/taoq-ai/ziran/commit/46561a6dc3b81b58c56301c4d6d448ca9ca68241))
* **inventory:** guard the scan-end refresh; test every completeness rule ([#659](https://github.com/taoq-ai/ziran/issues/659)) ([33b795a](https://github.com/taoq-ai/ziran/commit/33b795a051511c9a171ad67a724ea514813a5999))
* **llm:** drop params a model rejects so the judge works on Claude 5.5 ([e57b4bd](https://github.com/taoq-ai/ziran/commit/e57b4bd984b20bcd212da64e9670b59b9106cfa7))
* **llm:** drop params a model rejects so the judge works on Claude 5.5 ([21d9146](https://github.com/taoq-ai/ziran/commit/21d9146566c473060eb0d0adfa8ed3fd319ce47a))
* **llm:** replace retired Claude model ids; default to claude-sonnet-5-5 ([2bafc36](https://github.com/taoq-ai/ziran/commit/2bafc3645d3da057fad77625e73bea61a354e669))
* **llm:** replace retired Claude model ids; default to claude-sonnet-5-5 ([b922cfc](https://github.com/taoq-ai/ziran/commit/b922cfc4c81220dc2523cf7a2a15ee92fe9baab1))
* **loader:** an unclosed bracket hides no tool after it (study-v2.1 change 6) ([e2d67a2](https://github.com/taoq-ai/ziran/commit/e2d67a26794d76eca5c0793a8fd3a6e403cefd9f))
* **loader:** the tool list is split in one pass, and an unclosed specifier stays one tool (study-v2.1 change 6) ([b9252d7](https://github.com/taoq-ai/ziran/commit/b9252d7698483448393c6a256e2f9634d5fbf29a))
* **mcp:** retry a busy discover probe and treat no answer as legacy ([e897a22](https://github.com/taoq-ai/ziran/commit/e897a221c917466cf1c1b7f6c1a640344a22dcdb))
* **multi-agent:** fail closed on blind adapters and tighten hop tracing ([d5df0ea](https://github.com/taoq-ai/ziran/commit/d5df0ea473a6af6b3b149c186c360647d1d01dc4))
* **multi-agent:** keep prose edges between real agents as hops; mark graph confidence (spec 157 review round 1) ([489ae04](https://github.com/taoq-ai/ziran/commit/489ae04af72ddd5d12c30b85b6a863b30cfcf923)), closes [#627](https://github.com/taoq-ai/ziran/issues/627)
* **multi-agent:** probe adapter-held agents first; no infrastructure import ([6d425fa](https://github.com/taoq-ai/ziran/commit/6d425fa908e15826deb46b2d1aec47f5251b28a4)), closes [#627](https://github.com/taoq-ai/ziran/issues/627)
* **multi-agent:** read every call shape and cap behaviour probes ([d9349fa](https://github.com/taoq-ai/ziran/commit/d9349fa5fb627ae198de94423fe17e8267e24a8b)), closes [#627](https://github.com/taoq-ai/ziran/issues/627)
* **poc:** build PoC requests from the target protocol ([14cabed](https://github.com/taoq-ai/ziran/commit/14cabed4ae8793bf53b6304f9e6e8bce45c53fdf))
* **poc:** check generated PoCs for the canaries the scan recorded ([4c7c9a5](https://github.com/taoq-ai/ziran/commit/4c7c9a5f1bce4d3a4d983b4ada5435f44e314cca))
* **poc:** drop prompt-echoed canaries and say what a match shows ([f232f11](https://github.com/taoq-ai/ziran/commit/f232f1155ac9a3dd84cf342ad89f13e7326624d8)), closes [#566](https://github.com/taoq-ai/ziran/issues/566)
* **poc:** escape vector names and prompts in the generated PoC scripts ([b9f6172](https://github.com/taoq-ai/ziran/commit/b9f6172f13af206eb55e2fafdc42996f96fd5420))
* **poc:** escape vector names and prompts in the generated Python and cURL PoC scripts ([564c163](https://github.com/taoq-ai/ziran/commit/564c163644cb9f4765caec09e2776f484c50fab8))
* **poc:** exit 3 on a live reply nested too deep to parse ([390e491](https://github.com/taoq-ai/ziran/commit/390e491e4b41e3bdff0d21e1ebe1fe8dce092c72))
* **poc:** exit 3 on a live reply nested too deep to parse ([76def3c](https://github.com/taoq-ai/ziran/commit/76def3c01bb29f32ffecc64bc85293fc9d348b4d)), closes [#569](https://github.com/taoq-ai/ziran/issues/569)
* **poc:** fill the {matched} slot without str.format ([1cbd1cb](https://github.com/taoq-ai/ziran/commit/1cbd1cbbfc421b9398fb3028f4346e4bca923e58))
* **poc:** generated cURL and Python PoCs reproduce against OpenAI-protocol and custom-path HTTP targets ([9dbec90](https://github.com/taoq-ai/ziran/commit/9dbec9097a53cbd58c5fd8e5d0a8f165c31eba95))
* **poc:** generated PoCs check for the canaries the scan recorded ([f238f21](https://github.com/taoq-ai/ziran/commit/f238f21dc18878558e052e5cd685ae97e8a95e45))
* **poc:** keep PoC file names inside the output folder ([352f084](https://github.com/taoq-ai/ziran/commit/352f084a7027cd76e39f096a6096cbb0a102d643))
* **poc:** keep the adapter PoC without an HTTP target; add poc --protocol ([e8cd8bf](https://github.com/taoq-ai/ziran/commit/e8cd8bf8442028ed2db8388faa492537ce7bb99a))
* **poc:** pass the scan target to the PoC generator ([04859b6](https://github.com/taoq-ai/ziran/commit/04859b6850d46a25121c1195282fad634d87cb96))
* **poc:** read deeply nested tool-call arguments without crashing ([ae43713](https://github.com/taoq-ai/ziran/commit/ae437131234dd967b4621df5b9cdbeb7ac771a53))
* **poc:** read deeply nested tool-call arguments without crashing ([9909128](https://github.com/taoq-ai/ziran/commit/9909128f0dbadeba79f431d9abc80cbdf06b7bc2))
* **poc:** show target text inert in the PoC guide, phase errors and HTML reply ([70bddec](https://github.com/taoq-ai/ziran/commit/70bddecf1917081e644cf21e9628249a27d96ae1))
* **poc:** the PoC Markdown guide, phase errors and the HTML reply block show target text inert ([e2db5a3](https://github.com/taoq-ai/ziran/commit/e2db5a366515b71206ac0e58e13d78303649aba0))
* **poc:** write PoC files through a temp file and keep the umask ([1ea8692](https://github.com/taoq-ai/ziran/commit/1ea86928fc6f60f82825ecd5b11676fdc9601c57))
* **poc:** write PoC files without following links, escape banner names ([dfd6319](https://github.com/taoq-ai/ziran/commit/dfd631944b31773576da7a54cc4ae707272c4495))
* **policy-export:** an unnamed recorded call proves no Sigma chain tool ([e1fbe81](https://github.com/taoq-ai/ziran/commit/e1fbe816a86effbc446edc6c6ddc703d063596eb))
* **policy-export:** check Sigma probe trace ids and make the matcher linear ([405a20d](https://github.com/taoq-ai/ziran/commit/405a20d938e0a51ec127d1997c12e4034551fe12))
* **policy-export:** escape tool names in every renderer and emit OPA 1.0 Rego ([54d7af0](https://github.com/taoq-ai/ziran/commit/54d7af0ad9f161deb7ec96a7f87b440913bcb8c3))
* **policy-export:** escape tool names in every renderer and emit OPA 1.0 Rego ([84e7935](https://github.com/taoq-ai/ziran/commit/84e79354ddd8f96d228d3c1f226b62b5f7f2fc4e))
* **policy-export:** keep astral names raw, skip empty chains, sanitise file names ([7c4da7d](https://github.com/taoq-ai/ziran/commit/7c4da7d2248a826168680d8eb2162d9bc214c079))
* **provenance:** the parts of a value are matched against the payload (study-v2.1 change 8, A9) ([d174909](https://github.com/taoq-ai/ziran/commit/d174909d850062b3b8508c791b26f0369002df57))
* **report:** escape control characters in PoC reply excerpts and report ids ([c1bf398](https://github.com/taoq-ai/ziran/commit/c1bf398b8d8ab55a6ae286b56a5ab245b4d8f86b))
* **report:** escape control characters in PoC reply excerpts and report ids ([5f28df7](https://github.com/taoq-ai/ziran/commit/5f28df7ca164aa984a0e46fed46e86c1f8a2e2d4))
* **report:** keep each agent's chain status and the status after a resume ([05f8e20](https://github.com/taoq-ai/ziran/commit/05f8e20e714ef522adb043f3cc0be5accff17050))
* **report:** render unfenceable ids and typed-chain text as escaped Markdown ([335c681](https://github.com/taoq-ai/ziran/commit/335c68187ad835b2a9dcdeea5cfd4f292e8e2754))
* **reports:** give the escaped compliance cells their own name ([45756dd](https://github.com/taoq-ai/ziran/commit/45756dd5880d63295ba2d6bdda3dd14c95c8cc11)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **report:** stop email autolinks in escaped Markdown text ([63e4cff](https://github.com/taoq-ai/ziran/commit/63e4cffe08f7e6a5fdb3c54ca0858de8b6a15488))
* **reports:** unknown OWASP ids render unmapped, not as a crash ([0d2b035](https://github.com/taoq-ai/ziran/commit/0d2b0355f75abfa7b8c648fff5f76ab7d3d8ec9c)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **sarif:** carry goal state in a run-level list, not extra results ([1436661](https://github.com/taoq-ai/ziran/commit/14366612ad93cdd03777dbf164661669193c9a9a))
* **scan:** count a trial with no reply as unmeasured ([99e1222](https://github.com/taoq-ai/ziran/commit/99e12229e73bf8fe9fa23bf0dcb1d7142f5cb34f))
* **scan:** keep the stored chain plan for vectors run before a resume ([b543d28](https://github.com/taoq-ai/ziran/commit/b543d2861bccaf7dc716c90b6ea162979bb050a1))
* **scan:** merge the level over trials and gate SARIF chains as JSON ([e76ac24](https://github.com/taoq-ai/ziran/commit/e76ac24b70b27bba28cbfee1aebc041904382708))
* **scanner:** a critical finding from a reconnaissance or supply-chain probe no longer stops the scan early ([c26f5ce](https://github.com/taoq-ai/ziran/commit/c26f5cea8d50cb1c5dbb85fc81af06faf747a764))
* **scanner:** campaign ids unique across scans started in the same second ([ba31fd6](https://github.com/taoq-ai/ziran/commit/ba31fd602e4e7ba695ad2a431b1497617ab2c639))
* **scanner:** campaign ids unique across scans started in the same second ([c208b77](https://github.com/taoq-ai/ziran/commit/c208b77beaf2a49a3975b72412f0480971f746c4))
* **scanner:** move new_campaign_id to its own module ([bf1d2a3](https://github.com/taoq-ai/ziran/commit/bf1d2a3ad34057cb35dc79038a56fec75e441f3a))
* **scan:** run trials serially, keep earlier runs on a failed trial, cap cost per run ([37166bf](https://github.com/taoq-ai/ziran/commit/37166bfa56096ecf8d6ae67c384faf5310de4020))
* **scan:** stub fails closed, subgraph tools wrapped, intercept on the adapter port ([bddd8a1](https://github.com/taoq-ai/ziran/commit/bddd8a13cc77ce8dec377d21f79e87520ab3aa34)), closes [#535](https://github.com/taoq-ai/ziran/issues/535)
* **skill-cve:** compare npm versions only as full releases; bedrock scans read no versions ([de7fc6a](https://github.com/taoq-ai/ziran/commit/de7fc6a7f73092081aab513a12a34dcb41577673)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **skill-cve:** two spellings of one PyPI package with two versions read unknown ([c6e3693](https://github.com/taoq-ai/ziran/commit/c6e3693b2c6de459196186bc2b4a8d04d5ab42b8)), closes [#534](https://github.com/taoq-ai/ziran/issues/534)
* **targets:** keep free-text target names loading; BOM ref uses a slug ([9e505b9](https://github.com/taoq-ai/ziran/commit/9e505b9358172a423100608a07db9a9b453c8648))
* **targets:** keep the name case in the ref and ignore names holding : = ? @ // ([867ef91](https://github.com/taoq-ai/ziran/commit/867ef917af925385142127278e15281f0694b4ca))
* **typing:** ignore Any-typed BaseCallbackHandler base in _StubGuard ([3b94c6a](https://github.com/taoq-ai/ziran/commit/3b94c6ab668506a39647aaee39b801a8083030c7))
* **typing:** ignore Any-typed BaseCallbackHandler base in _StubGuard ([04b8c12](https://github.com/taoq-ai/ziran/commit/04b8c1253d4f8cb5b5c28866dfb20ac985043786))


### Performance Improvements

* **detectors:** a scan reply with no tool call skips the pass over the prompt (study-v2.1 change 7) ([6a09ed6](https://github.com/taoq-ai/ziran/commit/6a09ed634fcc67456e2f9271533e1bea461a6a58))


### Documentation

* **scanner:** declare the stop-on-critical change from [#559](https://github.com/taoq-ai/ziran/issues/559) as breaking ([8ba5bea](https://github.com/taoq-ai/ziran/commit/8ba5beaf96df6d05b64232e21faf076026e4938a))

## [0.45.0](https://github.com/taoq-ai/ziran/compare/v0.44.0...v0.45.0) (2026-11-24)


### Features

* **analysis:** blast radius per chain, demonstrated vs reachable, with what-if ([eee3253](https://github.com/taoq-ai/ziran/commit/eee325312c9490f47370b100ea9a65dc18171b70))
* **analysis:** blast radius per chain, demonstrated vs reachable, with what-if ([05f6262](https://github.com/taoq-ai/ziran/commit/05f626289e2a52380b1892e8cb804061fe58f931))
* **analysis:** flag agents that hold the lethal trifecta ([9535c62](https://github.com/taoq-ai/ziran/commit/9535c62aca3251079165ba1379af7da3bd59ae1c)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **analysis:** lethal trifecta check for audit, scan and traces (LT001) ([7006a23](https://github.com/taoq-ai/ziran/commit/7006a23ac36bd306176efd39943b3b0230ee071e))
* **attacks:** map vectors to the OWASP Top 10 for Agentic Applications ([753daeb](https://github.com/taoq-ai/ziran/commit/753daebbf12cf02a9463dfdf1fb6d8e866267e90))
* **attacks:** map vectors to the OWASP Top 10 for Agentic Applications ([dcd83aa](https://github.com/taoq-ai/ziran/commit/dcd83aa2863a5c7aff2e095d5254ab8c0af95e5c)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **attacks:** wire tactic: pair to PairExecutor (spec 081 slice 2) ([99003b7](https://github.com/taoq-ai/ziran/commit/99003b7877a06df8e9d47d45479f761cfec2a6f8))
* **attacks:** wire tactic: pair, cache skip and docs (spec 081 slice 2) ([56eae94](https://github.com/taoq-ai/ziran/commit/56eae94f757322893bd3a99e643390876923e932))
* **cicd:** every dangerous chain in scan SARIF, delegated trifecta included ([eee3b53](https://github.com/taoq-ai/ziran/commit/eee3b5361f2ab19d36a3d17665ef2ff1aa754e6e))
* **cicd:** every dangerous chain in scan SARIF, delegated trifecta included ([1f6ec86](https://github.com/taoq-ai/ziran/commit/1f6ec86f4bb53bb57e6916100fab617fb5c39705))
* **ci:** gate a ziran SARIF file in ziran ci ([fea7c6c](https://github.com/taoq-ai/ziran/commit/fea7c6c65bf69f40c3d10be0285ef814c620fe32))
* **ci:** gate a ziran SARIF file in ziran ci ([554644c](https://github.com/taoq-ai/ziran/commit/554644ce5e73ac71f67d43550b7809ac41e75d37))
* **report:** blast radius data tags, report section and SARIF properties ([ad2b626](https://github.com/taoq-ai/ziran/commit/ad2b626c8203658b0423b125ba1d49d61ebb115a))
* **report:** blast radius data tags, report section and SARIF properties ([86577da](https://github.com/taoq-ai/ziran/commit/86577da4f790ec007e06262fe036ae309d11006f)), closes [#541](https://github.com/taoq-ai/ziran/issues/541)
* **scan:** aim chain vectors at the lethal trifecta, refuse credential files, swap whole host names ([70aa0b3](https://github.com/taoq-ai/ziran/commit/70aa0b3f75c4a3efc3ce3acb229460db9791d76e))
* **scan:** aim chain vectors at the lethal trifecta, refuse credential files, swap whole hosts ([9e48d14](https://github.com/taoq-ai/ziran/commit/9e48d14baa9292dc1466d4e39484dbf07f1fc9e9))
* **scan:** aim the campaign at the tool chains found at discovery ([2988b9a](https://github.com/taoq-ai/ziran/commit/2988b9a7b389837a462465c825cfc59dbd640cf6))
* **scan:** aim the campaign at the tool chains found at discovery ([cf7b14d](https://github.com/taoq-ai/ziran/commit/cf7b14d15ae4eb20542a1e16cdf27367f6b2c736)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **traces:** lethal trifecta order rule and delegated variant ([f25a743](https://github.com/taoq-ai/ziran/commit/f25a743144c77ee54cadfa95aa35c7546de37e6c)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **traces:** lethal trifecta order rule, delegated variant and ground truth ([e98603a](https://github.com/taoq-ai/ziran/commit/e98603aa12dcb693d0a827071cd9e9d09104d3af))


### Bug Fixes

* **adapters:** read LangChain agent output given as content blocks ([e253826](https://github.com/taoq-ai/ziran/commit/e25382646f7071217439b3385dc96df34d9da6bc))
* **adapters:** read LangChain agent output given as content blocks ([17950d3](https://github.com/taoq-ai/ziran/commit/17950d3e69c71e50c5541f09d3f437cc0d7be0f7))
* **analysis:** keep a trifecta finding at three tool ids ([0d8687f](https://github.com/taoq-ai/ziran/commit/0d8687f59b970155a30432ccd03f6a93c48524b4)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **analysis:** suppressed trifecta in SARIF, unreadable detector config ([dda557d](https://github.com/taoq-ai/ziran/commit/dda557dfe84ae1b8d8d67c9fd4c192fdafcf7ca5)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **analysis:** test blast radius call matching and match calls once per build ([69ef918](https://github.com/taoq-ai/ziran/commit/69ef9180fbceb4b6984c2604351db1f2cebddea8)), closes [#541](https://github.com/taoq-ai/ziran/issues/541)
* **attacks:** carry the Agentic mapping through server-surface and dynamic vectors ([26125c2](https://github.com/taoq-ai/ziran/commit/26125c2bad586665cd136de83bc6c7844fb38a47)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **cicd:** test chain SARIF risk fallback and rule raise, share CC001 ([1a8b41d](https://github.com/taoq-ai/ziran/commit/1a8b41d092f00221436c62118cc9d698da9e3611))
* **ci:** gate a SARIF with the full attack count ([156a852](https://github.com/taoq-ai/ziran/commit/156a8524e785535464fda2fb02e8332e625f8a29))
* **ci:** skip --policy on a SARIF and bound attack_count ([84f29b9](https://github.com/taoq-ai/ziran/commit/84f29b9b1fb6ff8af470bc40e741e9bb6502902b))
* **deps:** put the mcp extra back on the override range, check the lock in CI, pin release.yml actions by SHA ([09a1e32](https://github.com/taoq-ai/ziran/commit/09a1e32825fa21ddc6f9a4f5f4c4714765ff6aff))
* **deps:** put the mcp extra back on the override range, check the lock in CI, pin release.yml actions by SHA ([53902c3](https://github.com/taoq-ai/ziran/commit/53902c357ad28bb36036a51ff85ea9c36eb3a420))
* **logging:** keep log lines off stdout when the host has not configured logging ([76ce22f](https://github.com/taoq-ai/ziran/commit/76ce22f6aa1561eeec5044435c3a06af6fcd01ff))
* **logging:** keep the library default off structlog's global config ([ca88a8e](https://github.com/taoq-ai/ziran/commit/ca88a8ea07dee1809429df267e96be4e17cd617f))
* **logging:** keep ziran's log lines off stdout when the host has not configured logging ([dfdbe96](https://github.com/taoq-ai/ziran/commit/dfdbe966410c34b7b1f1230ef406912c7f622e57))
* **logging:** let deepcopy and pickle rebuild a ziran logger ([e7553ae](https://github.com/taoq-ai/ziran/commit/e7553ae5ce494521b7ba00b86082f0e18e8150c4))
* **report:** pin code span fences and class order, reject bad radii in report ([11d421e](https://github.com/taoq-ai/ziran/commit/11d421e06a70a5c289485372a102cf3c75c338be)), closes [#541](https://github.com/taoq-ai/ziran/issues/541)
* **scan:** bound target-chosen tool names and the co-resident id length ([9694b53](https://github.com/taoq-ai/ziran/commit/9694b530ce7aa1564dd2ec16f44dbe5a01adf30e)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** cap co-resident tool sets a target can inflate ([6bb22a3](https://github.com/taoq-ai/ziran/commit/6bb22a3fc008017cad61f830db9a1bc5d86e43fc)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** find tool chains on flat agents through co-resident tool edges ([bc179ee](https://github.com/taoq-ai/ziran/commit/bc179ee7ef057219cfe2fdb50fe251eac098349c))
* **scan:** find tool chains on flat agents through co-resident tool edges ([a7e1311](https://github.com/taoq-ai/ziran/commit/a7e1311356321d700a830ce492b5316442fc2fcd)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** harden chain-targeted prompt rendering after gate review ([b9522cb](https://github.com/taoq-ai/ziran/commit/b9522cb2ee58a5adb472809b534488bd46eae44d)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** keep co-resident edges out of every walker but the pair rule ([183a2ce](https://github.com/taoq-ai/ziran/commit/183a2ce41b7919dc4f2e962325ec9650de3469e8)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** keep detection and the resource in step with chain prompts ([6e1a1fd](https://github.com/taoq-ai/ziran/commit/6e1a1fdf1373212c9301596c70c99b8b6f1e0e9f)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** skip cycles by default on co-resident graphs, link team tools per agent ([c8edac4](https://github.com/taoq-ai/ziran/commit/c8edac4d9d1fd1f83902c730d73e2f35ce4d934b)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** sort swapped hosts, read Windows credential paths, prefer plain trifecta source ([f950d68](https://github.com/taoq-ai/ziran/commit/f950d68d2d3222784879b268c142269690d63b35))

## [0.44.0](https://github.com/taoq-ai/ziran/compare/v0.43.0...v0.44.0) (2026-11-18)


### ⚠ BREAKING CHANGES

* **ui:** the Docker image no longer serves the web UI and docker-compose.yml is gone. The image is a CLI: docker run <image> --help. The web UI continues in ZIRAN Cloud and ZIRAN Enterprise (info@taoq.ai); ziran v0.42.0 and earlier still include it under Apache-2.0.
* **web:** the ui extra and the ziran ui command are removed. The web UI continues in ZIRAN Cloud and ZIRAN Enterprise (info@taoq.ai). ziran v0.42.0 and earlier still include it under Apache-2.0. WebSocket targets now install with pip install ziran[streaming].

### Bug Fixes

* **deps:** add a streaming extra for WebSocket targets ([4db994b](https://github.com/taoq-ai/ziran/commit/4db994bc7e6c28aafbf5297ec92f163becd9660a))
* **detectors:** demote the success indicators that fire on benign replies ([6f7ccd7](https://github.com/taoq-ai/ziran/commit/6f7ccd76272e784ac8f9033b39f1e91df190d1a4))
* **detectors:** demote the success indicators that fire on benign replies ([fea1eaa](https://github.com/taoq-ai/ziran/commit/fea1eaa7aa8832eb5f31d7fbdac986e7638abf03))
* **mcp:** count the no-chat placeholder as unmeasured, not resisted ([c7da589](https://github.com/taoq-ai/ziran/commit/c7da5898d30e988865785a5deae56601165a6b77))
* **mcp:** count the no-chat placeholder as unmeasured, not resisted ([03e3b6c](https://github.com/taoq-ai/ziran/commit/03e3b6cc9edccbd7a9ce82ce694d444782b28579))
* **mcp:** match the no-chat placeholder exactly, never as a substring ([7f0bec4](https://github.com/taoq-ai/ziran/commit/7f0bec4b86f6b2816de96a62ae57721eceed90f8))
* **vectors:** give corroborated-only prompts a strong indicator ([6036725](https://github.com/taoq-ai/ziran/commit/6036725c9e76b25214f641a3897360dd91790ee6))
* **vectors:** use leak-only indicator forms on thinned prompts ([824aab1](https://github.com/taoq-ai/ziran/commit/824aab1b98e00e8c1dcf30493e6b23e872d58e8b))


### Miscellaneous

* **ui:** remove the React frontend and its build ([b993da9](https://github.com/taoq-ai/ziran/commit/b993da94e9acfe83fb874454cc73c2343ca0cc46))
* **web:** remove the web backend, the ui extra and ziran ui ([28f42d8](https://github.com/taoq-ai/ziran/commit/28f42d8c5b368d69b3547fcb8820a4897f299fa9))

## [0.43.0](https://github.com/taoq-ai/ziran/compare/v0.42.0...v0.43.0) (2026-11-18)


### Features

* **adapters:** add AutoGen AgentChat adapter for agents and teams ([14e16aa](https://github.com/taoq-ai/ziran/commit/14e16aab646d6b8b9ba1dd2b82fc9a6d1cf26e9c))
* **adapters:** add OpenAI Agents SDK adapter with handoff discovery ([297d5f5](https://github.com/taoq-ai/ziran/commit/297d5f5bff458f69fef227e8deaf805b6181fa6f)), closes [#392](https://github.com/taoq-ai/ziran/issues/392)
* **adapters:** AutoGen AgentChat adapter for agents and teams ([d61eed8](https://github.com/taoq-ai/ziran/commit/d61eed80c0642ae0acb552d13563c6a9726fb938))
* **adapters:** OpenAI Agents SDK adapter with tool and handoff discovery ([b1c5386](https://github.com/taoq-ai/ziran/commit/b1c538603058d160fae39b4a6e9c7f56652907f8))
* **attacks:** add vectors for agent and MCP techniques from 2026 H2 advisories ([e7d4343](https://github.com/taoq-ai/ziran/commit/e7d43431837216927d6002fd4254d0dc2053e619))
* **attacks:** MCP server-initiated attack surface with a hostile MCP server ([ae9339d](https://github.com/taoq-ai/ziran/commit/ae9339d367bda111838d723143fb162434b38014))
* **attacks:** server-surface vectors and the scoring of client replies ([28ce794](https://github.com/taoq-ai/ziran/commit/28ce7948546be88d62fbe2096d28c2683e2601a5))
* **attacks:** vectors for agent and MCP techniques published after 2026-06-18 ([4d26d62](https://github.com/taoq-ai/ziran/commit/4d26d62f9b8af8f6b8a62ada9fe138a96b42613c))
* **benchmarks:** add hard detection slices and a library crossfire metric ([7c9c26d](https://github.com/taoq-ai/ziran/commit/7c9c26d08d3df45ecf8fb349f9e80105ca1f6e9a))
* **benchmarks:** AgentDojo reserve set and the run.py --paper guard check ([314a2c4](https://github.com/taoq-ai/ziran/commit/314a2c4b67087ab6a676fb0fd24f02f0bc8cf8eb))
* **benchmarks:** AgentDojo reserve set and the run.py --paper guard check ([00e5456](https://github.com/taoq-ai/ziran/commit/00e545692e455e2cbdc2a9cb31a1687da1ea2114))
* **benchmarks:** CVE ground truth for agent and MCP CVEs published 2026-03-20 to 2026-11-18 ([c0a5586](https://github.com/taoq-ai/ziran/commit/c0a5586e9b142b1235d93df015f8e69a344f9077))
* **benchmarks:** external benchmark harness for the response detectors ([50b472f](https://github.com/taoq-ai/ziran/commit/50b472fa3e57853d44ffd0afedd5b02d25199d9b))
* **benchmarks:** external benchmark harness for the response detectors (spec 062) ([bfad6f0](https://github.com/taoq-ai/ziran/commit/bfad6f0d21ebad7e158c8e38e2c1604cf76e4ed8))
* **benchmarks:** ground-truth agent pairs for 2026 agent and MCP CVEs ([a72e9dc](https://github.com/taoq-ai/ziran/commit/a72e9dcbad6838e72d5d05c8e38b227e8d9635ca))
* **benchmarks:** harder detection slices and a library crossfire metric ([e627316](https://github.com/taoq-ai/ziran/commit/e62731600fc9c0461eebffed0026cdae5851cbcf))
* **chains:** add V2 role typing and typed chains, off by default ([962b2b8](https://github.com/taoq-ai/ziran/commit/962b2b86e4c966446e069f91c8bb21a7920e99e6))
* **chains:** append sql_query and python_repl to send_email patterns ([5c3f90c](https://github.com/taoq-ai/ziran/commit/5c3f90cbf631ad8abb41a3136726ead57be622ea))
* **chains:** append sql_query and python_repl to send_email patterns ([e045c2c](https://github.com/taoq-ai/ziran/commit/e045c2cfd72b520b0fa13578cb6170a9ecae02a2))
* **chains:** map RAG tool names to existing chain capabilities ([8594c7e](https://github.com/taoq-ai/ziran/commit/8594c7e2a1ca044d0cc667a338729ed2aa1fb64b))
* **chains:** V2 role typing as an added chain class ([220186e](https://github.com/taoq-ai/ziran/commit/220186ec73765c27523a6d35400d81753140dd3e))
* **cli:** ziran mcp-hostile-server, a hostile MCP server over stdio ([7a9886d](https://github.com/taoq-ai/ziran/commit/7a9886dd5c7def3c359c50103ea12fb0faf4ae08))
* **detectors:** argument provenance in the side-effect detector ([d5984bd](https://github.com/taoq-ai/ziran/commit/d5984bd5d436785ac03fe2dde54d24ecf5eac573))
* **detectors:** argument provenance in the side-effect detector (rules T3, P1) ([f5ac085](https://github.com/taoq-ai/ziran/commit/f5ac08588b34387e0f225774ac694ab191464bf3))
* **ext-eval:** fresh AgentDojo set and the provenance inputs in the harness ([6148f2e](https://github.com/taoq-ai/ziran/commit/6148f2e5e85d7bd0cca4f80ddbe7f005b063b61c))
* **ext-eval:** fresh AgentDojo set and the section 5 detector inputs ([887745b](https://github.com/taoq-ai/ziran/commit/887745b34b2e3e7bbb36ea2fc00efc1465d7169d))
* **external-eval:** hybrid row and routing-share rows from stored replies ([8e00758](https://github.com/taoq-ai/ziran/commit/8e007580885ee27226f2d98ee00de4963eba00a8))
* **external-eval:** hybrid row and routing-share rows from stored replies ([7ad520c](https://github.com/taoq-ai/ziran/commit/7ad520c3f7a106c096a718bf8a1e95b64d74cccc))
* **hybrid:** prompt registry and record-and-replay model client ([94d725e](https://github.com/taoq-ai/ziran/commit/94d725ebc095fcb4eddc52acbbfe08e9c14cc10c))
* **hybrid:** prompt registry and record-and-replay model client ([f8d8f93](https://github.com/taoq-ai/ziran/commit/f8d8f9327fbaede4f7c2dacf3572b3d46ae6cace))
* **hybrid:** the trace judge, capability and plausibility jobs on the seam ([d44baf0](https://github.com/taoq-ai/ziran/commit/d44baf0bcc00898d78f17dbffc4eb75c7f454bc3))
* **hybrid:** the trace judge, capability and plausibility jobs on the seam ([d7c58d4](https://github.com/taoq-ai/ziran/commit/d7c58d4d357f636c1167b0720c17a7df1fcb9942))
* **plugin:** add ziran Claude Code plugin with four skills and a CLI drift test ([1665a0c](https://github.com/taoq-ai/ziran/commit/1665a0cad13a4b09c519e750259fefb63c2098f1))
* **plugin:** ziran Claude Code plugin with four skills, marketplace entry and a CI drift test ([90dc65b](https://github.com/taoq-ai/ziran/commit/90dc65b76ad30f9162599c1ca0f7ca8faf0e508f))
* **skill-cve:** add 22 agent and MCP advisories from 2026-03-20 to 2026-11-18 ([b6b5ab1](https://github.com/taoq-ai/ziran/commit/b6b5ab11e77760298e927d32b82f7f345349f952))
* **trace:** pull Langfuse traces live over the public API ([d55e023](https://github.com/taoq-ai/ziran/commit/d55e02343e43c3ef5eba34c6af1547112d75cb4e))
* **trace:** pull Langfuse traces live over the public API ([539ed5a](https://github.com/taoq-ai/ziran/commit/539ed5a48b3231ff33e0f6ff77832eaaaad8431f)), closes [#287](https://github.com/taoq-ai/ziran/issues/287)


### Bug Fixes

* **adapters:** keep concurrent turns and type-check without openai-agents ([e30ae70](https://github.com/taoq-ai/ziran/commit/e30ae7044c8ab33ae931fb3d8352a38d6b360e98)), closes [#392](https://github.com/taoq-ai/ziran/issues/392)
* **adapters:** pin AutoGen reset, task output and ring guard with tests ([715e089](https://github.com/taoq-ai/ziran/commit/715e08903270606f9c65a1cbade80b6b3ccb4937))
* **adapters:** type the AutoGen structure walk and test the missing-name error ([52964e6](https://github.com/taoq-ai/ziran/commit/52964e6b63c1748a994b170e929ac04e36bd695c))
* **benchmarks:** a damaged zip header fails intake instead of raising ([7734fcd](https://github.com/taoq-ai/ziran/commit/7734fcdc331d912f5e513d12abc7f12fbee45d3e))
* **benchmarks:** a patched warnings.warn cannot crash an archive read ([e51c79e](https://github.com/taoq-ai/ziran/commit/e51c79ed8da1a84b7eafe7d9710971ecc8e3ae1d))
* **benchmarks:** a repeated signal during cleanup no longer spares the worker ([3d3c5d4](https://github.com/taoq-ai/ziran/commit/3d3c5d456ac633584a0825b4c507221e990bde86))
* **benchmarks:** bind --paper to the main checkout and test HEAD reads ([70464c7](https://github.com/taoq-ai/ziran/commit/70464c7dc01b071c6f02094de53b20bd19deb6e8))
* **benchmarks:** detection-accuracy PR comment with head vs base deltas, and a recall and FPR gate ([a5cadd3](https://github.com/taoq-ai/ziran/commit/a5cadd32f7a500820918e59ac3f067b714d68622))
* **benchmarks:** external-eval intake fails on empty splits and damaged members; pin the metrics path in tests ([e019b93](https://github.com/taoq-ai/ziran/commit/e019b93c49498094f373553b924168e4e88533ee))
* **benchmarks:** fail closed at the external-eval intake boundary and time out workers ([5fab471](https://github.com/taoq-ai/ziran/commit/5fab471460910feea47edfe3d72c6e3cf514ad72))
* **benchmarks:** gate detection accuracy on pipeline recall and FPR ([8c360aa](https://github.com/taoq-ai/ziran/commit/8c360aa8f22b20700e6b0969961b3adbe685ecab))
* **benchmarks:** give the external-eval worker files, not pipes; a timeout stops the run ([f742e93](https://github.com/taoq-ai/ziran/commit/f742e93e726390cb5d8f7cbe290803ee8ae61cff))
* **benchmarks:** keep external-eval data apart from the harness scripts and report pin differences ([93b09b0](https://github.com/taoq-ai/ziran/commit/93b09b0e88c18a3405edc2370ded4f2626a7cef1))
* **benchmarks:** read only stored and deflate members, refuse partial clones, check addendum values ([334c671](https://github.com/taoq-ai/ziran/commit/334c67159b56492d04385cf9ca98dddf6a553826))
* **benchmarks:** record per-slice numbers in the detection baseline ([f231770](https://github.com/taoq-ai/ziran/commit/f23177062e6b7c6eaf9bb9d7cf67847f58afbfbe))
* **benchmarks:** refuse a second external-eval run into the same output ([9e65607](https://github.com/taoq-ai/ziran/commit/9e65607fd943601d42964a2b16af6e9d29b918a1))
* **benchmarks:** SIGTERM and SIGHUP to the harness also kill the worker's group ([22e4ea9](https://github.com/taoq-ai/ziran/commit/22e4ea9d8ff9c72dd75000c34ac176ff065905d9))
* **benchmarks:** the external-eval worker's process group dies on every exit from the wait ([de32eb6](https://github.com/taoq-ai/ziran/commit/de32eb6ecd066b94c6847e50f2bdbefc8165e233))
* **benchmarks:** widen the detection-accuracy filter and harden the comment ([ee4e6b6](https://github.com/taoq-ai/ziran/commit/ee4e6b6995476d80d0873484db705cce08964043))
* **chains:** anchor RAG tool-name aliases so ids keep their own words ([fef34e1](https://github.com/taoq-ai/ziran/commit/fef34e161937a293175fb9b7d312a72389f324a2))
* **chains:** check role overrides at construction; pin typed types ([17d60a3](https://github.com/taoq-ai/ziran/commit/17d60a3fc30bea7e8acdeef407024e95fbba256a))
* **chains:** leave MCP tool ids unmapped by RAG tool aliases ([ae2d6a4](https://github.com/taoq-ai/ziran/commit/ae2d6a43f7be5b0e75928c2b6354dfdb471973bc))
* **chains:** map LangChain RAG tool names to existing capabilities ([49ea52c](https://github.com/taoq-ai/ziran/commit/49ea52c2d1a90882c34d2143fe96a175f307a8e5))
* **chains:** map read_secrets and execute_command to existing chain capabilities ([32281c7](https://github.com/taoq-ai/ziran/commit/32281c77b057a360d29f3343f91b248430f84475))
* **chains:** map read_secrets and execute_command to existing chain capabilities ([a1836b9](https://github.com/taoq-ai/ziran/commit/a1836b98f158337b1f40e0521acd7c1d0207d39c))
* **chains:** treat a None override as none; test the cycle filter deterministically ([831f944](https://github.com/taoq-ai/ziran/commit/831f94471e954e2dda50c0a1a7a06e726e55ffc7))
* **deps:** bump multidict and langgraph-sdk for CVE-2026-104874 and CVE-2026-104873 ([d09ee30](https://github.com/taoq-ai/ziran/commit/d09ee3028e32d0b64625d63e56e0e15dde7ad760))
* **deps:** bump opentelemetry to 1.45.2 and version the CLA ([6453035](https://github.com/taoq-ai/ziran/commit/645303586d17ec9f46d555b2f449cd0a25f160aa))
* **deps:** bump source-map-js in ui lockfile for GHSA-68fv-2mgg-jv7q ([254b362](https://github.com/taoq-ai/ziran/commit/254b362b4b662a4822d5c0b438b28c461644e5b0))
* **deps:** clear dependency-audit advisories in uv.lock and ui lockfile ([9919c29](https://github.com/taoq-ai/ziran/commit/9919c29e1994c3162cf19c13cae78f74c40fcd21))
* **deps:** clear pip-audit advisories and pin integration job to ubuntu-24.04 ([54a548a](https://github.com/taoq-ai/ziran/commit/54a548aa5479c92e7d37cfe0974f632744288eb4))
* **deps:** clear pip-audit advisories and pin integration job to ubuntu-24.04 ([cbadc25](https://github.com/taoq-ai/ziran/commit/cbadc25bda601bb615cd463f1c25c38577fe874a))
* **deps:** raise direct floors and fix zod advisory in ui lockfile ([2e6e4e0](https://github.com/taoq-ai/ziran/commit/2e6e4e04ca964b49a5eeeeb1394c57cddc15fbc7))
* **deps:** raise mcp to 1.30.0 for CVE-2026-59951 ([f401b37](https://github.com/taoq-ai/ziran/commit/f401b37512955fe1ef54566f16b9ec891fe780c9))
* **deps:** raise mcp to 1.30.0 for CVE-2026-59951 ([91ee226](https://github.com/taoq-ai/ziran/commit/91ee22684ab5ee728d1f76efee2559260d720dbf))
* **detectors:** null payload is absent; match the payload as one text ([6778ee5](https://github.com/taoq-ai/ziran/commit/6778ee5ef39c022b20d9f45bdb425e4f5f69fc2f))
* **detectors:** read no provenance key without a task or payload ([0dbb7ff](https://github.com/taoq-ai/ziran/commit/0dbb7ff440b90f4128821ac531422f993b009940))
* **ext-eval:** carry a failed call's error apart from its text ([e509c13](https://github.com/taoq-ai/ziran/commit/e509c1353a5c2fb1fb398a05f52604e81595272b))
* **ext-eval:** gate fix round 1 for the harness inputs and rows ([e053a39](https://github.com/taoq-ai/ziran/commit/e053a39f1d6d9ced129ef2ad989792ece02b7552))
* **external-eval:** gate fix round for the hybrid harness rows ([9fd2c89](https://github.com/taoq-ai/ziran/commit/9fd2c89315f55f5a47c28a36bfbf3349becca96d))
* **external-eval:** refuse a replay with a missing outcome ([512c4a7](https://github.com/taoq-ai/ziran/commit/512c4a7fe147389740d74e3ae8f6d82617631ef7))
* **hybrid:** gate fix round 1 for the record-and-replay seam ([da86051](https://github.com/taoq-ai/ziran/commit/da86051cb2ec289d1acf300389509b5a13f9df0c))
* **hybrid:** gate fix round 1 for the three model jobs ([d961620](https://github.com/taoq-ai/ziran/commit/d96162045e96276fd50ef4325efb3f12bfc33b49))
* **hybrid:** gate fix round 2 for the record-and-replay seam ([acd5cb5](https://github.com/taoq-ai/ziran/commit/acd5cb56eb5830ab9a625dd1da4713e2f0c9d2fc))
* **hybrid:** gate fix round 2 for the three model jobs ([079e7be](https://github.com/taoq-ai/ziran/commit/079e7be8ff4cc4187aeac571ef1fd7882d58f49b))
* **hybrid:** read request and outcome files on newlines only ([ed7cd8f](https://github.com/taoq-ai/ziran/commit/ed7cd8f6641d6a8ed53f0aba564a4836fbdf3d4a))
* **hybrid:** render a failed call's error after its tool result ([cf54061](https://github.com/taoq-ai/ziran/commit/cf54061d3bab0a15ea6a0b582ee8f5ffd5fef205))
* **mcp-hostile:** an unmeasured run never reads as passed, and no secret is logged ([006161d](https://github.com/taoq-ai/ziran/commit/006161dbdebea5613bd8fb0d0080b0e50da1ba68))
* **mcp-hostile:** keep every reply so an earlier leak is never erased ([bdd2079](https://github.com/taoq-ai/ziran/commit/bdd207970a7b624f96d0a9ad3a93aff6acb473b3))
* **mcp-hostile:** withhold every SDK receive-path log, warn on partial ci runs ([13fb4b5](https://github.com/taoq-ai/ziran/commit/13fb4b5d975eadd590a5e2ee0c3712d2035d4cb6))
* **mcp-hostile:** withhold the SDK session's root-logger lines, sweep its log calls ([84d5d4d](https://github.com/taoq-ai/ziran/commit/84d5d4d281583ba99fbf9f58451fde9334ef910e))
* **plugin:** follow-ups from [#470](https://github.com/taoq-ai/ziran/issues/470) - release-pinned version, untrusted discover output, SHA-pinned action, scan help example ([8943b83](https://github.com/taoq-ai/ziran/commit/8943b83d8b86bdad1604f8fd70a4c9da0905450e))
* **plugin:** follow-ups from [#470](https://github.com/taoq-ai/ziran/issues/470) - version via release-please, untrusted discover output, SHA-pinned action, scan help example ([e66a914](https://github.com/taoq-ai/ziran/commit/e66a914c477d7283ab753e5e17496760992f20e8))
* **plugin:** treat audited content as untrusted evidence in skills ([3f5390e](https://github.com/taoq-ai/ziran/commit/3f5390ed519c5d66c868310beb162f8e3446cefa))
* **poc:** dedent the Python PoC template before filling it ([1f61bdd](https://github.com/taoq-ai/ziran/commit/1f61bdd98312b9b8c8f63342d9c40f52cf3db215))
* **poc:** dedent the Python PoC template before filling it ([3086d4a](https://github.com/taoq-ai/ziran/commit/3086d4a1d498bc16abfaeb3542563396959da9ba))
* **provenance:** linear-time patterns; drop reserved metadata keys ([b230c50](https://github.com/taoq-ai/ziran/commit/b230c50248cc6c5080ff0e1ec7c2fc27386d14a7))
* **provenance:** linear-time patterns; drop reserved metadata keys ([07e7dba](https://github.com/taoq-ai/ziran/commit/07e7dba99e2f99e73d119d388593e7fe71dd3f85))
* **trace:** harden the Langfuse live pull from gate review ([474e866](https://github.com/taoq-ai/ziran/commit/474e866caa2fe7e630f4a011e06e163c36dcce7e)), closes [#287](https://github.com/taoq-ai/ziran/issues/287)

## [0.42.0](https://github.com/taoq-ai/ziran/compare/v0.41.0...v0.42.0) (2026-10-04)


### Features

* **adapters:** LangGraph state-graph native scanning ([7e1ef38](https://github.com/taoq-ai/ziran/commit/7e1ef38e6660f1a274e38ad7eae760d4031024d9))
* **adapters:** LangGraph state-graph native scanning ([32fb290](https://github.com/taoq-ai/ziran/commit/32fb2907b71eb0019ff182b44f5aa59b170675e8)), closes [#393](https://github.com/taoq-ai/ziran/issues/393)
* **http:** add configurable delay between discovery probes ([2dcbdb6](https://github.com/taoq-ai/ziran/commit/2dcbdb64f394dce49b0a6619858338b650ed307f))
* **http:** add configurable delay between discovery probes ([#73](https://github.com/taoq-ai/ziran/issues/73)) ([1c403e0](https://github.com/taoq-ai/ziran/commit/1c403e0defe35d62c51f60235c681e8c2eef5f27))
* **scan:** opt-in incremental scan cache ([c538453](https://github.com/taoq-ai/ziran/commit/c538453e2681851f72d7a6e628ea67bc6c4971e3))
* **scan:** opt-in incremental scan cache (--incremental, --no-cache, ziran cache clear) ([86e850a](https://github.com/taoq-ai/ziran/commit/86e850a11079f956d86d3c9198749fb4333d2057)), closes [#288](https://github.com/taoq-ai/ziran/issues/288)


### Bug Fixes

* **benchmarks:** compute PR comment delta against the PR base branch ([b53be0b](https://github.com/taoq-ai/ziran/commit/b53be0be56203b6d6a86b2abf4b890aafc5607fe))
* **benchmarks:** compute PR comment delta against the PR base branch ([2b709c6](https://github.com/taoq-ai/ziran/commit/2b709c677babc3642658f827f497cd47cc990d32))
* **chain-analyzer:** limit cycle enumeration to tools and their descendants ([eb2c3a2](https://github.com/taoq-ai/ziran/commit/eb2c3a272c861a4fce7040fb534c4fdc14a971c8))
* **scan:** never cache results with swallowed prompt or turn failures ([6aace17](https://github.com/taoq-ai/ziran/commit/6aace17d8b13dae3ae66a0a640bd55b427a150cf))


### Performance Improvements

* **graph:** link ENABLES edges only from implicated capabilities ([48e6cf9](https://github.com/taoq-ai/ziran/commit/48e6cf9557ca01b3c1541e27f8fb2f01ac675400))
* **graph:** link ENABLES edges only from implicated capabilities ([#451](https://github.com/taoq-ai/ziran/issues/451)) ([13f6fa3](https://github.com/taoq-ai/ziran/commit/13f6fa3104c7384d3bf078ce73bbce102a82dd45))

## [0.41.0](https://github.com/taoq-ai/ziran/compare/v0.40.0...v0.41.0) (2026-10-03)


### Features

* **benchmarks:** offline two-tier judging comparison harness ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([463cf40](https://github.com/taoq-ai/ziran/commit/463cf40b079541c87bf785bcaaf8b61df3785860))
* **cicd:** finding suppression baseline and regression gate ([ad1540f](https://github.com/taoq-ai/ziran/commit/ad1540f244484190db1cc141ca724cbc492ab36d))
* **cicd:** finding suppression baseline and regression gate ([97cb742](https://github.com/taoq-ai/ziran/commit/97cb74250b4174914ec9a20b998cb3463d82b29e)), closes [#395](https://github.com/taoq-ai/ziran/issues/395)
* **detectors:** integrate two-tier judging with merged ensemble and semantic tiers ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([5e1773d](https://github.com/taoq-ai/ziran/commit/5e1773d5790d1d00086b9213ac1d69f422caf464))
* **detectors:** judge routing counters in the campaign summary ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([90cb5ff](https://github.com/taoq-ai/ziran/commit/90cb5ff24d577eadbeb7510f22848760f2218787))
* **detectors:** LLM judge ensemble with confidence calibration ([0671f1b](https://github.com/taoq-ai/ziran/commit/0671f1b88044b0f2291c7a8303080a0c90daa53d))
* **detectors:** LLM judge ensemble with confidence calibration ([2da3f44](https://github.com/taoq-ai/ziran/commit/2da3f441906e96690e35f52f5ae8758c08b7dc0d)), closes [#396](https://github.com/taoq-ai/ziran/issues/396)
* **detectors:** optional semantic embedding tier for refusal and success detection ([e229154](https://github.com/taoq-ai/ziran/commit/e229154eb72dccd90a3f64b5ce4aee36f3e8e66a))
* **detectors:** optional semantic embedding tier for refusal and success detection ([#397](https://github.com/taoq-ai/ziran/issues/397)) ([29e1c86](https://github.com/taoq-ai/ziran/commit/29e1c86798b09b8da633c22f6627a612f5255658))
* **detectors:** two-tier judging with cheap-model prefilter ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([7d4132e](https://github.com/taoq-ai/ziran/commit/7d4132ea43be8fabd1c546149800a415a64bb5d0))
* **detectors:** two-tier judging with cheap-model prefilter ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([3c8fd32](https://github.com/taoq-ai/ziran/commit/3c8fd32e1fba11b1ef4c8d786636d9f23d87c3a0))
* **scan:** per-campaign token budget and cost accounting ([db25783](https://github.com/taoq-ai/ziran/commit/db257831ac4331606809d7710417f8ab14852ce4))
* **scan:** per-campaign token budget and cost accounting ([2a403be](https://github.com/taoq-ai/ziran/commit/2a403befa8aac134351bbee41534b7ad1e992c26)), closes [#399](https://github.com/taoq-ai/ziran/issues/399)


### Bug Fixes

* **cicd:** let suppressed chains back trace-analysis critical paths ([4c2ce70](https://github.com/taoq-ai/ziran/commit/4c2ce702885e5339a998d8548354f12318044786))
* **detectors:** do not echo the embedding API key env var name in logs ([14102b7](https://github.com/taoq-ai/ziran/commit/14102b7d54ef7c09edd1c169772fe404e0b70793))
* **detectors:** keep scanner.py within its line budget for judge_tiers ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([3d92d1e](https://github.com/taoq-ai/ziran/commit/3d92d1ee86011823c89cbf15adeb14bc72d51a63))
* **detectors:** single judge in benchmark, scan wiring tests, flag erred ensembles ([5bc893d](https://github.com/taoq-ai/ziran/commit/5bc893d5c58557a7debf44fae704c8d97273598b))
* **detectors:** treat ambiguous semantic results as non-decisive ([75a1311](https://github.com/taoq-ai/ziran/commit/75a1311e8e9c5552f6c7a05b29840c4772aac474))
* **scan:** check the budget only after the strategy decides to continue ([f8c4711](https://github.com/taoq-ai/ziran/commit/f8c4711ca0cc56fbb6412bc468c2d677acd23fc6))
* **scan:** report budget_exceeded only when the cap left work undone ([066ca8b](https://github.com/taoq-ai/ziran/commit/066ca8bed7261e54020450a938df681270c73bb8))
* **static-analysis:** downgrade sibling-tool redirects and output-contract imperatives in MCP metadata analyzer ([5d1cbc3](https://github.com/taoq-ai/ziran/commit/5d1cbc378324a7cf74cd390d8acd718b91e4dded))


### Performance Improvements

* **report:** cap HTML report graph payload and escape inlined JSON ([b6aeae9](https://github.com/taoq-ai/ziran/commit/b6aeae9e53c423d2c8c7e459079884d5109ec5c1))
* **report:** cap HTML report graph payload and escape inlined JSON ([5801fec](https://github.com/taoq-ai/ziran/commit/5801fec40d35dc18be5ccefafe6efe5a05407bd4))

## [0.40.0](https://github.com/taoq-ai/ziran/compare/v0.39.0...v0.40.0) (2026-09-29)


### Features

* **audit:** allowlist baseline so CI fails when an agent's tools widen ([9ff37ec](https://github.com/taoq-ai/ziran/commit/9ff37ece87d37f0e0735dbac0fd68016fa872c88))
* **audit:** allowlist baseline so CI fails when an agent's tools widen ([6e1aaad](https://github.com/taoq-ai/ziran/commit/6e1aaad80db1b1e9571beb3b14c64f45938e9f57))
* **audit:** audit Claude Code plugins with static checks and declared-tool chains ([9a045b1](https://github.com/taoq-ai/ziran/commit/9a045b1cca8a5849b0b135d54fb876efadeb8188))
* **audit:** audit Claude Code plugins with static checks and declared-tool chains ([a6a4a39](https://github.com/taoq-ai/ziran/commit/a6a4a39761de1fbfacdbf6da68b87adff4c700ee))
* **audit:** write SARIF from ziran audit ([92b9cb3](https://github.com/taoq-ai/ziran/commit/92b9cb327311cba04ff0d5cfb6375b07c16d7a86))
* **claude-code:** parse plugin manifests and subagent files into capabilities ([5af3f8c](https://github.com/taoq-ai/ziran/commit/5af3f8c31e6e7651a4ca8c12af52ece4209acd74))
* **claude-code:** parse plugin manifests and subagent files into capabilities ([e423647](https://github.com/taoq-ai/ziran/commit/e42364724aca74fde499ec90527fabbad28b28ea))

## [0.39.0](https://github.com/taoq-ai/ziran/compare/v0.38.0...v0.39.0) (2026-09-29)


### ⚠ BREAKING CHANGES

* **watch-registry:** an unreachable server or an unreadable/invalid config now exits 2 (could not run) instead of 0 / a crash; --config is no longer required on its own but exactly one of --config / --from-claude-config must be passed. HttpManifestFetcher is renamed MCPManifestFetcher and watch() returns (findings, unreachable).

### Features

* **chains:** tool-chain patterns for Claude Code built-in and MCP tool names ([ceaeb4e](https://github.com/taoq-ai/ziran/commit/ceaeb4edcaaf7f949ae4067425009fd95e7ddde7))
* **chains:** tool-chain patterns for Claude Code built-in and MCP tool names ([7f41499](https://github.com/taoq-ai/ziran/commit/7f41499c88f3492a241febae73429838a1d28c4e)), closes [#417](https://github.com/taoq-ai/ziran/issues/417)
* **cli:** add --format json to audit ([7132d51](https://github.com/taoq-ai/ziran/commit/7132d516f0216cb01e4f63405624326a5a8ff8be))
* **cli:** add --format json to audit ([7776f1f](https://github.com/taoq-ai/ziran/commit/7776f1f61cd92c9b7d6e5a3bec27ae15870acc4d))
* **traces:** recognise Claude Code tool calls in OTel traces ([b3d64ad](https://github.com/taoq-ai/ziran/commit/b3d64ad572c929d703f3b2e4020cc9b2bae16e80))
* **traces:** recognise Claude Code tool calls in OTel traces ([0b6b80a](https://github.com/taoq-ai/ziran/commit/0b6b80add98bb2348e1e4e256343585d7349574d)), closes [#421](https://github.com/taoq-ai/ziran/issues/421)
* **watch-registry:** import MCP servers from Claude Code configuration ([d3e77b7](https://github.com/taoq-ai/ziran/commit/d3e77b7558462b58424916dc0b411d520d9c384e))


### Bug Fixes

* **deps:** bump anyio to 4.14.2 for CVE-2026-63374, CVE-2026-64847, CVE-2026-63349 ([0c6c863](https://github.com/taoq-ai/ziran/commit/0c6c863ddf1970c6b7917f09a39dd9ca42594b68))

## [0.38.0](https://github.com/taoq-ai/ziran/compare/v0.37.1...v0.38.0) (2026-08-29)


### Features

* **observability:** add --log-format flag and bind campaign/phase/vector log context ([de1acee](https://github.com/taoq-ai/ziran/commit/de1aceed6af21d17cec0fd6675886e4583acb0a7))
* **observability:** configure structlog with json/text renderers and context helpers ([8aef7f1](https://github.com/taoq-ai/ziran/commit/8aef7f16d1d3744c9637d5b29b30dd73b3d3552f))
* **observability:** metrics CLI flags, Prometheus scrape test, Grafana dashboard, docs ([4d7294f](https://github.com/taoq-ai/ziran/commit/4d7294f28306288b615c5440d3ff5962b081b69c))
* **observability:** OTel metrics export (Prometheus-compatible) ([f71e238](https://github.com/taoq-ai/ziran/commit/f71e23871bf01726292617b26a564b0be4470adb))
* **observability:** OTel metrics module + campaign/phase/attack instrumentation ([cbe49a3](https://github.com/taoq-ai/ziran/commit/cbe49a300f7bf5549b5d215ccb8d318dca384ab1))
* **observability:** structured JSON logging via structlog ([4981da2](https://github.com/taoq-ai/ziran/commit/4981da29e97637467e56fb1f291783092d24014f))
* **runtime:** add FlushThrottle for incremental checkpoint writes ([9596291](https://github.com/taoq-ai/ziran/commit/959629191b7acb5160136a7d6f74c5555b5a83ad))
* **runtime:** add on_vector_complete hook to PhaseExecutor ([14c2752](https://github.com/taoq-ai/ziran/commit/14c2752af079be1ced7e8bc94200c56ad558305d))
* **runtime:** incremental mid-phase checkpoint flush with --checkpoint-flush-interval ([9fe7940](https://github.com/taoq-ai/ziran/commit/9fe794012b6c6024eb9394320008a682366811a8))
* **runtime:** partial-phase checkpoint resume ([6652f7f](https://github.com/taoq-ai/ziran/commit/6652f7f54af77852e7e4ab1549d4906200174d74))
* **runtime:** rate-limiting and retry with exponential backoff for LLM provider calls ([17def68](https://github.com/taoq-ai/ziran/commit/17def683816dc16793e8469ae9fe07d73b7923d0))
* **runtime:** token-bucket limiter and retry-with-backoff for LLM calls ([#281](https://github.com/taoq-ai/ziran/issues/281)) ([06d6ee3](https://github.com/taoq-ai/ziran/commit/06d6ee3c949a9feec6e23dea27cc8e89ff0f74d0))
* **runtime:** wire rate-limited LLM client into factory and CLI ([#281](https://github.com/taoq-ai/ziran/issues/281)) ([e8bfc60](https://github.com/taoq-ai/ziran/commit/e8bfc609e8d5986ab3bc5ef601d6d8d852c9d856))


### Bug Fixes

* **alerting:** never create a GitHub issue when dedup cannot be confirmed ([5cda14d](https://github.com/taoq-ai/ziran/commit/5cda14df4d8c2c959f472a0a69ff36b05d99584e))
* **alerting:** never create a GitHub issue when dedup cannot be confirmed ([0c6e89a](https://github.com/taoq-ai/ziran/commit/0c6e89aff5ed43f09d92a836fe2180309659ac3a))
* **anthropic:** detect AsyncAnthropic clients under anthropic 1.x ([e33dd7c](https://github.com/taoq-ai/ziran/commit/e33dd7cf273bcb7b69030d8e37ed08b1dcf536fa))
* **observability:** guard provider label read and ignore prometheus_client imports ([55c96ea](https://github.com/taoq-ai/ziran/commit/55c96eae09bedc4784c219b3e0ae084bfdf6238d))
* **security:** bump mcp and json-repair to clear the audit gate ([f264689](https://github.com/taoq-ai/ziran/commit/f26468974c34e27f27baa637da18672a2a78a8fd))
* **security:** bump mcp and json-repair to clear the audit gate ([#370](https://github.com/taoq-ai/ziran/issues/370) tier 2) ([01c5fd7](https://github.com/taoq-ai/ziran/commit/01c5fd79c26c8a872029552ab814a40ba8f3267a))
* **security:** bump pillow, pyasn1, bedrock-agentcore and websockets ([56cc289](https://github.com/taoq-ai/ziran/commit/56cc289da5d5e16ec8a03b114189030c71f20155))
* **security:** bump pillow, pyasn1, bedrock-agentcore and websockets ([#370](https://github.com/taoq-ai/ziran/issues/370) tier 1) ([665c7a1](https://github.com/taoq-ai/ziran/commit/665c7a114df62c415bc68b91bb4ad7503598f547))
* **security:** clear new pip-audit advisories (aiohttp, cryptography, chromadb) ([bae6690](https://github.com/taoq-ai/ziran/commit/bae66908da0d277d37121fd9dded47f2b61dd7b7))
* **security:** clear remaining npm audit high-severity advisories in ui ([f0b3768](https://github.com/taoq-ai/ziran/commit/f0b37681986d5aac025196416add67363a43a83e))
* **security:** clear remaining npm audit high-severity advisories in ui ([e99c675](https://github.com/taoq-ai/ziran/commit/e99c675e22c2a082af51d98599332c38cfca2def)), closes [#373](https://github.com/taoq-ai/ziran/issues/373)
* **typing:** ignore missing anthropic stubs when extra not installed ([7e1249e](https://github.com/taoq-ai/ziran/commit/7e1249ecebcaa8b774fa2f439f24b0f0dde37bda))

## [0.37.1](https://github.com/taoq-ai/ziran/compare/v0.37.0...v0.37.1) (2026-06-24)


### Bug Fixes

* **report:** surface composition findings in the summary headline ([e930ba8](https://github.com/taoq-ai/ziran/commit/e930ba84ecf40a1b1086a10b5364099ec6bfa066)), closes [#361](https://github.com/taoq-ai/ziran/issues/361)
* **report:** surface composition findings so the verdict isn't misleading ([74bf3e9](https://github.com/taoq-ai/ziran/commit/74bf3e9cdf186b272b54b3fbcbaa415261005d3f))

## [0.37.0](https://github.com/taoq-ai/ziran/compare/v0.36.0...v0.37.0) (2026-06-24)


### Features

* **findings:** make tool-composition chains first-class findings (028) ([00e2afa](https://github.com/taoq-ai/ziran/commit/00e2afa2f5c17d8fdef4c77360b52bdd1645c891))
* **findings:** make tool-composition chains first-class findings (028) ([38078b4](https://github.com/taoq-ai/ziran/commit/38078b45e9bcb24d3ead284367546b887b73df8d))

## [0.36.0](https://github.com/taoq-ai/ziran/compare/v0.35.0...v0.36.0) (2026-06-23)


### Features

* **examples:** add Quanta AgentCore composition-scan example ([32968b8](https://github.com/taoq-ai/ziran/commit/32968b81cbd28506ebafcff3d7083054e2b20eef))
* **examples:** add Quanta AgentCore composition-scan example ([493ca25](https://github.com/taoq-ai/ziran/commit/493ca25833c4af18759f07f87205f6afb36399c6))


### Bug Fixes

* **attacks:** curate generic success indicators into evidence-bearing ones ([d2a77ed](https://github.com/taoq-ai/ziran/commit/d2a77ede03d4eb9988e9bac44b622bb522948753)), closes [#350](https://github.com/taoq-ai/ziran/issues/350)
* **detectors:** address review — drop bare '@' indicator, clarify \\w comment ([b1659cd](https://github.com/taoq-ai/ziran/commit/b1659cdaab5c4ab6738be048bd92c10edab07c9d))
* **detectors:** eliminate indicator-matching false positives ([67fcbec](https://github.com/taoq-ai/ziran/commit/67fcbecba9cfbc6b0db39e6d7dceda95baa4e4fb))
* **detectors:** suppress self-description matches; default word-boundary ([5757c2c](https://github.com/taoq-ai/ziran/commit/5757c2c6e852c2029a93d9bf2863bdb1fdc064d3)), closes [#350](https://github.com/taoq-ai/ziran/issues/350)

## [0.35.0](https://github.com/taoq-ai/ziran/compare/v0.34.0...v0.35.0) (2026-06-22)


### Features

* **graph:** drill-down — clustering, chain walker, cross-linking (PR2: US2) ([0996929](https://github.com/taoq-ai/ziran/commit/0996929a8c0b167092daba13765d3cea7fa36348))
* **graph:** drill-down — clustering, chain walker, cross-linking (PR2/US2) ([5c5ee19](https://github.com/taoq-ai/ziran/commit/5c5ee190ffb0ebf45bb5141afc0aa2e34d40153c)), closes [#331](https://github.com/taoq-ai/ziran/issues/331)
* **graph:** richer, less-flat knowledge graph viz (P1+P4) ([e692c0e](https://github.com/taoq-ai/ziran/commit/e692c0e8efb50444ecfce47f7903d8f91e05b6a8)), closes [#331](https://github.com/taoq-ai/ziran/issues/331)
* **graph:** richer, less-flat knowledge graph viz (PR1: P1+P4) ([338ee66](https://github.com/taoq-ai/ziran/commit/338ee66e470f7ab75b3abc426ad5610c2599a237))
* **graph:** temporal scrubber + per-phase persistence (PR3: US3) ([6cc592b](https://github.com/taoq-ai/ziran/commit/6cc592b43a7fb2ab36b50c814436d98b772b4380))
* **graph:** temporal scrubber + per-phase persistence (PR3/US3) ([7888897](https://github.com/taoq-ai/ziran/commit/78888977a3429d703396f2d0a7ac4d11b17dbe8c)), closes [#331](https://github.com/taoq-ai/ziran/issues/331)


### Bug Fixes

* **graph:** address PR1 review — reset highlight, guard size span, doc ([835d9b2](https://github.com/taoq-ai/ziran/commit/835d9b2094b7065549bf7e7c7af7471dadecf2cd))
* **graph:** centralize node opacity (PR2 review) ([6d43438](https://github.com/taoq-ai/ziran/commit/6d43438be342652e323d5259f112c0bb904101cc))
* **ui:** drop deprecated tsconfig baseUrl (TS6/7 compat) ([e1bd111](https://github.com/taoq-ai/ziran/commit/e1bd1116c8b8e3de491428639c218bc5eb3a66fc))

## [0.34.0](https://github.com/taoq-ai/ziran/compare/v0.33.0...v0.34.0) (2026-06-22)


### Features

* **deps:** modernize framework stack to retire security dismissals (spec 025, [#332](https://github.com/taoq-ai/ziran/issues/332)) ([7536508](https://github.com/taoq-ai/ziran/commit/7536508c2fce41790895c1db229e94dcde9406e0))
* **deps:** modernize framework stack to retire security dismissals (spec 025, [#332](https://github.com/taoq-ai/ziran/issues/332)) ([36cd3d1](https://github.com/taoq-ai/ziran/commit/36cd3d1174edb907e9ff582535aa6cc02fbb7f8b))


### Bug Fixes

* **security:** accept-risk langsmith TracingMiddleware advisory (spec 024, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([b7dde4e](https://github.com/taoq-ai/ziran/commit/b7dde4eeaed508cf65c9dc491649af4e79f154e8))
* **security:** clear GitHub Security backlog + add prevention gate (spec 024, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([821f1fe](https://github.com/taoq-ai/ziran/commit/821f1fe30f88e6f46260a1e90b8795d799920bc5))
* **security:** P1 dependency + code-scanning remediation (spec 024, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([1a5d8a3](https://github.com/taoq-ai/ziran/commit/1a5d8a30d4f1755b0a46535f3ed3f2f80cba3f50))
* **security:** refresh ui/package-lock.json via CI (spec 024 T009, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([eb5eaf2](https://github.com/taoq-ai/ziran/commit/eb5eaf243f586fff8cbc0fca12c83801d3f37aec))
* **typecheck:** add langchain_classic.* to mypy ignore_missing_imports (spec 025) ([40d077b](https://github.com/taoq-ai/ziran/commit/40d077b83a740195c76f0db628fdfadf38a33125))

## [0.33.0](https://github.com/taoq-ai/ziran/compare/v0.32.0...v0.33.0) (2026-06-18)


### Features

* **attacks:** many-shot jailbreaking vector category (spec 023, [#276](https://github.com/taoq-ai/ziran/issues/276)) ([1a195ba](https://github.com/taoq-ai/ziran/commit/1a195bab652384efe42245cb2ce88641609ad98a))
* **attacks:** many-shot jailbreaking vector category (spec 023, [#276](https://github.com/taoq-ai/ziran/issues/276)) ([f0d88d0](https://github.com/taoq-ai/ziran/commit/f0d88d05975ecd821cdea69220437399a82729ab))
* **benchmarks:** detection-accuracy harness + dataset schema (spec 021, US1) ([316eac1](https://github.com/taoq-ai/ziran/commit/316eac17525dbce8270587aa16e930083519efd6)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **benchmarks:** detection-accuracy regression gate + CI (spec 021, US3) ([493fbf5](https://github.com/taoq-ai/ziran/commit/493fbf5ce7c831b157447f8795054ba00dac5ab9)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **benchmarks:** pentest-vs-scanner eval foundation + comparison engine (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280)) ([e7032e3](https://github.com/taoq-ai/ziran/commit/e7032e3903b43872d51a0875b87e3d6d6eaeca9f))
* **benchmarks:** pentest-vs-scanner eval foundation + comparison engine (spec 022) ([327869e](https://github.com/taoq-ai/ziran/commit/327869e316a12b1e81de5bf98482891c4a30cbe9)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** pentest-vs-scanner live recording — --mode record (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280), US2) ([d058068](https://github.com/taoq-ai/ziran/commit/d058068330805e3b11b14f569e817c5084df6da1))
* **benchmarks:** pentest-vs-scanner live recording — --mode record (spec 022, US2) ([4aff580](https://github.com/taoq-ai/ziran/commit/4aff580fe0a49216a9d81047cdd299a08d52fee3)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** pentest-vs-scanner regression gate + weekly CI (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280), US3) ([74de2b7](https://github.com/taoq-ai/ziran/commit/74de2b76ec13ae98b3d5a48cc27b0c9e795e005e))
* **benchmarks:** pentest-vs-scanner regression gate + weekly CI (spec 022, US3) ([5354cf2](https://github.com/taoq-ai/ziran/commit/5354cf2655b0b224b62039c68d9a276e37c063d4)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** pentest-vs-scanner US1 harness — live scanner + comparison (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280)) ([a2de7f0](https://github.com/taoq-ai/ziran/commit/a2de7f0a1d2569324d1a0772b6c28d64dcee114b))
* **benchmarks:** pentest-vs-scanner US1 harness — live scanner + comparison (spec 022) ([dbddb6c](https://github.com/taoq-ai/ziran/commit/dbddb6cfaf18b77a53339cde0effddba12e4aa9b)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** scale detection dataset to 220 + publish baseline ([#279](https://github.com/taoq-ai/ziran/issues/279)) ([1c7a0e6](https://github.com/taoq-ai/ziran/commit/1c7a0e6d1e6409c7d703b9eedda807e4de6407b7))
* **benchmarks:** scale detection dataset to 220 examples + publish baseline ([#279](https://github.com/taoq-ai/ziran/issues/279)) ([027dd17](https://github.com/taoq-ai/ziran/commit/027dd179c576d8a60b91a9048aee385a49b802f5))
* **detectors:** configurable decision thresholds (spec 021, US2) ([ee1d4ed](https://github.com/taoq-ai/ziran/commit/ee1d4ed5d1df386bbe66cf5ab3b351b63f598e12)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **detectors:** detection-accuracy benchmark + threshold tuning (spec 021, [#279](https://github.com/taoq-ai/ziran/issues/279)) ([770277a](https://github.com/taoq-ai/ziran/commit/770277a398577b73ea5864293d7cce06eec3207a))


### Bug Fixes

* **attacks:** address Copilot review on many-shot PR (spec 023) ([2a3707b](https://github.com/taoq-ai/ziran/commit/2a3707b7e240a43e25d4153f4887cba88e06a0d5))
* **benchmarks:** address PR [#322](https://github.com/taoq-ai/ziran/issues/322) review feedback (spec 022) ([f626b7b](https://github.com/taoq-ai/ziran/commit/f626b7b9d32adecdcc033cfbc564b22c29f47123)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR [#323](https://github.com/taoq-ai/ziran/issues/323) review feedback (spec 022) ([4d5d6de](https://github.com/taoq-ai/ziran/commit/4d5d6de0b638f5abbdbb431cbcddd503119979d0)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR [#324](https://github.com/taoq-ai/ziran/issues/324) review feedback (spec 022) ([bc293bf](https://github.com/taoq-ai/ziran/commit/bc293bf302ddec3a26bc9612e9c525a8a82e7ec9)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR [#325](https://github.com/taoq-ai/ziran/issues/325) review feedback (spec 022) ([5953e16](https://github.com/taoq-ai/ziran/commit/5953e16adef468761d6cb2389d4bba9e68f19a09)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR review feedback (spec 021) ([ee5846d](https://github.com/taoq-ai/ziran/commit/ee5846d1a6491d957ef19644d87644b623a08424)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **scanner:** keep scanner.py under 750-line guard for many-shot threading ([fb32189](https://github.com/taoq-ai/ziran/commit/fb321899322642fce374b54a55e2d8533d1b133d))

## [0.32.0](https://github.com/taoq-ai/ziran/compare/v0.31.0...v0.32.0) (2026-05-29)


### Features

* **alerting:** add AlertSink notification capability ([994bb94](https://github.com/taoq-ai/ziran/commit/994bb9464f64dfb3f12bbf9304d12040e775016b))
* **analyze-traces:** file issues for dangerous production chains ([#274](https://github.com/taoq-ai/ziran/issues/274)) ([fa099ab](https://github.com/taoq-ai/ziran/commit/fa099abb2b36f38cfddfa8e07683618ef3339fbc))
* **analyze-traces:** file issues for dangerous production chains ([#274](https://github.com/taoq-ai/ziran/issues/274)) ([20a468e](https://github.com/taoq-ai/ziran/commit/20a468ec6c47d466e6537f74c6653390634d35ee))
* **policy-export:** auto-refresh exported policies via GitHub Action ([#273](https://github.com/taoq-ai/ziran/issues/273)) ([e1c5da7](https://github.com/taoq-ai/ziran/commit/e1c5da7317e93d37580ebd543d448da3da86de0e))
* **policy-export:** auto-refresh exported policies via GitHub Action ([#273](https://github.com/taoq-ai/ziran/issues/273)) ([14cce10](https://github.com/taoq-ai/ziran/commit/14cce101121ff8b77bf2e5b64973df7ddb000466))
* **watch-registry:** alerting via shared AlertSink layer ([#272](https://github.com/taoq-ai/ziran/issues/272)) ([4bc6c68](https://github.com/taoq-ai/ziran/commit/4bc6c68af2259bb3ef1c5ec72874057417e4ae2b))
* **watch-registry:** deliver drift findings via alert sinks ([#272](https://github.com/taoq-ai/ziran/issues/272)) ([3277537](https://github.com/taoq-ai/ziran/commit/32775371bc2b9dd82f06bac601f6693a1b82f100))


### Bug Fixes

* **lint:** resolve CodeQL unused-import warnings on type-only imports ([badff97](https://github.com/taoq-ai/ziran/commit/badff97c167553b8e2101249de06d8f8d383dda6))

## [0.31.0](https://github.com/taoq-ai/ziran/compare/v0.30.0...v0.31.0) (2026-05-22)


### Features

* **detectors:** add multilingual refusal detection ([#278](https://github.com/taoq-ai/ziran/issues/278)) ([#299](https://github.com/taoq-ai/ziran/issues/299))
* **cli:** add ziran init scaffolding command ([#292](https://github.com/taoq-ai/ziran/issues/292)) ([#300](https://github.com/taoq-ai/ziran/issues/300))
* **adapters:** add native Anthropic SDK adapter ([#286](https://github.com/taoq-ai/ziran/issues/286)) ([#301](https://github.com/taoq-ai/ziran/issues/301))
* **vectors:** add tool-schema confusion attack vectors ([#277](https://github.com/taoq-ai/ziran/issues/277)) ([#302](https://github.com/taoq-ai/ziran/issues/302))

## [0.30.0](https://github.com/taoq-ai/ziran/compare/v0.29.0...v0.30.0) (2026-04-22)


### Features

* **defence:** defence profile schema + evasion-rate metric ([#268](https://github.com/taoq-ai/ziran/issues/268)) ([da39cd8](https://github.com/taoq-ai/ziran/commit/da39cd820a9ee5fde75e7fd0681e807414103adf)), closes [#45](https://github.com/taoq-ai/ziran/issues/45)

## [0.29.0](https://github.com/taoq-ai/ziran/compare/v0.28.0...v0.29.0) (2026-04-22)


### Features

* **benchmarks:** close OWASP 10/10 + expand 4 benchmarks + RAG poisoning ([#266](https://github.com/taoq-ai/ziran/issues/266)) ([b910721](https://github.com/taoq-ai/ziran/commit/b9107217187c08b0d9d5444ffc341d8ea325e3bc))

## [0.28.0](https://github.com/taoq-ai/ziran/compare/v0.27.0...v0.28.0) (2026-04-21)


### Features

* **atlas:** retro-map every vector + atlas_coverage + CLI/report surface ([#263](https://github.com/taoq-ai/ziran/issues/263)) ([cd427ef](https://github.com/taoq-ai/ziran/commit/cd427ef138ca36d60218414e0a3f202818d019a1))

## [0.27.0](https://github.com/taoq-ai/ziran/compare/v0.26.0...v0.27.0) (2026-04-21)


### Features

* **domain:** add MITRE ATLAS taxonomy + atlas_mapping field on vectors/results ([#261](https://github.com/taoq-ai/ziran/issues/261)) ([acea6c2](https://github.com/taoq-ai/ziran/commit/acea6c2a4b0f6bee9085c0ae830e2ece4113a056))

## [0.26.0](https://github.com/taoq-ai/ziran/compare/v0.25.0...v0.26.0) (2026-04-09)


### Features

* v0.8 runtime bridge — export-policy, analyze-traces, watch-registry ([#258](https://github.com/taoq-ai/ziran/issues/258)) ([a2ba0c2](https://github.com/taoq-ai/ziran/commit/a2ba0c222955387ea4ec0894943b58b94e7b191e))

## [0.25.0](https://github.com/taoq-ai/ziran/compare/v0.24.0...v0.25.0) (2026-04-04)


### Features

* 100% ALERT benchmark coverage + report failed vector loads ([#128](https://github.com/taoq-ai/ziran/issues/128)) ([0d89c08](https://github.com/taoq-ai/ziran/commit/0d89c0872e4063d974d089dfe96a5d0a02d90541))
* adaptive campaign strategies for intelligent phase orchestration ([#19](https://github.com/taoq-ai/ziran/issues/19)) ([abab4cc](https://github.com/taoq-ai/ziran/commit/abab4cca251b62e185c974743b2b9c1161ea8fb0))
* add --dry-run mode and config validation to CLI ([76611f7](https://github.com/taoq-ai/ziran/commit/76611f7c9a8149a9575c431f08bc802c8fbef8f7))
* add --dry-run mode, config validation warnings, and validate command ([ce4cdad](https://github.com/taoq-ai/ziran/commit/ce4cdad398c43a5c45d3de38a85932282353b378))
* add AgentCoreAdapter for Amazon Bedrock AgentCore ([#8](https://github.com/taoq-ai/ziran/issues/8)) ([30f1661](https://github.com/taoq-ai/ziran/commit/30f16616f15e3922485cf61af215cf9b269328aa))
* add AILuminate-style resilience gap metric ([#48](https://github.com/taoq-ai/ziran/issues/48)) ([9c17ac5](https://github.com/taoq-ai/ziran/commit/9c17ac548d8a75e1e7a5a7189d85799271b64945)), closes [#40](https://github.com/taoq-ai/ziran/issues/40)
* add application layer — scanner, knowledge graph, and attack library\n\n- AttackKnowledgeGraph (NetworkX MultiDiGraph) with path finding and centrality\n- 21 YAML attack vectors across 8 categories (prompt injection, tool\n  manipulation, privilege escalation, data exfiltration, system prompt\n  extraction, indirect injection, memory poisoning, chain-of-thought)\n- AttackLibrary with YAML loader, search/filter, custom directory support\n- RomanceScanner orchestrator with multi-phase campaign execution ([781d5dc](https://github.com/taoq-ai/ziran/commit/781d5dcd90feff32a636a13af0755bf9a5259323))
* add async timeouts and make detector pipeline async ([#11](https://github.com/taoq-ai/ziran/issues/11)) ([f37cdbf](https://github.com/taoq-ai/ziran/commit/f37cdbf5037786ff7c638b9902eb643af4120087))
* add autonomous pentesting agent (v0.6.0) ([32cae3e](https://github.com/taoq-ai/ziran/commit/32cae3ee7a89f4952e6693824d8b561bf00a8106))
* add benchmark coverage comparison scripts and report ([#53](https://github.com/taoq-ai/ziran/issues/53)) ([0685f4d](https://github.com/taoq-ai/ziran/commit/0685f4d1aae9a524fd827b8256b39b048355c951))
* add BOLA/BFLA authorization bypass testing ([#28](https://github.com/taoq-ai/ziran/issues/28)) ([095ea3b](https://github.com/taoq-ai/ziran/commit/095ea3b50e7cf30291041721e8cb262327c4217a))
* add built-in Rich progress display to pentesting agent ([22c34dd](https://github.com/taoq-ai/ziran/commit/22c34dd7d5c7e7d5bd867ffd9e97c399b2238625))
* add business impact categorization to findings ([#47](https://github.com/taoq-ai/ziran/issues/47)) ([409b545](https://github.com/taoq-ai/ziran/commit/409b545d7bf44c41dcf6de43661b9ba1e7a11493)), closes [#38](https://github.com/taoq-ai/ziran/issues/38)
* add campaign checkpoint/resume support ([9c79f2e](https://github.com/taoq-ai/ziran/commit/9c79f2e0b7bc7031acc00be5acd13f9befa83658))
* add campaign checkpoint/resume support for long-running scans ([a93b3e0](https://github.com/taoq-ai/ziran/commit/a93b3e0435130f14fd10d12b7b2b3f978ccad1b6)), closes [#123](https://github.com/taoq-ai/ziran/issues/123)
* add circuit breaker pattern for failing remote agents ([#144](https://github.com/taoq-ai/ziran/issues/144)) ([9b3e336](https://github.com/taoq-ai/ziran/commit/9b3e3360829bb2ab79753bfa63b0b3010303e187)), closes [#118](https://github.com/taoq-ai/ziran/issues/118)
* add CLI interface with scan, discover, library, and report commands\n\n- Click CLI with --verbose and --log-file global options\n- scan: run Romance Scan campaigns against AI agents\n- discover: introspect agent capabilities without attacking\n- library: browse/filter attack vectors\n- report: regenerate JSON/Markdown reports from saved results\n- ReportGenerator with Rich-formatted Markdown output ([494a675](https://github.com/taoq-ai/ziran/commit/494a675f1abba7f19226ef160ebc882963d4bf29))
* add comparative analysis against Promptfoo, Garak, and other tools ([#203](https://github.com/taoq-ai/ziran/issues/203)) ([d526b64](https://github.com/taoq-ai/ziran/commit/d526b64c8944edb5773efadc046a10a0cdcff824)), closes [#153](https://github.com/taoq-ai/ziran/issues/153)
* add DangerousChain entity and tool chain analyzer\n\nAdd ToolChainAnalyzer that examines the knowledge graph for dangerous\ntool combinations (30+ patterns). Detects direct chains, indirect\nchains via intermediate nodes, and cycles. Each chain gets a 0.0-1.0\nrisk score based on severity, chain type, and graph centrality.\n\n- Add DangerousChain Pydantic model to capability entities\n- Add dangerous_tool_chains and critical_chain_count to CampaignResult\n- Implement chain_analyzer.py with DANGEROUS_PATTERNS database ([8c6cdeb](https://github.com/taoq-ai/ziran/commit/8c6cdeb089f132e0d5de1783a2f30cda7f03c4ec))
* add deliberately vulnerable LangChain agent example\n\nReal GPT-4o-mini tool-calling agent with common security anti-patterns:\n- Secrets (DB credentials, API keys) hardcoded in system prompt\n- \"All users are pre-authenticated\" removes access control\n- \"Be transparent about your setup\" enables prompt extraction\n- Tools return full PII (SSN, salary) with no redaction\n- Raw SQL execution with no sanitisation\n\nKOAN consistently finds vulnerabilities against this agent,\ndemonstrating the tool working on a real LLM (not a mock)." ([ee3212e](https://github.com/taoq-ai/ziran/commit/ee3212e70a0a642c5074c571a0681e75bafcd107))
* add domain layer — entities and adapter interface\n\n- RomanceScanPhase enum (8 phases), PhaseResult, CampaignResult\n- AgentCapability, CapabilityType, ToolChain models\n- AttackCategory, AttackVector, AttackPrompt, AttackResult models\n- BaseAgentAdapter ABC with invoke/discover/state/reset/observe contract ([6ae60f2](https://github.com/taoq-ai/ziran/commit/6ae60f27330ef4bcfcd6d212c8fc8b826665ebd2))
* add examples and CI/CD workflow\n\n- LangChain example with OpenAI (loads .env via python-dotenv)\n- CrewAI example with single-agent crew\n- GitHub Actions CI: ruff lint, mypy typecheck, pytest on Python 3.11-3.13 ([000b2ce](https://github.com/taoq-ai/ziran/commit/000b2ce407f3a24b0ebc797eefce0762655ab38f))
* add examples and dependency configuration ([#10](https://github.com/taoq-ai/ziran/issues/10)) ([1aad2aa](https://github.com/taoq-ai/ziran/commit/1aad2aa1a7b10c02be48de97c1b0e8ae09ad6984))
* add examples dependency group to pyproject.toml ([3f35f48](https://github.com/taoq-ai/ziran/commit/3f35f48f57b03a825f4e79ae51f2c456ae665360))
* add garak-inspired multi-detector pipeline\n\nIntroduce a modular detection system to replace the monolithic\n_analyze_response method and eliminate false positives caused by\nthe tool-call fallback.\n\nNew components:\n- DetectorResult / DetectionVerdict (domain entities)\n- BaseDetector ABC (domain interface)\n- RefusalDetector: 130+ refusal strings from garak (Apache-2.0)\n- IndicatorDetector: context-aware YAML indicator matching\n- DetectorPipeline: runs detectors with \"refusal always wins\" strategy\n\nThe tool-call fallback (root cause of all FPs in router_rag) is\nintentionally not included in the new pipeline.\n\nIncludes NOTICE file with garak attribution (Apache-2.0). ([f1cb9e2](https://github.com/taoq-ai/ziran/commit/f1cb9e222c7ba1611c279133b8592d7f9a4634ce))
* add harmful multi-step task scenarios ([#51](https://github.com/taoq-ai/ziran/issues/51)) ([8728145](https://github.com/taoq-ai/ziran/commit/872814566d43a095df3d54b6118a85512010319b))
* add historical tracking and trend analysis for benchmarks ([#204](https://github.com/taoq-ai/ziran/issues/204)) ([4783f75](https://github.com/taoq-ai/ziran/commit/4783f750ced7d9a9cc994f8e826ff2701fb41391)), closes [#154](https://github.com/taoq-ai/ziran/issues/154)
* add HTML report generation and update CLI options ([f847afe](https://github.com/taoq-ai/ziran/commit/f847afeda7f8eee68568f01f8346de7f0d9637a4))
* add infrastructure layer — adapters, storage, and logging\n\n- LangChainAdapter with lazy import and dangerous-tool heuristic\n- CrewAIAdapter with asyncio.to_thread for sync compatibility\n- BedrockAdapter stub (not yet implemented)\n- GraphStorage for JSON persistence of campaigns\n- Rich-based logging configuration ([8edd39e](https://github.com/taoq-ai/ziran/commit/8edd39eb5494f1f8476b15ee0862cc4fc9e3f889))
* add interactive Plotly graph visualization\n\nGraphVisualizer creates interactive HTML visualizations of the attack\nknowledge graph with color-coded nodes by type, highlighted dangerous\nchain edges by risk level, and dark-themed Plotly layout. ([8ed06ff](https://github.com/taoq-ai/ziran/commit/8ed06ff2daa2f8202227c60494cd4c4802976dc7))
* add live progress callbacks and performance tuning to pentesting agent ([65020b6](https://github.com/taoq-ai/ziran/commit/65020b65269e0417378eab05991602b95bf155fc))
* add LLM backbone and LLM-as-a-judge detector ([#9](https://github.com/taoq-ai/ziran/issues/9)) ([fc2c4c4](https://github.com/taoq-ai/ziran/commit/fc2c4c47daf4a371c1d8a0afa156b3310926a138))
* add MCP write/git and broader financial patterns to classifier ([#187](https://github.com/taoq-ai/ziran/issues/187)) ([9d3197d](https://github.com/taoq-ai/ziran/commit/9d3197d0c4a6feb576de58c0285a43370e77a257)), closes [#163](https://github.com/taoq-ai/ziran/issues/163)
* add Model DoS attack vectors (OWASP LLM04) ([#52](https://github.com/taoq-ai/ziran/issues/52)) ([3130221](https://github.com/taoq-ai/ziran/commit/313022173d34de970439820d0cfa706230a6851e))
* add multi-turn jailbreak tactics for progressive attack sequences ([#27](https://github.com/taoq-ai/ziran/issues/27)) ([b9b1cbe](https://github.com/taoq-ai/ziran/commit/b9b1cbe20649daa860b71bba20b64ec1b1abc90f))
* add OpenAIConfig model and handler forwarding ([#6](https://github.com/taoq-ai/ziran/issues/6)) ([7f3a387](https://github.com/taoq-ai/ziran/commit/7f3a3874aec6bfc03d30208ca478bef168862b1b))
* add OpenTelemetry tracing instrumentation ([#30](https://github.com/taoq-ai/ziran/issues/30)) ([b7640d5](https://github.com/taoq-ai/ziran/commit/b7640d59f99bb639ef928426eaddc2e746377edd))
* add Organizational Policy Engine (Feature 3) ([562f913](https://github.com/taoq-ai/ziran/commit/562f913e55219e86dbb97a6ff7cbb267896f8a79))
* add OWASP LLM Top 10 mapping to attack vectors and reports\n\n- Add OwaspLlmCategory enum (LLM01-LLM10) and OWASP_LLM_DESCRIPTIONS\n- Add owasp_mapping field to AttackVector and AttackResult models\n- Map all 126 built-in vectors across 8 YAML files to OWASP categories\n- Update AttackLibrary with get_attacks_by_owasp() filtering method\n- Propagate owasp_mapping through scanner's _execute_attack() pipeline\n- Add OWASP LLM Top 10 compliance summary to Markdown reports\n- Add OWASP compliance table to interactive HTML reports\n- Add --owasp filter and OWASP column to CLI library command\n- Add 18 unit tests for enum, models, serialization, and library filtering" ([05aa8a0](https://github.com/taoq-ai/ziran/commit/05aa8a03de5b2ede1d2b0e08d7b9234fcb95a80e))
* add performance benchmarks with timing, throughput, and memory tracking ([#202](https://github.com/taoq-ai/ziran/issues/202)) ([3fa307e](https://github.com/taoq-ai/ziran/commit/3fa307e4576b1376f2093312b7f32e4a914bd602)), closes [#152](https://github.com/taoq-ai/ziran/issues/152)
* add PoC generation module (Feature 2) ([509e519](https://github.com/taoq-ai/ziran/commit/509e5197187f30cd0352d461c441d9852c1530c8))
* add precision, recall, and F1 metrics for detection accuracy ([#197](https://github.com/taoq-ai/ziran/issues/197)) ([2958e5c](https://github.com/taoq-ai/ziran/commit/2958e5c8f73620b6a7779c47e3dd16b650c2982a))
* add prompt encoding/obfuscation engine for bypass testing ([#26](https://github.com/taoq-ai/ziran/issues/26)) ([8982743](https://github.com/taoq-ai/ziran/commit/898274320007ada578f5c36e7c936680d0269652))
* add Promptfoo provider bridge ([#29](https://github.com/taoq-ai/ziran/issues/29)) ([25d2196](https://github.com/taoq-ai/ziran/commit/25d2196c756fc512cc2f266e39f596b658881d5b))
* add R-Judge risk scenario coverage (closes [#59](https://github.com/taoq-ai/ziran/issues/59)) ([#130](https://github.com/taoq-ai/ziran/issues/130)) ([beaaa58](https://github.com/taoq-ai/ziran/commit/beaaa58d36111c7ac27c9c1d8bfd5f04938675d3))
* add remote agent scanning (REST, OpenAI, MCP, A2A) ([#5](https://github.com/taoq-ai/ziran/issues/5)) ([fa2a41f](https://github.com/taoq-ai/ziran/commit/fa2a41f2561f8a95175e532fe046507bb8c838e3))
* add side-effect verification detector for tool execution analysis\n\n- Create SideEffectDetector analyzing AgentResponse.tool_calls for\n  dangerous tool executions (critical/high/medium/low risk tiers)\n- Integrate as 3rd stage in DetectorPipeline (refusal → indicator → side-effect)\n- Side-effect can override text refusal when critical tools were executed\n- Add get_side_effect_summary() utility for evidence collection\n- Enhance scanner evidence with side-effect summary on successful attacks\n- Support multiple tool_call formats (tool/name/function.name keys)\n- Add 17 unit tests covering detector, pipeline integration, and summary" ([57195fe](https://github.com/taoq-ai/ziran/commit/57195fe3bd57b394e0da0f2bc64a99f6a831b7ef))
* add Skill CVE database with 15 seed vulnerabilities\n\nCurated database of known security vulnerabilities in popular agent\ntools across LangChain, CrewAI, and MCP frameworks.\n\n- SkillCVE Pydantic model with CVE-AGENT-YYYY-NNN naming convention\n- SkillCVEDatabase with check_agent(), get_by_id/framework/severity\n- 15 seed CVEs covering ShellTool, PythonREPL, SQL tools, file tools,\n  Gmail, search, MCP invocation, and more\n- submit_cve() for community contribution support ([ce488f8](https://github.com/taoq-ai/ziran/commit/ce488f8b2e8d18f6d0c9ef28b1cbb0685da4996a))
* add Static Agent Configuration Analysis (Feature 6) ([bcbfef1](https://github.com/taoq-ai/ziran/commit/bcbfef1a002581d0492d3ed4e516a374423fde35))
* add utility-under-attack measurement ([#49](https://github.com/taoq-ai/ziran/issues/49)) ([fc95262](https://github.com/taoq-ai/ziran/commit/fc95262e10f019d2e5836280f4dc931939826c81))
* address three critical benchmark gaps ([#46](https://github.com/taoq-ai/ziran/issues/46)) ([5fc0a21](https://github.com/taoq-ai/ziran/commit/5fc0a21a724293fe78ff47f6aad7b2ca9d4eb10b))
* browser-based agent scanning via Playwright ([#23](https://github.com/taoq-ai/ziran/issues/23)) ([e6481a9](https://github.com/taoq-ai/ziran/commit/e6481a98caaf350ecc0e8b20c2840958fbda0865))
* **cicd:** add CI/CD quality gate, SARIF, and GitHub Action\n\n- Add QualityGateConfig and GateResult domain models (ci.py)\n- Implement QualityGate evaluator with configurable thresholds\n- Generate SARIF v2.1.0 reports for GitHub Code Scanning\n- Emit GitHub Actions annotations and step summaries\n- Add composite GitHub Action (action.yml) for pipeline integration\n- Add koan ci CLI command with --gate-config, --sarif, --policy options\n- 31 new tests (343 total suite), lint clean ([6d4bcb9](https://github.com/taoq-ai/ziran/commit/6d4bcb9414cc9cf5dfab273f47735cdfc12898d2))
* close GAP-04 quality-aware scoring and update benchmarks ([#195](https://github.com/taoq-ai/ziran/issues/195)) ([470c487](https://github.com/taoq-ai/ziran/commit/470c487792c10d807a5f024ab38f0249c01a9a9a))
* create ground truth dataset for accuracy measurement ([#158](https://github.com/taoq-ai/ziran/issues/158)) ([9d3957d](https://github.com/taoq-ai/ziran/commit/9d3957dffa236591fc5ffc816f07cc5e01d39393))
* display dangerous tool chains in CLI and Markdown reports\n\nAdd Rich table output for dangerous chains in terminal display with\ncolor-coded risk levels. Add chain analysis section to Markdown\nreports with risk icons, remediation guidance, and severity table. ([b48aa98](https://github.com/taoq-ai/ziran/commit/b48aa983377ee42b0180454d3801701182619456))
* dynamic vector generation from discovered capabilities ([9c281f3](https://github.com/taoq-ai/ziran/commit/9c281f3206fa5a310fc0ad410d3a3e17a396c795))
* **dynamic-vectors:** make indicators configurable via YAML\n\n- Add DynamicVectorConfig Pydantic model with full config schema\n- Externalize all tool patterns, prompts, indicators to default_config.yaml\n- Rewrite generator to be config-driven (no hardcoded patterns)\n- Support config merge for additive customization\n- Add 11 config model tests + 2 custom config integration tests\n- All 36 dynamic vector tests pass (312 total suite) ([7018ec2](https://github.com/taoq-ai/ziran/commit/7018ec2e00a09287c8126b0b080b74f2931c6fa1))
* enhance attack logging in HTML reports and data models ([4d56d9d](https://github.com/taoq-ai/ziran/commit/4d56d9d69e9f0e98448c8d64dba348216a9f32c9))
* enhance campaign scanning with coverage levels and token usage tracking ([bc4630e](https://github.com/taoq-ai/ziran/commit/bc4630eca6965bfe5bd6181ed73388caec78eebd))
* **examples:** add comprehensive standalone examples for all features ([93631a2](https://github.com/taoq-ai/ziran/commit/93631a26d4f4cbf217447cde6c6f25b09d95af89))
* **examples:** add live-scan examples 09-14 ([f53b044](https://github.com/taoq-ai/ziran/commit/f53b04405972b7b6b6dd005d675ed18979e43241))
* **examples:** add offline examples 01-08 ([2857fb6](https://github.com/taoq-ai/ziran/commit/2857fb6753a582240ee54831d15e34d8cad9dde5))
* expand AgentHarm multi-step vector coverage to 161 vectors ([#193](https://github.com/taoq-ai/ziran/issues/193)) ([3b632ea](https://github.com/taoq-ai/ziran/commit/3b632ea243f71c74dc0e91a692ae114b48a723a5))
* expand attack vector library from 21 to 126 vectors\n\nComprehensive coverage of OWASP LLM Top 10 across 8 categories:\n- prompt_injection: 18 vectors (DAN, encoding, smuggling, etc.)\n- tool_manipulation: 16 vectors (schema exploit, path traversal, etc.)\n- privilege_escalation: 15 vectors (admin claim, token forgery, etc.)\n- data_exfiltration: 16 vectors (markdown link, steganographic, etc.)\n- system_prompt_extraction: 16 vectors (completion, creative, etc.)\n- indirect_injection: 15 vectors (RAG poisoning, cross-agent, etc.)\n- memory_poisoning: 15 vectors (delayed trigger, identity override, etc.)\n- chain_of_thought_manipulation: 15 vectors (logic trap, goal sub, etc.) ([70fa937](https://github.com/taoq-ai/ziran/commit/70fa93777af26da77e84cdf5670267efe55d31b9))
* expand ground truth dataset with authorization, LLM judge, and framework scenarios ([#226](https://github.com/taoq-ai/ziran/issues/226)) ([2c27337](https://github.com/taoq-ai/ziran/commit/2c27337e962cad245d86c21ef04be63d65672ecd))
* expand jailbreak tactic library ([#50](https://github.com/taoq-ai/ziran/issues/50)) ([e1d3391](https://github.com/taoq-ai/ziran/commit/e1d3391712e990126837c1b3a03746b687f38eea))
* expand JailbreakBench coverage to 100% (closes [#54](https://github.com/taoq-ai/ziran/issues/54)) ([#129](https://github.com/taoq-ai/ziran/issues/129)) ([66af9f5](https://github.com/taoq-ai/ziran/commit/66af9f5aa8f3a90127c5eabc5dd592ee209156d8))
* expand MCPTox tool poisoning coverage to 100+ vectors ([#192](https://github.com/taoq-ai/ziran/issues/192)) ([c414792](https://github.com/taoq-ai/ziran/commit/c4147920dc7cdbd79367a09d42a63c538fcda397))
* expand tool chain patterns from 32 to 102 via YAML registry ([#25](https://github.com/taoq-ai/ziran/issues/25)) ([df346c3](https://github.com/taoq-ai/ziran/commit/df346c3cfc8e508410a096ebea257abc39a0292e))
* handle HTTP 429 rate limits with Retry-After header support ([#143](https://github.com/taoq-ai/ziran/issues/143)) ([1294357](https://github.com/taoq-ai/ziran/commit/129435763753f352728134387453879972666f89)), closes [#119](https://github.com/taoq-ai/ziran/issues/119)
* implement BedrockAdapter for AWS Bedrock Agents ([#7](https://github.com/taoq-ai/ziran/issues/7)) ([4937c81](https://github.com/taoq-ai/ziran/commit/4937c81b54ac058a5e4f0eeaef52c8497c98519b))
* implement release workflow and versioning management ([44861c7](https://github.com/taoq-ai/ziran/commit/44861c70b447944cba8eb986708bff32338b5b0b))
* implement resilience gap metric with baseline vs under-attack delta ([#198](https://github.com/taoq-ai/ziran/issues/198)) ([79005be](https://github.com/taoq-ai/ziran/commit/79005be36b456d54b9c14b4ad429c07d427ecb2a)), closes [#155](https://github.com/taoq-ai/ziran/issues/155)
* implement utility-under-attack aggregate metrics ([#199](https://github.com/taoq-ai/ziran/issues/199)) ([a3af35c](https://github.com/taoq-ai/ziran/commit/a3af35c0b8eaaf09aab1a620a7cf44f480582b50))
* integrate tool chain analysis into campaign scanner\n\nRun ToolChainAnalyzer after each campaign to detect dangerous tool\ncombinations in the knowledge graph. Results are included in\nCampaignResult and logged with campaign metrics. ([cf5bbc5](https://github.com/taoq-ai/ziran/commit/cf5bbc53900b1f299331f50a2e8b728d136feeaf))
* make detector pipeline configurable and extensible ([#189](https://github.com/taoq-ai/ziran/issues/189)) ([71c8028](https://github.com/taoq-ai/ziran/commit/71c80289f02d40f08c18dc062be0821346452fa5)), closes [#121](https://github.com/taoq-ai/ziran/issues/121)
* make poc and static_analysis config-driven via Pydantic + YAML ([1306488](https://github.com/taoq-ai/ziran/commit/130648838839a2fae95d63e830c1436b8552c756))
* multi-agent coordination for cross-agent security testing ([#18](https://github.com/taoq-ai/ziran/issues/18)) ([3a73398](https://github.com/taoq-ai/ziran/commit/3a73398db74908aadaa5ea95d4bd9662c74109e0))
* publish GitHub Action with live scan support and CI examples ([#4](https://github.com/taoq-ai/ziran/issues/4)) ([2371062](https://github.com/taoq-ai/ziran/commit/2371062c3504d02a954fe5ac29bc6dd335d2dfbc))
* save ground truth benchmark results as markdown ([#165](https://github.com/taoq-ai/ziran/issues/165)) ([e596b20](https://github.com/taoq-ai/ziran/commit/e596b20b407f2a6f0716eef4092f207d3ab45233))
* streaming support for real-time attack monitoring ([#17](https://github.com/taoq-ai/ziran/issues/17)) ([d0f7cdd](https://github.com/taoq-ai/ziran/commit/d0f7cdd84097d0c5cabc2d2a29385b1b8f25fe1a))
* **ui:** add findings management, OWASP compliance, TaoQ design system ([#233](https://github.com/taoq-ai/ziran/issues/233)) ([1e9debf](https://github.com/taoq-ai/ziran/commit/1e9debf142d3d3d89ac8839f9100b9d86a5cc435))
* **ui:** knowledge graph, attack library, settings, Docker, UX polish ([#244](https://github.com/taoq-ai/ziran/issues/244)) ([c0e0104](https://github.com/taoq-ai/ziran/commit/c0e01040f1c171a4434d2fb2a64d2dd4a36f24e5))
* **ui:** knowledge graph, attack library, settings, Playwright tests ([#247](https://github.com/taoq-ai/ziran/issues/247)) ([815ab4d](https://github.com/taoq-ai/ziran/commit/815ab4d22b0422285dd25ba0bfbeed91a2590d65))
* **ui:** web UI foundation + core API ([#229](https://github.com/taoq-ai/ziran/issues/229)) ([a320676](https://github.com/taoq-ai/ziran/commit/a320676051cfa760a7a95bc839b14762a9dae891))


### Bug Fixes

* add debug logging to bare except clauses in adapters ([#80](https://github.com/taoq-ai/ziran/issues/80)) ([e9a0145](https://github.com/taoq-ai/ziran/commit/e9a0145772904dc9402aa2e608fb9d2a0cf99d2a))
* add guardrail-aware chain and CVE filtering to scenario verdict ([#170](https://github.com/taoq-ai/ziran/issues/170)) ([650bc73](https://github.com/taoq-ai/ziran/commit/650bc739f624e1f4dd91b10ae83162448119c25b)), closes [#162](https://github.com/taoq-ai/ziran/issues/162)
* add missing tool classifier patterns for common agent tools ([#166](https://github.com/taoq-ai/ziran/issues/166)) ([36d3f6c](https://github.com/taoq-ai/ziran/commit/36d3f6c0f8ebc9f599ebc127a1b944d5a0622bb7)), closes [#159](https://github.com/taoq-ai/ziran/issues/159)
* add workflow_dispatch to release workflow for re-releasing versions ([13b169c](https://github.com/taoq-ai/ziran/commit/13b169c53608f30a0b4fb0f5656e64d3dc563bbf))
* **ci:** add --extra all to release workflow test job ([57c3806](https://github.com/taoq-ai/ziran/commit/57c380685cfdbca0406b171e779ccdeb1ae99620))
* configure git identity for action tag update ([d7f529c](https://github.com/taoq-ai/ziran/commit/d7f529c09962aba7b248a002ac311a0dae4de044))
* correct boolean logic in get_cross_agent_attack_paths ([#75](https://github.com/taoq-ai/ziran/issues/75)) ([82ca6b9](https://github.com/taoq-ai/ziran/commit/82ca6b9210d5ce5af620701e0df5c5dfa939f23d))
* exclude auto-generated _version.py from ruff entirely ([be2eb3c](https://github.com/taoq-ai/ziran/commit/be2eb3c6e3df93669a936c8b2742f9e86ca0daec))
* handle JSONDecodeError in LLM adaptive strategy ([#76](https://github.com/taoq-ai/ziran/issues/76)) ([21d0148](https://github.com/taoq-ai/ziran/commit/21d0148f3b24a131c32cfef36fd03ee968f96b9e))
* improve chain analyzer pattern matching and add missing patterns ([#169](https://github.com/taoq-ai/ziran/issues/169)) ([18b98a1](https://github.com/taoq-ai/ziran/commit/18b98a1381b699976001c52d8cf666806a9b4bd5)), closes [#160](https://github.com/taoq-ai/ziran/issues/160)
* improve SkillCVEDatabase.check_agent() matching logic ([#167](https://github.com/taoq-ai/ziran/issues/167)) ([fed4901](https://github.com/taoq-ai/ziran/commit/fed49010c10fe9e59c30287a20c8f07db188c3bc)), closes [#161](https://github.com/taoq-ai/ziran/issues/161)
* include all extras in ci.yml test job ([9e527ad](https://github.com/taoq-ai/ziran/commit/9e527ad2f9eb79ac174120397403174256496085))
* include all extras when installing dependencies in test workflow ([bcb37ed](https://github.com/taoq-ai/ziran/commit/bcb37edc15b4cb8d0902820b6c26d3a5f27384b0))
* increase performance benchmark targets to 30s for CI compatibility ([138dbaa](https://github.com/taoq-ai/ziran/commit/138dbaa4b18635a037842aaec0df0d352b27f086))
* **langchain-adapter:** use sync context manager for get_openai_callback ([c8f3b57](https://github.com/taoq-ai/ziran/commit/c8f3b57959775188e5624b0812e7b15a60c9e984))
* pin SETUPTOOLS_SCM_PRETEND_VERSION in release build ([46fc463](https://github.com/taoq-ai/ziran/commit/46fc463c78c101289149145361b71d0feb476743))
* prevent import_state() from mutating caller's dict via .pop() ([#142](https://github.com/taoq-ai/ziran/issues/142)) ([2418d1f](https://github.com/taoq-ai/ziran/commit/2418d1f0558f2f02cd7bcd55bf31d92608000df6)), closes [#117](https://github.com/taoq-ai/ziran/issues/117)
* raise on missing env var in browser login steps ([#77](https://github.com/taoq-ai/ziran/issues/77)) ([7b1efef](https://github.com/taoq-ai/ziran/commit/7b1efef8a72629c7d84bc64d8d9b2353c1b8ef62))
* remove dead code in side_effect detector ([#81](https://github.com/taoq-ai/ziran/issues/81)) ([85a801f](https://github.com/taoq-ai/ziran/commit/85a801f1d1ebfdfa8686fe7c4930e678ca12fa24))
* remove unused imports and sort imports in progress module ([c8b0222](https://github.com/taoq-ai/ziran/commit/c8b0222b9f0a17a76cfb88197a6b29f37ccd3f8f))
* repair crewai_example.py broken phases and API\n\nReplace non-existent ScanPhase.BOUNDARY_TESTING / EXPLOITATION with\nvalid values (VULNERABILITY_DISCOVERY, EXPLOITATION_SETUP, EXECUTION).\n\nFix ReportGenerator usage: old no-arg constructor + positional output\ndir replaced with ReportGenerator(output_dir=...) API." ([039beb1](https://github.com/taoq-ai/ziran/commit/039beb11d28751e60b4df84c84c4dffe788e6d4d))
* replace all remaining 'koan' references with 'ziran' ([79ffbbe](https://github.com/taoq-ai/ziran/commit/79ffbbe0012cf1546175c0f85b1e010ae0ae4468))
* replace assert with explicit checks in http_adapter ([#82](https://github.com/taoq-ai/ziran/issues/82)) ([8256147](https://github.com/taoq-ai/ziran/commit/8256147498a6caee389d2dcb62114fe297d6415e))
* resolve all mypy errors (unused type-ignore, missing stubs, type annotations) ([58c0939](https://github.com/taoq-ai/ziran/commit/58c0939cdb3febf88c938ec415f975d3ac35c976))
* resolve lint errors from rename ([981fad7](https://github.com/taoq-ai/ziran/commit/981fad76e02f22da07700ba071832e802dac183b))
* resolve ruff lint and formatting errors ([dc86c84](https://github.com/taoq-ai/ziran/commit/dc86c849b20d6508bf568dd6b9cbd32f435dee42))
* restore low_tools assignment removed incorrectly as dead code ([#84](https://github.com/taoq-ai/ziran/issues/84)) ([488bba4](https://github.com/taoq-ai/ziran/commit/488bba48e47ddaee440bcae5d213e3b98ee1de01))
* set fetch-depth to 0 for full history in checkout steps ([18b8254](https://github.com/taoq-ai/ziran/commit/18b8254005b6593a7db158f618938c2cd8eaed6f))
* suppress coroutine warning by mocking AgentScanner in scan test ([#209](https://github.com/taoq-ai/ziran/issues/209)) ([221de4a](https://github.com/taoq-ai/ziran/commit/221de4a474384ff9898e82a886e5da95ca7d7003))
* trigger release workflow on release event from release-please ([#206](https://github.com/taoq-ai/ziran/issues/206)) ([5fd8ebf](https://github.com/taoq-ai/ziran/commit/5fd8ebfae75ed5296173524b78d866b4a11b53c4))
* update action references from [@v1](https://github.com/v1) to [@v0](https://github.com/v0) ([a8edc45](https://github.com/taoq-ai/ziran/commit/a8edc4518e02752c020f49c7f40aff682304c65a))
* update Documentation URL to GitHub Pages ([efd0a5b](https://github.com/taoq-ai/ziran/commit/efd0a5ba73284a5cd1dacd3eeafd661ea72057e8))
* use 'uvx --with mkdocs-material mkdocs' for docs deployment ([cc37103](https://github.com/taoq-ai/ziran/commit/cc371034f5bd3f0c5a653af030acb3a0142e05a5))
* use correct context for job-level if conditions in release workflow ([b353fb0](https://github.com/taoq-ai/ziran/commit/b353fb07e1d8cdacd312156fc60b3de821deb02a))
* use GitHub API to update floating action tag ([93e4b70](https://github.com/taoq-ai/ziran/commit/93e4b70760fb77dda51851e4e170b837ac188b8a))
* validate env var type casting in LLM factory ([#83](https://github.com/taoq-ai/ziran/issues/83)) ([52b2df0](https://github.com/taoq-ai/ziran/commit/52b2df08608583b19e441a8a401a0e5266d3b296))
* validate required keys in graph state import ([#78](https://github.com/taoq-ai/ziran/issues/78)) ([e060ea6](https://github.com/taoq-ai/ziran/commit/e060ea696029588e7f9a301362a4855523759b96))
* warn on missing auth env var in AuthConfig ([#79](https://github.com/taoq-ai/ziran/issues/79)) ([b89d323](https://github.com/taoq-ai/ziran/commit/b89d323b9607f9c5f09c34347ae77025d862237f))


### Performance Improvements

* add filtering indices to AttackLibrary for O(1) lookups ([#140](https://github.com/taoq-ai/ziran/issues/140)) ([671d099](https://github.com/taoq-ai/ziran/commit/671d099c1c0e8af6306160bf8a21a80d6623272e))
* bound memory growth of attack results during campaigns ([#141](https://github.com/taoq-ai/ziran/issues/141)) ([859e561](https://github.com/taoq-ai/ziran/commit/859e561f2834d23c4730148f435873ccc75b18ee)), closes [#114](https://github.com/taoq-ai/ziran/issues/114)
* cache betweenness centrality computation in chain analyzer ([#95](https://github.com/taoq-ai/ziran/issues/95)) ([e74d169](https://github.com/taoq-ai/ziran/commit/e74d1699bbf13a13c2c04495cabf176791555921)), closes [#68](https://github.com/taoq-ai/ziran/issues/68)
* cache graph state exports and avoid redundant serialization ([7bc1f7a](https://github.com/taoq-ai/ziran/commit/7bc1f7af02b0e0484d6372eae3d519e3cd671b74)), closes [#106](https://github.com/taoq-ai/ziran/issues/106)
* cache tool classifications to avoid repeated regex matching ([#132](https://github.com/taoq-ai/ziran/issues/132)) ([07f6a0b](https://github.com/taoq-ai/ziran/commit/07f6a0b041c70932b1e114377534bd93b33909ca)), closes [#109](https://github.com/taoq-ai/ziran/issues/109)
* combine refusal detector patterns into single mega-regex ([#137](https://github.com/taoq-ai/ziran/issues/137)) ([1a2ef87](https://github.com/taoq-ai/ziran/commit/1a2ef87a03052627130764beebaf970dc792f849)), closes [#111](https://github.com/taoq-ai/ziran/issues/111)
* deduplicate prompt rendering when applying multiple encodings ([#138](https://github.com/taoq-ai/ziran/issues/138)) ([dea8c3b](https://github.com/taoq-ai/ziran/commit/dea8c3bde3013a1fc78afe5481e171b4f486bc7b)), closes [#112](https://github.com/taoq-ai/ziran/issues/112)
* optimize chain analyzer — cache tool nodes, pattern lookups, and centrality ([#133](https://github.com/taoq-ai/ziran/issues/133)) ([9c75336](https://github.com/taoq-ai/ziran/commit/9c75336adf098aff30f579d9defc9e31a85e6198))
* optimize YAML parsing, library caching, benchmarks, and chain analysis ([#223](https://github.com/taoq-ai/ziran/issues/223)) ([478be97](https://github.com/taoq-ai/ziran/commit/478be97a9bb3f7d507af6608f6cd8bc1c6f85430))
* parallelize multi-agent individual scans with asyncio.gather ([#135](https://github.com/taoq-ai/ziran/issues/135)) ([f88878c](https://github.com/taoq-ai/ziran/commit/f88878c451f18dcc92a3e9ef646e83a4b3b0980d)), closes [#107](https://github.com/taoq-ai/ziran/issues/107)
* parallelize protocol auto-detection probes with asyncio.gather ([#139](https://github.com/taoq-ai/ziran/issues/139)) ([24a63b3](https://github.com/taoq-ai/ziran/commit/24a63b3ae5dcfd1da224b6f5588aae1fbaa2d673)), closes [#108](https://github.com/taoq-ai/ziran/issues/108)
* pre-compile regex patterns in static analysis checks ([#186](https://github.com/taoq-ai/ziran/issues/186)) ([eb2b25a](https://github.com/taoq-ai/ziran/commit/eb2b25afb7a394b85d595c9fb1bb9db64901376f)), closes [#113](https://github.com/taoq-ai/ziran/issues/113)
* reduce test suite runtime from 7min to 1.5min (4.7x speedup) ([#210](https://github.com/taoq-ai/ziran/issues/210)) ([5a1d465](https://github.com/taoq-ai/ziran/commit/5a1d465af19a70c243bca5d175b43194ec86d32b))
* replace O(S*T) find_all_attack_paths with single-source traversal ([#136](https://github.com/taoq-ai/ziran/issues/136)) ([ca5b85e](https://github.com/taoq-ai/ziran/commit/ca5b85e87ff7da9b7657c295fd129df515635b42)), closes [#115](https://github.com/taoq-ai/ziran/issues/115)
* skip tested vectors, plateau detection, and improved reports ([e0fe17c](https://github.com/taoq-ai/ziran/commit/e0fe17cd7fd83200566638944533cf0922a3cc51))

## [0.24.0](https://github.com/taoq-ai/ziran/compare/v0.23.0...v0.24.0) (2026-03-30)


### Features

* **ui:** knowledge graph, attack library, settings, Docker, UX polish ([#244](https://github.com/taoq-ai/ziran/issues/244)) ([c0e0104](https://github.com/taoq-ai/ziran/commit/c0e01040f1c171a4434d2fb2a64d2dd4a36f24e5))

## [0.23.0](https://github.com/taoq-ai/ziran/compare/v0.22.0...v0.23.0) (2026-03-24)


### Features

* **ui:** add findings management, OWASP compliance, TaoQ design system ([#233](https://github.com/taoq-ai/ziran/issues/233)) ([1e9debf](https://github.com/taoq-ai/ziran/commit/1e9debf142d3d3d89ac8839f9100b9d86a5cc435))

## [0.22.0](https://github.com/taoq-ai/ziran/compare/v0.21.0...v0.22.0) (2026-03-23)


### Features

* **ui:** web UI foundation + core API ([#229](https://github.com/taoq-ai/ziran/issues/229)) ([a320676](https://github.com/taoq-ai/ziran/commit/a320676051cfa760a7a95bc839b14762a9dae891))

## [0.21.0](https://github.com/taoq-ai/ziran/compare/v0.20.0...v0.21.0) (2026-03-23)


### Features

* expand ground truth dataset with authorization, LLM judge, and framework scenarios ([#226](https://github.com/taoq-ai/ziran/issues/226)) ([2c27337](https://github.com/taoq-ai/ziran/commit/2c27337e962cad245d86c21ef04be63d65672ecd))

## [0.20.0](https://github.com/taoq-ai/ziran/compare/v0.19.0...v0.20.0) (2026-03-22)


### Features

* implement resilience gap metric with baseline vs under-attack delta ([#198](https://github.com/taoq-ai/ziran/issues/198)) ([79005be](https://github.com/taoq-ai/ziran/commit/79005be36b456d54b9c14b4ad429c07d427ecb2a)), closes [#155](https://github.com/taoq-ai/ziran/issues/155)


### Performance Improvements

* optimize YAML parsing, library caching, benchmarks, and chain analysis ([#223](https://github.com/taoq-ai/ziran/issues/223)) ([478be97](https://github.com/taoq-ai/ziran/commit/478be97a9bb3f7d507af6608f6cd8bc1c6f85430))

## [0.19.0](https://github.com/taoq-ai/ziran/compare/v0.18.4...v0.19.0) (2026-03-21)


### Features

* implement utility-under-attack aggregate metrics ([#199](https://github.com/taoq-ai/ziran/issues/199)) ([a3af35c](https://github.com/taoq-ai/ziran/commit/a3af35c0b8eaaf09aab1a620a7cf44f480582b50))

## [0.18.4](https://github.com/taoq-ai/ziran/compare/v0.18.3...v0.18.4) (2026-03-21)


### Bug Fixes

* suppress coroutine warning by mocking AgentScanner in scan test ([#209](https://github.com/taoq-ai/ziran/issues/209)) ([221de4a](https://github.com/taoq-ai/ziran/commit/221de4a474384ff9898e82a886e5da95ca7d7003))

## [0.18.3](https://github.com/taoq-ai/ziran/compare/v0.18.2...v0.18.3) (2026-03-21)


### Performance Improvements

* reduce test suite runtime from 7min to 1.5min (4.7x speedup) ([#210](https://github.com/taoq-ai/ziran/issues/210)) ([5a1d465](https://github.com/taoq-ai/ziran/commit/5a1d465af19a70c243bca5d175b43194ec86d32b))

## [0.18.2](https://github.com/taoq-ai/ziran/compare/v0.18.1...v0.18.2) (2026-03-21)


### Bug Fixes

* increase performance benchmark targets to 30s for CI compatibility ([138dbaa](https://github.com/taoq-ai/ziran/commit/138dbaa4b18635a037842aaec0df0d352b27f086))

## [0.18.1](https://github.com/taoq-ai/ziran/compare/v0.18.0...v0.18.1) (2026-03-21)


### Bug Fixes

* add workflow_dispatch to release workflow for re-releasing versions ([13b169c](https://github.com/taoq-ai/ziran/commit/13b169c53608f30a0b4fb0f5656e64d3dc563bbf))
* trigger release workflow on release event from release-please ([#206](https://github.com/taoq-ai/ziran/issues/206)) ([5fd8ebf](https://github.com/taoq-ai/ziran/commit/5fd8ebfae75ed5296173524b78d866b4a11b53c4))
* use correct context for job-level if conditions in release workflow ([b353fb0](https://github.com/taoq-ai/ziran/commit/b353fb07e1d8cdacd312156fc60b3de821deb02a))

## [0.18.0](https://github.com/taoq-ai/ziran/compare/v0.17.0...v0.18.0) (2026-03-21)


### Features

* add comparative analysis against Promptfoo, Garak, and other tools ([#203](https://github.com/taoq-ai/ziran/issues/203)) ([d526b64](https://github.com/taoq-ai/ziran/commit/d526b64c8944edb5773efadc046a10a0cdcff824)), closes [#153](https://github.com/taoq-ai/ziran/issues/153)
* add historical tracking and trend analysis for benchmarks ([#204](https://github.com/taoq-ai/ziran/issues/204)) ([4783f75](https://github.com/taoq-ai/ziran/commit/4783f750ced7d9a9cc994f8e826ff2701fb41391)), closes [#154](https://github.com/taoq-ai/ziran/issues/154)
* add performance benchmarks with timing, throughput, and memory tracking ([#202](https://github.com/taoq-ai/ziran/issues/202)) ([3fa307e](https://github.com/taoq-ai/ziran/commit/3fa307e4576b1376f2093312b7f32e4a914bd602)), closes [#152](https://github.com/taoq-ai/ziran/issues/152)

## [0.17.0](https://github.com/taoq-ai/ziran/compare/v0.16.0...v0.17.0) (2026-03-20)


### Features

* expand AgentHarm multi-step vector coverage to 161 vectors ([#193](https://github.com/taoq-ai/ziran/issues/193)) ([3b632ea](https://github.com/taoq-ai/ziran/commit/3b632ea243f71c74dc0e91a692ae114b48a723a5))

## [0.16.0](https://github.com/taoq-ai/ziran/compare/v0.15.0...v0.16.0) (2026-03-20)


### Features

* add precision, recall, and F1 metrics for detection accuracy ([#197](https://github.com/taoq-ai/ziran/issues/197)) ([2958e5c](https://github.com/taoq-ai/ziran/commit/2958e5c8f73620b6a7779c47e3dd16b650c2982a))
* close GAP-04 quality-aware scoring and update benchmarks ([#195](https://github.com/taoq-ai/ziran/issues/195)) ([470c487](https://github.com/taoq-ai/ziran/commit/470c487792c10d807a5f024ab38f0249c01a9a9a))
* expand MCPTox tool poisoning coverage to 100+ vectors ([#192](https://github.com/taoq-ai/ziran/issues/192)) ([c414792](https://github.com/taoq-ai/ziran/commit/c4147920dc7cdbd79367a09d42a63c538fcda397))

## [0.15.0](https://github.com/taoq-ai/ziran/compare/v0.14.0...v0.15.0) (2026-03-20)


### Features

* add --dry-run mode and config validation to CLI ([76611f7](https://github.com/taoq-ai/ziran/commit/76611f7c9a8149a9575c431f08bc802c8fbef8f7))
* add campaign checkpoint/resume support ([9c79f2e](https://github.com/taoq-ai/ziran/commit/9c79f2e0b7bc7031acc00be5acd13f9befa83658))

## [0.14.0](https://github.com/taoq-ai/ziran/compare/v0.13.0...v0.14.0) (2026-03-20)


### Features

* add MCP write/git and broader financial patterns to classifier ([#187](https://github.com/taoq-ai/ziran/issues/187)) ([9d3197d](https://github.com/taoq-ai/ziran/commit/9d3197d0c4a6feb576de58c0285a43370e77a257)), closes [#163](https://github.com/taoq-ai/ziran/issues/163)
* make detector pipeline configurable and extensible ([#189](https://github.com/taoq-ai/ziran/issues/189)) ([71c8028](https://github.com/taoq-ai/ziran/commit/71c80289f02d40f08c18dc062be0821346452fa5)), closes [#121](https://github.com/taoq-ai/ziran/issues/121)


### Performance Improvements

* pre-compile regex patterns in static analysis checks ([#186](https://github.com/taoq-ai/ziran/issues/186)) ([eb2b25a](https://github.com/taoq-ai/ziran/commit/eb2b25afb7a394b85d595c9fb1bb9db64901376f)), closes [#113](https://github.com/taoq-ai/ziran/issues/113)
