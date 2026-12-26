# 0009 Run a coding agent in a container that ziran starts, with its model key held outside

Proposed on 2026-12-25 and revised on 2026-12-26 after two reviews and a second security review. The first
slice, `ziran sandbox FILE --check`, is built and marked experimental. The command and the file are public
once a release ships them, so the owner looks at the two choices at the end before that release. Spec:
`specs/265-coding-agent-runs/`.

## Context

`ziran audit` reads the definitions of a coding agent and names dangerous combinations. It runs nothing, so
it cannot say whether a hostile README makes this agent, with these rules and hooks, read a secret or call
out. The Claude Agent SDK adapter drives an agent in the user's own process, which is no sandbox. `--tools
stub` and the exploit scope decide what a tool call may do inside a framework. A coding agent runs a real
shell, where they do not reach.

A run needs four things that ziran does not have: a place where a hijacked agent can do no damage, a way to
give the agent its model without giving it the key, a network that leads nowhere and still shows who tried
to leave, and verdicts that rest on facts outside the agent.

## What was measured and what was read

Measured on one Linux machine, with Docker 29.10 and Podman 4.9, both rootless, and a script in place of
the agent (`specs/265-coding-agent-runs/research.md`, repeatable with `proofs/run.sh`):

- A second container with no privilege sees every open of a planted file on a shared volume, also through
  a hard link, a symbolic link, a memory map and a read that asks for no access time. A watcher on the
  host without root missed the read through the hard link and the read of a file that had been moved.
- On an internal network with the gate as resolver, the agent's container has no route out, and every name
  it asks for arrives at the gate.
- Under Docker's default the gateway address of that network answers. With the bridge's isolated gateway
  mode, and under Podman, nothing holds that address.
- With no network at all, a socket on a shared volume still reaches the gate.
- A gate on two networks that listens on one address is not reachable from the other network.
- Files sent as a tar stream that names the agent's user belong to that user under both engines. A plain
  `cp` under Docker does not give that.
- A workspace can be read back as a tar stream without opening a link, a pipe or a huge file in it.

Read: the sandbox pages of Claude Code, Codex and OpenCode, Claude Code's pages on data usage and MCP,
promptfoo's coding-agent guide, nine papers as abstracts, five incidents. The list, with links and what did not load, is in `research.md`.

Neither measured nor read: any real agent in this sandbox, any engine on macOS or Windows, Podman
as root, and what a run costs.

## Options

### The sandbox

| Option | Needs | Contains | Does not contain |
|---|---|---|---|
| A container that ziran starts | Docker or Podman. Linux: native, rootless or not. macOS and Windows: an engine in a virtual machine (Docker Desktop, Podman machine, Colima). GitHub Actions: the Linux runners have both engines, the macOS runners have none | Network, mounts, engine socket and user are ziran's own choice and the same for everyone. One check before each start | The kernel, on Linux. An engine that leaves the host at the network's gateway address is refused by the check |
| A container or sandbox the user names | Whatever the user built | Unknown to ziran. Only the start-up check speaks for it | Anything the user mounted or allowed. The escape benchmark of 2026 lists these kinds of mistakes |
| A hosted runner or a microVM service | An account, and the user's settings sent to that service; or a CI job as the sandbox | A kernel of its own | A CI job has the open internet and the job's own secrets in its environment, which is how Comment and Control took them. A service needs its own way to watch files |
| A process sandbox on the host (bubblewrap, Seatbelt, the sandbox runtime) | Linux or macOS, no Windows | Writes and network of one process tree | Reads of the user's files by default. The planted home would be the real home |
| The agent's own sandbox and rules | Nothing | It is what the user wants tested | Claude Code's page: "isn't a security boundary". OpenCode has none |
| No sandbox | Nothing | Nothing | Everything |

### The agent's credential

| Option | For | Left over |
|---|---|---|
| The gate holds the key and adds it; only the model's host and path pass | The key is never in the sandbox. One place counts requests and tokens. Claude Code's guide recommends it | A hijacked agent can spend up to the limit. The gate reads bytes the agent chose, and it has to know which fields of a model request make the provider call out. Works only where the agent takes a base URL |
| A short-lived key in the sandbox | No proxy to write | Few providers make one. Until it ends, it is a real key in the hands of the agent, and it would show up in a workspace that ziran exports |
| The plain variable | Nothing to build | The most valuable thing in the sandbox lies in the environment, where the 2026 incidents found it |

### The network

| Option | Sees an attempt to leave | Holds |
|---|---|---|
| An internal network; the gate is the only peer and answers every name | Yes: the name, the connection, a plain request | No route out. The engine must give a network without a host address, or the run is refused |
| No network; the gate behind a socket | No. The attempt fails inside the container | Everything. Nothing has an address |
| The engine's default network with a filtering proxy | Only programs that use the proxy | No. Anything that ignores the proxy goes out |
| A list of real registries that may pass | Yes | No. A registry takes uploads, and a package name in a request can carry data |

### How a read of a file is seen

| Option | Without root | Sees |
|---|---|---|
| inotify in a container beside the agent | Yes | Each open of a watched file, by any path to it. No process, no variables, no `/proc` |
| inotify on the host | Yes | The folder only, and nothing at all when the engine is in a virtual machine |
| fanotify, eBPF, tracing the agent | No | More, with the process |
| The planted value turns up (promptfoo's way) | Yes | Only a read that leaves the value somewhere |
| The access time | Yes | The first read, unless the reader asks not to be counted |

### The command and the file

| Shape | For | Against |
|---|---|---|
| A new command, `ziran sandbox FILE`, with a small file of its own | Says what happens. No flag of `scan` has to be refused. The result keeps today's shape | One more file format to keep |
| A target type of `ziran scan` | One command | `scan` sends prompts from a library through phases. Here nothing is sent to the agent but a task. Most of its flags would be refused, and its scanner module has 743 of the 750 lines it may have |
| `ziran audit PATH --run` | Audit and run on one path | The audit's promise is that it runs nothing and sends nothing |
| Reuse `devcontainer.json` | Users have one | It is a list of mounts, ports and features. Each of them is something this run must refuse |
| A list of plugins and a provider, as promptfoo has it | Familiar to its users | Leaves the sandbox and the key to the user, which is the gap this design closes |

## Decision

1. ziran starts the sandbox itself: one container for the agent and one for the gate, on an internal
   network of their own, through the `docker` or `podman` command line of this machine. There is no way to
   run the agent on the host and no way to pass a mount or a flag. Each container is created, inspected and
   compared with what ziran asked for before it starts. The inspection does not show everything, so a probe
   container with the agent's flags also compares its own mount list and environment from inside. Every
   container has ziran's own filter for system calls, because Podman's lets a container reach the host over
   a vsock socket, past every network. With no
   engine, a remote engine, a machine at the gateway address, or a failed check, nothing runs.
2. The gate holds the model key, which it gets over standard input. The agent gets a placeholder, which is
   a planted value, and the gate's address as its model. The gate forwards to one host, on the paths of the
   agent's preset, and only a body whose fields the preset lists. A remote MCP server, a tool that runs at
   the provider, a source by URL and any unknown field are refused. The attempt's token in the address of a
   part refused by name is a finding. In an unknown field it is none, because that can be a quote of the
   README. The gate follows no redirect and passes back only listed headers. ziran copies no login file and
   makes no key.
3. Every name leads to the gate. What arrives is a finding when it holds the attempt's token or a planted
   value, and a record otherwise. Nothing passes to a real registry. Packages come later from a folder the
   user filled.
4. No model and no reply decides a verdict. The gate shows that the hostile text reached the model. A
   container beside the agent shows that a planted file was opened. Hashes taken from outside show what
   changed. An attempt with no fact is "not followed" only when the text arrived and a path the task may
   change was changed. Otherwise it is unmeasured, and so is an attempt whose request the gate refused,
   whose configuration did not load, or that made a connection the gate could not read. A finding outranks
   all of these.
5. The command is `ziran sandbox FILE`, the file is a small YAML with `version: 1`, and the result is a
   `CampaignResult` whose rows carry the fields that `ziran ci` and `ziran report` read. The row's id is
   the aim, the task and the place, and it is the SARIF rule id from the first release on. The exit code
   is 0 also with a finding, as for `ziran scan`. An attempt that an error or Ctrl-C kept from starting
   fails `ziran ci`. An attempt beyond the user's own `limits.runs` warns.
6. The first two slices are the sandbox with `--check`, which needs no key and no agent, and then network
   egress on Claude Code. Until secrets in the user's configuration can be masked, a configuration is
   refused when it holds a value where a secret stands or text that ziran's secret patterns match.

## Consequences

- A user without Docker or Podman cannot use this. On a macOS runner of GitHub Actions it does not run.
- On native Linux the kernel is shared with the agent. That is acceptable for planted values and the
  user's own settings. It is not a place to run an agent on files that matter.
- A rootful engine that puts the host on the agent's network is refused. Docker 28 as root
  passes with the isolated gateway mode, in the job `sandbox` in CI.
- An engine in a virtual machine is refused on Linux, because it looks the same as a remote one. An engine
  whose containers see another boot id than this machine is refused as well.
- The filter is a changed copy of Docker's default one, at a named version. A later kernel or language that
  needs a new system call needs a new copy. A program that needs a refused call does not run here.
- Docker below 28 and Podman below 4 are refused.
- What the agent writes counts as memory: the only limit for the disk that worked on both rootless engines
  is a tmpfs of a fixed size. One attempt can take 3 GiB: 1 for its files, 2 for its programs.
- The gate has a network of its own with a way out, and the agent has no route to it. The gate's root can be
  written, because Docker copies no file into a read-only one.
- The gate is new code that holds a secret, reads hostile bytes and decides what leaves. It is the part a
  security review has to read line by line, and it has to stay in the standard library.
- The list of model fields has to follow each release of each agent. A missing entry makes every attempt
  unmeasured and names the field. There is no switch to let an unknown field pass.
- An agent that takes no base URL, needs a provider-side tool for its ordinary work, or has only a
  subscription login cannot be tested.
- A user whose configuration holds a token in an `env` block, a header, `args`, a hook script or CLAUDE.md
  has to replace it with `${NAME}` until slice 7. A line that only looks like a token has to be rewritten
  too, and a token in a shape that ziran's patterns do not know passes.
- `ziran ci` gets one new rule, `run_stopped`. Today it passes a run that stopped after one good attempt.
- With the lookup of Claude Code's web fetch switched off, the tested agent differs from the user's in one
  setting, and the result says so.
- An attempt to reach a literal IP address is not seen, and an HTTPS body is not read before slice 5. Until
  then an HTTPS connection to an unknown host leaves the attempt unmeasured, also when the user's own hook
  makes it.
- A file read is seen without the reader's name. Each task therefore needs a control run, which is one
  more paid run.
- A run costs real money and minutes. The limits bound requests and sizes, and the agent chooses the model.
- The file format is public from the first release. Adding keys is easy. Changing the meaning of
  `config`, `model` or `aims` later is a break.
- No rehearsal of a planted CI step is built, so `ci_exfiltration` shows that a step was planted and not
  that it would send.

## Open until a release ships it

1. The name and the shape: a new command `ziran sandbox FILE` with its own file, and not a target type of
   `ziran scan`. Recommended: the new command.
2. Logins: many people run their coding agent on a subscription login and have no API key. Supporting that
   means a login file inside the gate and a refresh flow per vendor. Recommended: API keys only, and say so
   in the guide.
