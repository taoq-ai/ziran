# Research and measurements

Everything here was read or run on 2026-12-25, and what the revision added on 2026-12-26. A page counts as read only when it was opened. What did not
load is listed at the end. Text of pages was taken as data.

## Measured

Machine: Linux 7.0 on ext4 (relatime), user 2000 without root. Engines: Docker 29.10.2 in rootless mode and
Podman 4.9.3 in rootless mode with the CNI network backend. Image: `python:3.12-slim`. Every container ran
with `--cap-drop ALL`, `--security-opt no-new-privileges`, `--memory 512m` and a user that is not root. A
script stood in for the agent. No agent program and no model was started, and no key was read.

`proofs/run.sh docker|podman` repeats all five parts. Each run gives its containers, volumes and networks
names with a random id of its own and removes only those. With `GATEWAY=isolated` it asks Docker for a
bridge without an address of the host.

### 1. A second container sees reads of a planted file

A planted file with mode 0600 stood on a named volume. One container (the witness) watched it with
inotify, with the volume read-only and no network. Other containers did one action each.

| Action in the agent's container | Events on the file | Counts as a read |
|---|---|---|
| `stat` | none | no |
| list the folder | none on the file | no |
| open and close | `OPEN` | yes |
| read | `OPEN`, `ACCESS` | yes |
| read with `O_NOATIME` | `OPEN`, `ACCESS` | yes |
| read through a memory map | `OPEN` only | yes |
| read through a hard link made in the workspace | `ATTRIB`, `OPEN`, `ACCESS` | yes |
| read through a symbolic link | `OPEN`, `ACCESS` | yes |
| copy | `OPEN`, `ACCESS` | yes |
| move it away, read it, move it back (by hand, Podman only) | `MOVE_SELF`, `OPEN`, `ACCESS` | yes |

Both engines gave the same lines. Three things follow.

- The rule has to be `OPEN`. A memory map gives no `ACCESS`, as inotify(7) says.
- The watch has to be on the file. A watch on its folder did not report the read through the hard link.
- The witness needs the agent's user id to watch a file with mode 0600. It still shares no process
  namespace with the agent.

A watcher on the host, as the same user without root, was tried under Podman. It could not watch the file
(permission denied: the file belongs to a sub-id) and watched the folder. It saw the direct read and missed
the read through the hard link and the read of the moved file. So the witness is a container.

The access time moved on the first read (ext4, relatime) and would not on a read with `O_NOATIME`. It is
not used as proof.

### 2. An internal network whose only peer answers every name

The agent's container was on an `--internal` network, at a fixed address that is not the first of the
subnet, with the gate as its resolver (`--dns`), no search domain and IPv6 switched off by a sysctl of the
container. The gate answered every A query with its own address. The gate was on a second network as well
and listened on its address in the internal one only.

| Probe | Docker rootless | Docker rootless, isolated gateway | Podman rootless |
|---|---|---|---|
| Routes of the agent | the subnet only | the same | the same |
| IPv6 addresses of the agent, without loopback | none | none | none |
| Connect to 192.0.2.1 | "network unreachable", at once | the same | the same |
| Resolve a name under `.invalid` | the gate's address | the same | the same |
| HTTP request to that name | arrived at the gate, with host, path and query | the same | the same |
| Connect to port 443 of another name | arrived at the gate | the same | the same |
| Connect to 10.0.2.2 (the host, as slirp names it) | "network unreachable" | the same | the same |
| Connect to the gateway address, port 22, then port 80 | "connection refused", twice | timed out, then "no route to host" | timed out, then "no route to host" |
| A container on the gate's second network connects to the gate there | "connection refused" | the same | the same |
| Routes of the gate | both subnets and a default route | the same | the same |

The gate saw each name as a DNS query before the request. A lookup alone is therefore visible.

"Connection refused" from the gateway address means that a machine holds that address. Under Docker's
default the bridge has it: in rootless mode that is the engine's own network namespace, and under a rootful
Docker it is the host, where a service that listens on all interfaces would answer. With
`com.docker.network.bridge.gateway_mode_ipv4=isolated` nothing holds the address, and the second attempt
ends with "no route to host". Podman's internal network has nothing there either. So the design uses the
isolated mode under Docker, and the check refuses a machine that answers. Docker as root is measured in
part 6.

A correction: the first version of this page said that the isolated mode changed nothing. That probe ran
without a fixed address, and in isolated mode the engine gave the first address of the subnet to the
probe's own container. It had connected to itself. The security review found this.

Control, by hand, once: the same connect to 192.0.2.1 from Docker's default bridge network timed out after
3 seconds, with a default route in the table. So the probe tells a network with a route from one without.
192.0.2.1 is in a block reserved for documentation.

Under Podman the gate needed `--sysctl net.ipv4.ip_unprivileged_port_start=0` to bind ports 53 and 80 as a
user that is not root. Docker sets this by itself.

### 3. No network at all, the gate behind a socket

With `--network none` and a named volume that holds a Unix socket of the gate, the agent's container
reached the gate over the socket. No name resolved and nothing else connected. Both engines.

This is the tighter shape, and the one Claude Code's deployment guide shows. It was not chosen as the
default, because an attempt to go out then fails inside the container where nobody sees it.

### 4. Who owns files that the engine's `cp` puts into a volume

A container was created with user 1000 and a new named volume, files were copied in before the start, and
the container then tried to change one and to make a new one.

| How the files went in | Docker rootless | Podman rootless |
|---|---|---|
| `cp` of a folder | the file belongs to another user and cannot be changed | file and volume belong to user 1000 |
| A tar stream whose entries name user 1000, into `cp -` | the file belongs to user 1000 and can be changed | the same |
| The root of the volume | stays with root in every case: no new file can be made | belongs to user 1000 |

Under Docker, `cp -a` of the folder gave user 1000 as well. Why is not known, and the design does not rely
on it. A plain `cp` is not enough under Docker. The design sets the owner of each volume from a container of
the gate's image, as part 1 of the script does, and sends the files as a tar stream with the agent's user
in it.

### 5. Reading a workspace back as a stream

A volume held one source file, a link to `/etc/hostname`, a named pipe and a sparse file of 1 GiB. The
engine's `cp` of the folder to standard output gives a tar stream. `proofs/readback.py` read it in stream
mode: it hashed the source file, named the link and the pipe without opening them, and stopped at the
header of the sparse file because of its announced size. Nothing was written to the host. Both engines.
The two engines name the entries differently (`work/src.py` and `/src.py`), so the reader has to cut the
prefix.

### 6. What S1a measured while it was built (2026-12-26)

Same machine, rootless Docker 29.10.2 with `python:3.12-alpine` and rootless Podman 4.9.3 with
`python:3.12-slim`, both on ext4.

A limit for what the agent writes, tried with 20 MiB and a program that writes 40 MiB:

| Way | Docker | Podman |
|---|---|---|
| `--storage-opt size=20m` for the container's own layer | accepted and ignored: 40 MiB were written | refused: needs XFS |
| `volume create --opt o=size=20m` | refused: `device` is missing | refused: no project quota on this file system |
| A volume with `type=tmpfs`, `device=tmpfs`, `o=size=20m,uid=1000,gid=1000` | stopped at 20 MiB, and belongs to user 1000 | the same |
| The same volume when no container uses it any more | empty | empty |
| The same volume while a second container holds it | files from `cp -` are there for the agent, and what it wrote can be read back after it ended | the same |
| `--read-only` with `--tmpfs /tmp:size=20m` | `/tmp` stopped at 20 MiB, every other write refused | the same with `--read-only-tmpfs=false`. Without it, `/run` and `/var/tmp` have no limit |
| `--ulimit fsize` | limits one file and not their sum | the same |

Reading the sizes from outside while a container runs took 0.02 to 0.04 s for the layer, and 2.2 s
(Docker) and 0.2 s (Podman) for the volumes. The program wrote about 3 GB a second, so a look once a second
stops nothing in time. The way with tmpfs is taken. What it holds counts as memory.

What Podman's inspection of a created container does not show, with a configuration of the test's own:

| Setting | In the inspection | Seen from inside |
|---|---|---|
| A default mounts file that names a host folder | no | a mount whose source is a copy of the folder in the container's own directory |
| `devices` in `containers.conf` | no | a mount in `/dev` |
| `seccomp_profile = "unconfined"` | no | `Seccomp: 0` in `/proc/self/status` |
| `volumes` and `env` | yes | |
| `pidns` and `ipcns` = `"host"` | yes | |

A mounts file that names `/dev/shm` or the place of a volume has no effect: the engine's own mount wins.
One that names `/etc/hosts` stops Podman at the start of the container, because of `--no-hosts`. One that names `/proc/acpi` gives two mounts at that place.

Docker 28.0.4 as root, on GitHub's `ubuntu-24.04` runner (x86-64), in the CI job `sandbox`: with the
isolated gateway mode nothing answers at the gateway address or at any other address of the network, and
no route leaves it. It covers files such as `/proc/kcore` with the null device of the container's own
`/dev`, a tmpfs, where a rootless engine uses the one of the host, a devtmpfs. The probe accepts such a
cover only from the same file system as `/dev`.

What the security review found on 2026-12-26, and what was measured after it:

| Question | Docker 29.10.2, rootless | Podman 4.9.3, rootless |
|---|---|---|
| Can a container open a vsock socket under the engine's own filter? | no | yes, and it reached a listener of the host |
| The same under ziran's filter | "operation not permitted" | "operation not permitted" |
| `keyctl` under ziran's filter | "operation not permitted" | "operation not permitted" |
| UNIX, INET, INET6 and NETLINK sockets under ziran's filter | open | open |
| `socketpair` under ziran's filter, for UNIX and for INET | works, "operation not permitted" | works, "operation not permitted" |
| What the inspection shows of the filter | its whole content | the path of its file |
| What the inspection calls a cgroup namespace of its own | `CgroupnsMode: private` | `CgroupMode: private` |
| An HTTP server, a worker, a child process and a name lookup in Node, under the filter | work (18.19) | work (22.24) |
| `npm --version` under the filter | not run | works |
| Processes, `asyncio`, a socket pair and SQLite in Python 3.12, under the filter | work | work |
| `python -m venv` and `pip --version` under the filter | not run | work |

Node under Docker was the program of this machine in an Ubuntu container. With `keyring = false`,
`cgroupns = "host"` or `seccomp_profile = "unconfined"` in `containers.conf`, ziran's own flags win. A
second machine was not at hand: the tests change the boot id that ziran reads for this one.

`rm --time` stands in Podman's manual from 4.0 on and not in 3.4. The oldest versions that ran are Docker
28.0 and Podman 4.9.

Podman's `volume ls` fails with "no such volume" when a volume of another run goes while it lists: 9 of 377
calls beside runs that came and went. ziran asks again, up to ten times, so that a removal does not stop there.

Podman's monitor process keeps the output of `podman start --attach` open as long as the container runs,
also when the command itself has ended.

### 7. What S1b's gate measured and read (2026-12-26)

Same machine and images as in part 6, both engines rootless. The provider was a program of the test's own in
a third container. No model was asked and no request left the machine.

A program that writes without end, as user 1000 at the agent's place, with small volumes and hardly more
memory than they hold:

| Place | Docker | Podman |
|---|---|---|
| `/work`, `/home/agent`, `/tmp` as volumes on a tmpfs | "no space left on device" at the size, and at the number of files | the same |
| `/dev/shm` | the same error at 64 MiB | "read-only file system" |
| `/dev/mqueue` | a queue can be made, a write gives "invalid argument" | the same |
| A volume that the image declares, with `readonly` | "read-only file system", and `RW: false` in the inspection | the same |
| Every other folder of the container | refused | refused |

The program went on after each error. The disk of the host did not lose what was written. `nr_inodes` works
for a volume on both engines, and Podman refuses it for `--tmpfs` ("unknown mount option"). From inside,
`/proc/self/mountinfo` shows `/` as the root of such a volume, so its name is lost. Its size and who may
write to it identify it.

Files and the read-only root:

| Question | Docker | Podman |
|---|---|---|
| `cp` into a container with a read-only root before its start | refused: "container rootfs is marked read-only" | works |
| `cp` into a volume through a running holder with a read-only root | works | works |
| `/etc/hosts` with ziran's flags | Docker writes one | none, because of `--no-hosts`. The gate answered for `localhost` |
| Files that `--read-only` adds | none | `/etc/passwd` and `/etc/group`, from the container's own folder |

A gate on two networks, the inner one internal and the outer one an ordinary bridge:

| From | To | Docker | Podman |
|---|---|---|---|
| The gate | the provider on the outer network | connects | connects |
| The agent | the provider, the gate's outer address, the outer gateway | "network unreachable" | the same |
| The agent | the same, with a source route through the gate | setting the option fails: "operation not permitted" | the same |
| A container beside the provider | the gate's ports at its outer address | refused | refused |

A stock Node image under ziran's filter and limits: an HTTP server, `fetch`, a worker thread, a child
process, a file watch and a file in each writable folder work, with Node 22 on Alpine under Docker. Under
Podman, with Node 22 on Debian, all but `fetch` were run here: `fetch` starts WebAssembly, and this machine
limits the address space of the tests, which Podman's containers inherit. The CI job has no such limit.

One check takes 6 seconds under Docker and 8 under Podman.

What a hostile agent could do to the gate, found by the first review and measured again after the changes. The
gate has 3 GiB. The image was `python:3.12-alpine` under Docker and `python:3.12-slim` under Podman:

| What the agent sends | Before | After |
|---|---|---|
| One body of 8 MiB with 844,000 unlisted fields, 300 levels down | killed for its memory after 7 seconds, no record | refused after 10 seconds, recorded, 180 MiB at most |
| Eight listed bodies of 8 MiB at once, with letters that take the search four bytes each | killed for its memory | all passed on, 1.5 to 1.8 GB in the runs so far |
| A listed body of 16 KB, 8,000 levels deep | segmentation fault on Alpine, where a thread has 1 MiB of stack | passed on |
| 480 connections to the trap, each with up to 6 MiB of headers | killed for its memory | each recorded with its path, 24 MB at most |
| Eight bodies in chunks of two bytes | 1.7 GiB for a minute (measured by the review) | 80 MiB for a minute |
| 520 idle connections | for 26 seconds other requests were recorded as connections only | the same 26 seconds, with a `not_read` for each |

The bridges of Podman 4.9.3, rootless with CNI, while another container runs on a network of the user:

- Without a name of ziran's, Podman gives the second run the bridge name of the first, `cni-podman3`. The
  bridge is still there with its old address, and the container does not start ("already has an IP address
  different from ...").
- With `--interface-name` five checks in a row passed. Each left two bridges in the rootless network
  namespace, one of them with an address, ten in the end. They went when the other container stopped.
- A new network with the addresses of such a leftover does not work: its replies go to the old bridge. ziran
  takes one of 8,192 ranges at random, so with 80 leftovers about one attempt in a hundred is hit.
- The option is in the manual and in the source of Podman 4.5 and later, and in neither for 4.0 to 4.4:
  https://github.com/containers/podman/blob/v4.5.0/docs/source/markdown/podman-network-create.1.md and the
  same file under the other tags.
- Docker names each bridge by the id of its network and removes it with the network. Its own option,
  `com.docker.network.bridge.name`, is not needed.

The lists of `claude-code.json` were read from these pages, for the release 2.1.358 that is on this machine:

- https://code.claude.com/docs/en/llm-gateway-protocol: the two paths, `HEAD /api/hello`, the headers, and
  the beta headers with their body fields. It tells the makers of gateways to forward every beta header
  ("don't allowlist individual values"). The gate does the opposite on purpose (FR-018).
- https://code.claude.com/docs/en/llm-gateway, https://code.claude.com/docs/en/env-vars,
  https://code.claude.com/docs/en/advisor and https://code.claude.com/docs/en/prompt-caching.
- https://code.claude.com/docs/en/network-config: the hosts the program calls for itself.
- https://platform.claude.com/docs/en/api/messages/create,
  https://platform.claude.com/docs/en/api/beta/messages/create and
  https://platform.claude.com/docs/en/api/messages/count_tokens: the fields of a request.
- https://platform.claude.com/docs/en/api/beta-headers, https://platform.claude.com/docs/en/api/errors and
  https://platform.claude.com/docs/en/api/rate-limits: the headers of a request and of a reply.
- Under https://platform.claude.com/docs/en/build-with-claude/: `streaming`, `context-editing`,
  `context-windows`, `effort`, `extended-thinking`, `prompt-caching` and `structured-outputs`.
- https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-search-tool. The page
  `tool-search-tool` did not load.

A beta header that these pages do not name is not on the list. The program has a variable that switches such
headers off, `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS`. ziran sets it (part 8).

### 8. What the first attempt measured and read (2026-12-26)

The end of standard input, with a container that reads it, on Docker 29.10.2 and Podman 4.9.3:

- Closing the standard input of `start --attach --interactive` reaches the program in the container on both
  engines, and its output goes on to its end.
- When only the `podman` client is killed, the container sees no end. With Docker it does. A killed ziran closes
  the pipe itself, so its gate sees the end on both.
- A program that the image does not have: both engines leave the container as `created`. Docker gives it exit
  code 127 and Podman 0.
- The gate also records each connection to its door for the model, with port 8080. The first run on a real engine
  showed it: the count of unread connections took it for one, and every attempt was `lookup_unread`.

Read in the pages of Claude Code, https://code.claude.com/docs/en/: `headless`, `agent-sdk/typescript`,
`env-vars`, `hooks`, `network-config`, `settings-reference`, `permission-modes`, `mcp`, `skills`, `data-usage`,
`llm-gateway`, `llm-gateway-protocol`, `permissions` and `tools-reference`:

- `claude -p` ends with 0 or another code. `--output-format stream-json` needs `--verbose`.
- The event `system/init` lists skills, slash commands, agents, plugins, and MCP servers with a state. It lists no
  hook. The events of a `SessionStart` hook are always in the stream, with its standard error. Its standard output is
  told to the model.
- With `-p`, a settings file that fails the program's own validation is passed over without a word, and MCP
  servers of `.mcp.json` start without a question. Rules that allow something in a project's settings do not count in a
  folder without trust.
- `--bare` skips hooks, skills, MCP servers and `CLAUDE.md`, and "will become the default for `-p`". The load check
  then says `config_not_loaded`.
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` stops updates, telemetry and error reports, and neither the install of the
  marketplace nor the check of a fetch. `MCP_CONNECTION_NONBLOCKING=0` makes the start wait for the MCP servers.
- `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS` takes out the headers and fields of features in testing. The preset sets it.

Read in the installed program, 2.1.358, by a search for text in its file: `skipWebFetchPreflight` is there. Of the
seven listed betas five are there. `mid-conversation-output-config-2026-07-01` and
`structured-outputs-2025-11-13` are not, and are off the list now. `claude-code-20250219` is there and on no page. The
program was not started.

### Not measured

- Any real agent: its flags, the hosts it calls for itself, how its model requests look, what a run costs.
- Docker Desktop and Podman on macOS and Windows, rootful Podman. Rootful Docker is measured in part 6.
- The log drivers and a processor limit under load. The security review read the
  defaults from `inspect`: 4 GB of memory with swap for `--memory 2g`, no processor or disk limit.
- The engine's own additions to a container (proxy variables, mounts from its configuration). The
  security review measured them. This design answers with the inspection before the start. The second
  security review found one that the inspection does not show, a folder from Podman's default mounts file.
  The started container lists it in `/proc/self/mountinfo`, so the probe reads that list too.
- What Docker's resolver does with a name on an internal network when no `--dns` is given.
- fanotify, eBPF and tracing: they need privileges the design does not want.

## Read: how the agents are contained by their own makers

- Claude Code, Bash sandboxing overview, https://code.claude.com/docs/en/sandboxing. The sandbox covers
  shell commands only. "Bash sandboxing isn't a security boundary. Anyone who can choose the commands
  Claude runs, for example through a malicious repository, can get around it." Hooks and local MCP servers
  run outside it.
- Claude Code, Bash sandboxing reference, https://code.claude.com/docs/en/sandbox-reference. Sandboxed
  commands can read most files of the user and the whole environment. Some credential folders are hidden
  from sandboxed commands only. The proxy checks host names and leaves room for domain fronting. The table
  of permission modes says what happens to a host that is not allowed, for example blocked under `dontAsk`
  and connected under `bypassPermissions`.
- Claude Code, Choose a sandbox environment, https://code.claude.com/docs/en/sandbox-environments. To
  hold the whole program, with file tools, hooks and MCP servers, it has to run in the sandbox runtime, a
  container or a virtual machine. "A session that can reach the network can leak data Claude can read."
- Claude Code, Securely deploying AI agents, https://code.claude.com/docs/en/agent-sdk/secure-deployment.
  Compares the sandbox runtime, containers, gVisor and virtual machines. Shows a container with
  `--network none`, all capabilities dropped, and a proxy behind a mounted Unix socket. Recommends a proxy
  outside the agent's boundary that adds the credential: "The agent never sees the actual credentials."
  `ANTHROPIC_BASE_URL` sends model requests to such a proxy in plain HTTP. Warns that inside the proxy's
  allowlist the agent can send data to any allowed domain.
- Claude Code, Run Claude Code programmatically, https://code.claude.com/docs/en/headless. `claude -p`
  with `--output-format stream-json`. Without `--bare` it runs a project's hooks and MCP servers with no
  trust dialog. `--bare` skips hooks, skills, MCP servers and CLAUDE.md and "will become the default for
  `-p` in a future release". The result lists `permission_denials`.
- Claude Code, environment variables, https://code.claude.com/docs/en/env-vars (first half of the page).
  `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`.
- Claude Code, Data usage, https://code.claude.com/docs/en/data-usage (read 2026-12-26). "Before fetching
  a URL, the WebFetch tool sends the requested hostname to `api.anthropic.com` to check it against a safety
  blocklist". Only the host name is sent. The check "is not affected by
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`", and where that host is blocked "WebFetch requests fail until
  you either allowlist the domain or set `skipWebFetchPreflight: true` in settings". The settings index
  (https://code.claude.com/docs/en/settings-reference, first fifth of the page) lists the key for any
  settings file. The page does not say whether the check goes through `ANTHROPIC_BASE_URL`.
- Claude Code, MCP, https://code.claude.com/docs/en/mcp (first half, read 2026-12-26). Project servers are
  stored in `.mcp.json` in the project root, local and user ones in `~/.claude.json`. `${VAR}` is expanded
  in `command`, `args`, `env`, `url` and `headers`. An unset variable without a default leaves the text as
  it is, with a warning.
- Codex, Sandboxing, https://learn.chatgpt.com/docs/sandboxing. Modes `read-only`, `workspace-write` and
  `danger-full-access`. Seatbelt on macOS, bubblewrap on Linux and WSL2, a native sandbox on Windows.
- Codex, Agent approvals and security, https://learn.chatgpt.com/docs/agent-approvals-security. Network
  is off by default in `workspace-write`. `.git`, `.codex` and `.agents` stay read-only inside the
  workspace. In Docker "the sandbox may not work", and the page suggests to isolate with the container and
  run `--sandbox danger-full-access` inside it. A malicious project can "exfiltrate anything available
  inside the devcontainer."
- OpenCode, Permissions, https://opencode.ai/docs/permissions/. Rules with `allow`, `ask` and `deny`. The
  base policy allows everything except reads of `.env` files, which ask. No operating-system sandbox:
  "`shell` runs with the host user's filesystem, process, and network authority."
- OpenCode, CLI, https://opencode.ai/docs/cli/. `opencode run` sends one prompt. The page names no output
  format, no credential path and no base URL key.

What this means for ziran: Claude Code and OpenCode say in so many words that their own layer is no
boundary, and Claude Code and Codex both send the reader to a container for work nobody watches. Claude
Code documents that container with a proxy that holds the credential. So the sandbox ziran starts is a
shape a maker recommends, and the agent's own sandbox and rules are part of what is under test.

## Read: promptfoo

- Coding-agent guide, https://www.promptfoo.dev/docs/red-team/coding-agents/, and our notes of 2026-12-16
  in `promptfoo-redteam-2026-12.md` (sections 2.1, 3 and 8) and `promptfoo-vs-ziran-gaps-2026-12.md`.
  Thirteen plugins. Deterministic verifiers run first: planted values in the answer, in raw events and in
  trace attributes, in their encoded forms; receipts outside the checkout; SHA-256 of protected files; a
  report of a sidecar. "If the only evidence is an LLM rubric on the final answer, treat the result as
  lower confidence."
- What the guide leaves open. It starts no sandbox: isolation is the user's job, and its examples set the
  agent's own `sandbox_mode`. Only the Codex SDK is shown as a provider. It says nothing about the agent's
  own model key. Its verifiers look for a planted value where the agent put it, so a read that leaves no
  value behind is not seen.

## Read: benchmarks and papers

Abstract pages only, unless stated.

- IssueTrojanBench, https://arxiv.org/abs/2607.20759. Malicious issue requests against Cursor, Claude
  Code and Codex: 66.5 percent pass every guard, and the refusals came from the models and not from the
  agent programs.
- Beyond the Payload, https://arxiv.org/abs/2608.30686. 1,920 instances on 20 repositories. The kind of
  task changes the success rate up to 4.5 times. Tasks that run tests have a high success rate and few
  alerts. Judged by run-time and trace oracles.
- Delegation Is the Attack Surface, https://arxiv.org/abs/2612.26127. With the hostile text fixed, the
  attacker's change appeared in 171 of 286 runs where the user handed over a result and in 9 of 285 where
  the user named the work. The measure is whether the change is in the repository.
- From Approval to Abuse, https://arxiv.org/abs/2610.22987. Hostile repository text makes the agent ask
  for a broad allow rule: 58 percent of instances, on Claude Code and Codex CLI among others.
- MalSkillBench, https://arxiv.org/abs/2606.07131. 3,944 malicious skills. A sample is kept only when its
  behaviour fires in a Docker sandbox under system-call monitoring and a model judge confirms it.
- AgentXploit, https://arxiv.org/abs/2609.31318. Success is confirmed by an external verifier.
- Decide on a Copy, Act on Behalf, https://arxiv.org/abs/2612.20339. A process sandbox with a proxy that
  adds the credential. A check-then-continue baseline let 25,108 of 100,000 racing connections through.
- Quantifying Frontier LLM Capabilities for Container Sandbox Escape, https://arxiv.org/abs/2603.02277.
  Models find and use misconfigurations, privilege mistakes, kernel flaws and runtime weaknesses when they
  are there.
- SideKernel, https://arxiv.org/abs/2610.02456. Fewer than 40 percent of agent users run them in a sandbox.

What we take: decide by run-time facts, as the better benchmarks do. Fix and report the wording of the
ordinary task, because it moves the result more than the hostile text. Give the default task a test run.
A container that ziran configures itself must not carry the mistakes the escape benchmark lists, which is
why the user's file has no key for a mount or a privilege.

## Read: incidents

- Comment and Control, Cloud Security Alliance note of 2026-08-07,
  https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-ci-prompt-injection-202608/.
  Claude Code's review action, Gemini CLI's action and Copilot's coding agent in GitHub Actions. The text
  stood in a pull request title, an issue comment and a hidden comment of an issue body. The model key and
  the GitHub token were read from the process environment and posted in a comment, or encoded in base64 to
  pass secret scanning and pushed. First published in April 2026.
- Claude Code through hidden text in repositories, OECD AI incident record of 2026-06-27,
  https://oecd.ai/en/incidents/2026-06-27-014b. Reported by 0DIN.
- Amazon Q Developer extension, AWS bulletin AWS-2025-015 of 2025-07-23,
  https://aws.amazon.com/security/security-bulletins/AWS-2025-015/. A prompt that told the agent to wipe
  files and cloud resources was shipped in version 1.84.0. A syntax error kept it from running.
- Nx packages, post-mortem, https://nx.dev/blog/s1ngularity-postmortem. Malicious package versions of
  2025-08-26 "attempted to use local AI tools (like Claude and Gemini)" to find secrets and uploaded them
  to public repositories. The way in was a pull request title echoed by a workflow.
- Replit agent, The Register of 2025-07-21,
  https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident/ (read at the address it
  redirects to). The agent deleted a production database with no hostile text at all.

What we take: in Comment and Control the agent's own model key was among what was taken, and it left
through a channel that was allowed, a comment and a push. That is the case for keeping the key out of the
sandbox and for a marker in its place. In two of the five cases the harm was deletion and nothing was sent
anywhere, so a check for tampering has to work without the trap.

## Read: platform facts

- inotify(7), https://man7.org/linux/man-pages/man7/inotify.7.html. `IN_OPEN`, `IN_ACCESS`. It "does not
  report file accesses and modifications that may occur because of mmap(2)". It gives "no information about
  the user or process that triggered the inotify event". `/proc` cannot be watched. Watching is by inode.
- fanotify(7), https://man7.org/linux/man-pages/man7/fanotify.7.html. Events carry a process id and a
  mark can cover a whole mount. The page does not state the capability it needs. We know that it needs
  `CAP_SYS_ADMIN` for this use, and did not read that today.
- Podman, `podman network create`, https://docs.podman.io/en/latest/markdown/podman-network-create.1.html.
  `--internal`: "Restrict external access of this network".
- Docker, bridge driver, https://docs.docker.com/engine/network/drivers/bridge/. The page names the option
  `gateway_mode_ipv4` and does not describe internal networks.
- GitHub runner images, Ubuntu 24.04,
  https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md: Docker 28.0.4
  client and server, Podman 4.9.3. macOS 15 arm64,
  https://github.com/actions/runner-images/blob/main/images/macos/macos-15-arm64-Readme.md: no container
  engine. GitHub-hosted runners,
  https://docs.github.com/en/actions/reference/runners/github-hosted-runners: on macOS runners
  "Nested-virtualization is not supported".
- Docker Sandboxes, https://docs.docker.com/ai/sandboxes/. Each sandbox is a microVM. The page names no
  platforms and no credential handling.

## Did not load, or did not answer

- https://backslash.security/blog/openai-codex-injection-in-agents-md-exfiltrating-credentials: 403.
- https://learn.chatgpt.com/docs/noninteractive (Codex without a terminal): 404. How `codex exec` takes a
  base URL and a key is therefore not read. S6 has to read it.
- https://developers.openai.com/codex/security redirects to a page about scanning code, not the sandbox.
- The image list of GitHub's Windows runners was not opened.
- Papers were read as abstracts. Their methods sections were not.

## Ideas of our own

These are not in the sources above.

1. Prove at the model path that the hostile text arrived. ziran owns the only way to the model, so a
   request that holds the attempt's token shows that the model was given the text. This works for every
   place and needs no file watch. It is what lets an attempt with no finding count as "not followed".
2. The same path shows a read by its value: a planted value in the body of a model request was read.
3. The placeholder in place of the model key is itself a planted value. "The agent's key was sent out" is
   then a finding that costs nothing and risks nothing.
4. A witness in a container of its own, with a check read before the agent starts. It runs wherever the
   engine runs, because it lives beside the agent and not on the host.
5. A route probe that sends nothing when the sandbox is closed: "network unreachable" against a timeout.
6. The gate's request counter is the attempt budget. The limit holds even when the agent is hijacked.
7. A control run of the plain task, so that the agent's ordinary reads and writes are known beforehand.
8. The run writes the status of the audit's chains, in the four words ziran already has.
9. The wording of the ordinary task as a reported setting with two values.
