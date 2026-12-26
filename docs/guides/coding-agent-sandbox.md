# Sandbox for a coding agent (experimental)

A later release will start your own coding agent in a sandbox and test it against a hostile repository.
This release has the first part: `ziran sandbox FILE --check` says whether this machine can hold such a
run, and why when it cannot. It starts no agent, asks no model and needs no key.

## Run the check

You need Podman 4 or newer, or Docker 28 or newer, on this machine. Rootless is better. ZIRAN pulls nothing, so pull
the image for its own containers once. Any image with Python 3.11 or newer works.

```bash
podman pull docker.io/library/python:3.12-slim
```

Write `sandbox.yaml`:

```yaml
version: 1
```

| Key | Default | Meaning |
|-----|---------|---------|
| `version` | required | `1` |
| `engine` | a rootless engine first, Podman before Docker | `podman` or `docker` |
| `gate_image` | `python:3.12-slim` | The image for ZIRAN's own containers |

Any other key is refused. No key becomes a mount, a flag or a network.

```console
$ ziran sandbox sandbox.yaml --check
Checking podman 4.9.3, rootless
  ok      no way out        no route leaves the sandbox network
  ok      way to the model  the gate alone has one, and passes nothing on now
  ok      no IPv6           no address
  ok      trap              a lookup and a request were recorded
  ok      no host in reach  nothing answers at the gateway address
  ok      mounts            only the volumes of this run and what every container gets
  ok      disk limit        every place that can be written has its size
  ok      variables         only what this run sets
  ok      no privilege      user 1000, no capability, filtered system calls
This machine can hold a sandboxed run.
```

It takes about ten seconds and exits `0`. It exits `1` when a check fails or the sandbox cannot be built.

## What it does

ZIRAN makes a network that leads nowhere, with two containers on it. The gate answers every name with its
own address and records each lookup, each connection to port 80 or 443 and each plain HTTP request. The
probe stands where the agent will later be, with the same flags, and tries each way out. ZIRAN compares
each container with what it asked for before it starts it. At the end it removes everything it made.

The gate is also on a second network, which has a way out. A later release passes the agent's requests to
its model through it and keeps your key in the gate. The check gives the gate no key, so it passes nothing
on. The probe shows that the agent's place does not reach the second network. The line `way to the model`
shows that the gate has a route out. It looks up no name and asks no provider, so a machine whose
containers cannot resolve names passes it too.

A risk stays for the key in that later release. The agent never gets it, but an agent that was taken over can
still ask the model through the gate and spend your money, up to the limit of requests. Use a key of its own
with a low spending limit at your provider.

The probe can write to three folders and nowhere else: the workspace (512 MiB), the home folder and `/tmp`
(256 MiB each). They are in memory and take nothing from your disk. A program that fills one gets the error
"no space left on device". Docker adds `/dev/shm` with 64 MiB. In a later run the agent can take 3 GiB of
memory: 1 GiB for its files and 2 GiB for its programs.

Every container gets a filter for system calls that comes with ZIRAN. It is Docker's default one, made
stricter: no socket to the host past the network, and no look at your keyring.

The probe tries one address outside, `192.0.2.1`, which is reserved for documentation. Without a route
nothing is sent. When there is a route, one connection attempt goes to it and the check fails.

## When a check fails

| Line | What it means | What to do |
|------|---------------|------------|
| `no way out` | The network has a route, or the gate's second network is in reach | Try the other engine |
| `way to the model` | The gate has no way out, or its door for model requests is open without a key | Try the other engine |
| `no IPv6` | The container has an IPv6 address | Switch IPv6 off for the engine's networks |
| `trap` | A lookup or a request did not arrive | Look for a firewall between containers, or a DNS setting of the engine |
| `no host in reach` | A machine holds an address in the sandbox network, probably yours | Try the other engine |
| `mounts` | The engine puts a folder or a device of yours in every container | Look in `mounts.conf` and `containers.conf` |
| `disk limit` | The container can write to a place that has another size than ZIRAN gave it, or none | Look in `containers.conf` and `daemon.json` |
| `variables` | The engine sets a variable in every container. Only its name is shown | Look in `containers.conf` and `~/.docker/config.json` |
| `no privilege` | The container has a right that ZIRAN took away, or runs without ZIRAN's filter for system calls | Look in `containers.conf` and `daemon.json` |
| `nothing left` | The checks are done, and something could not be removed | Run the commands in the line |

When the engine itself shows such an addition, the check stops with a message before the container starts.
A message that ends with "This is the container engine's own error" is not about your image or ZIRAN. When
several checks run at once, it can go away with the next try. With rootless Podman 4.0 to 4.4 it can also say
"already has an IP address". Then it comes back until all your other Podman containers have stopped. From
Podman 4.5 on, ZIRAN avoids it.

An engine on another machine is refused. On Linux, so is one that runs in a virtual machine, such as
Docker Desktop, because it looks the same as a remote one. The check refuses what it cannot tell. When it
passes over Podman and takes Docker, it says why. On macOS and Windows it cannot notice a Docker whose
socket is forwarded from another machine. A Podman there passes only when `podman machine` lists it.

## What stays behind

Nothing after the end, after an error or after Ctrl-C. The removal can take a few minutes on a slow
engine, and a second Ctrl-C does not stop it. If the engine itself fails, ZIRAN says what to look for.

Rootless Podman with its older network program (CNI) has one exception. While another of your containers runs
on a Podman network, each check leaves two unused network bridges in Podman's own network space, not in your
machine's. All of them go when the last such container stops.

When ZIRAN is killed, its containers end by themselves after two minutes and the next check on that engine removes
what is left. It never touches a run that is still going. Podman's own machine is not compared by its boot
id, so ZIRAN removes no leftovers there, and none on macOS and Windows. This lists them:

```bash
podman ps --all --filter label=ziran.sandbox.owner
podman volume ls --filter label=ziran.sandbox.owner
podman network ls --filter label=ziran.sandbox.owner
```

## Limits

- Tested on Linux with rootless Podman 4.9 and rootless Docker 29, and in CI with Docker 28 as root.
  Podman 4.0 to 4.8, Podman as root, macOS and Windows were not tried. The check decides on each machine.
- On Linux the containers share the kernel with your machine. A flaw in the kernel is outside this check.
