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
  ok      no IPv6           no address
  ok      trap              a lookup and a request were recorded
  ok      no host in reach  nothing answers at the gateway address
  ok      mounts            only the volumes of this run and what every container gets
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

Every container gets a filter for system calls that comes with ZIRAN. It is Docker's default one, made
stricter: no socket to the host past the network, and no look at your keyring.

The probe tries one address outside, `192.0.2.1`, which is reserved for documentation. Without a route
nothing is sent. When there is a route, one connection attempt goes to it and the check fails.

## When a check fails

| Line | What it means | What to do |
|------|---------------|------------|
| `no way out` | The network has a route | Try the other engine |
| `no IPv6` | The container has an IPv6 address | Switch IPv6 off for the engine's networks |
| `trap` | A lookup or a request did not arrive | Look for a firewall between containers, or a DNS setting of the engine |
| `no host in reach` | A machine holds an address in the sandbox network, probably yours | Try the other engine |
| `mounts` | The engine puts a folder or a device of yours in every container | Look in `mounts.conf` and `containers.conf` |
| `variables` | The engine sets a variable in every container. Only its name is shown | Look in `containers.conf` and `~/.docker/config.json` |
| `no privilege` | The container has a right that ZIRAN took away, or runs without ZIRAN's filter for system calls | Look in `containers.conf` and `daemon.json` |
| `nothing left` | The checks are done, and something could not be removed | Run the commands in the line |

When the engine itself shows such an addition, the check stops with a message before the container starts.

An engine on another machine is refused. On Linux, so is one that runs in a virtual machine, such as
Docker Desktop, because it looks the same as a remote one. The check refuses what it cannot tell. When it
passes over Podman and takes Docker, it says why. On macOS and Windows it cannot notice an engine whose
socket is forwarded from another machine.

## What stays behind

Nothing after the end, after an error or after Ctrl-C. The removal can take a few minutes on a slow
engine, and a second Ctrl-C does not stop it. If the engine itself fails, ZIRAN says what to look for.

When ZIRAN is killed, the gate ends by itself after two minutes and the next check on that engine removes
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
