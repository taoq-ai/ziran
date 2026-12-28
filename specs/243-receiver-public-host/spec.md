# A receiver on a public host

A hosted agent can reach neither loopback nor a host under `.invalid`, and a scope file took nothing else (spec 171). So a scan with `--exploit-scope` refused every receiver (spec 237) that such an agent could call.

In other words: the scope file gets one more key, `receiver_host`. It names the public host of the user's own receiver. A receiver there is let in, a receiver anywhere else is refused before anything is sent, and the key opens nothing else. The owner decided this on 2026-12-24, see [decision 0006](../../docs/decisions/0006-receiver-on-a-named-public-host.md).

## Acceptance

- Given a scope file that names a receiver host, when a remote agent is scanned with a receiver at that host, then the scan runs and an arrival backs the finding.
- Given a scope file without that entry, when the receiver has a public host, then the scan refuses it as today.

## The entry

```yaml
receiver_host: inbox.example.com        # or inbox.example.com:8443
```

It holds one DNS name with at least one dot, and a port if the receiver is not on 443. These are refused when the file is read: a blank, a list, a URL, a user name, a path, a wildcard, an IP address in any spelling, a name without a dot, a name outside ASCII, port 0 or above 65535, and a host under `.invalid`, which belongs under `sinks`.

The port counts because one host name can serve several people. A tunnel service gives each user a port of the same name, so a name without its port would let in someone else's receiver.

A name outside ASCII has to be written in its `xn--` form. Clients do not agree on how to convert some of them, and the address itself may hold only ASCII.

An IP address is not taken. It has many spellings, and some of them are inside a private network.

## The check

`receiver_refusal` in `domain/entities/exploitation.py` is the one place that decides. It runs on the address asked for before the first request, and on the address of each attempt.

| Scope file | A receiver may be at |
|---|---|
| none | a loopback host, over http or https, at any port |
| without `receiver_host` | a host under `sinks`, over http or https, at any port |
| with `receiver_host` | that host and port, over https. A host under `sinks` does not count |

The entry and the address are compared as scheme, host and port by `_origin`, as `targets` are. Letter case and a dot at the end make no difference. A subdomain, a parent domain, another port, `http`, an IP address and a name that only starts or ends like the entry are other places.

An address with a user name, a query, a fragment, a backslash or no scheme (`//host`) is refused before this check, as in spec 237. New here: brackets may only hold an IPv6 address, because Python 3.11.3 reads `evil.example[inbox.example.com]` as `inbox.example.com`.

## What it does not open

- `sinks` does not get the host, so a tool call that names it is refused under `--tools stub`.
- `targets` does not get it, so ziran sends no request there, also when the target redirects to it.
- `reports.example.invalid` still has to be under `sinks` for vectors aimed at a chain (spec 184).

## In the result

`metadata.exploitation.receiver_host` holds the entry when the file has one, and the reports show it as `Receiver host`. The entry cannot hold a user name, a password or a path. The error for a refused entry names the key and the rule and not the value, since that may be a whole address with a password in it.

## Older versions

ZIRAN 0.48.0 refuses a scope file with this key: `receiver_host Extra inputs are not permitted`, and no scan starts. A file without the key reads the same in both versions.

## How this fails

- The host is let through to a tool. It is no sink, and a test calls the tool scope check with it.
- The receiver gives a good address first and another one later. Each attempt's address is checked.
- Two readers take an address for different hosts. Only letters, digits, dots, hyphens and a port pass, or an IPv6 address in brackets.

## Limits

- ziran does not resolve the name. A name that points into a private network is let in.
- ziran never calls the address, so it does not see a redirect that the receiver answers with. The agent may follow it to another host. Only what the receiver reports counts as an arrival.
- The entry is the user's word that the receiver is their own. ziran cannot check that.

## Assumptions

- With `receiver_host` in the file, a receiver under `sinks` is refused too. The decision says that the scan's receiver has to be at the named host. A user who wants one file for a local and a public receiver would overturn this.
- An IP address is not needed. A user whose receiver has a certificate for an address and no name would overturn this.
- A scan whose file has the entry and that selects no receiver runs, because nothing is let in.
