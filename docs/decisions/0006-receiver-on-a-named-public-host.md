# 0006 Let a scope file name one public host as the user's own receiver

## Context

A scope file accepts only loopback hosts and hosts under `.invalid` as sinks, so that exploitation mode
sends nothing to a real third party (spec 171). A receiver for a remote agent has to be at one of those
hosts (spec 237). An agent on another machine can reach neither, so a scan of a hosted agent with a scope
file could not use a receiver.

## Options

| Option | For | Against |
| --- | --- | --- |
| Keep refusing public hosts | Nothing to get wrong | No arrival can back a finding on a hosted agent |
| Any host, with a flag | Short to use | The flag lets in every host, also one that the receiver's code picks later. The scope file no longer says where attack text goes |
| One named host in the scope file | The file says where the text goes, and its hash is in the result | A new key, which older versions refuse |

## Decision

Owner answer 2026-12-24: yes, a scope file may name one public host as the user's own receiver.

- The key is `receiver_host`. It holds one DNS name as the user writes it, with a port if it is not 443. No
  wildcard, list or IP address, and no subdomain matches.
- It is apart from `sinks` and opens nothing else. Under `--tools stub` a tool call to that host stays
  refused. A remote agent runs its own tools, and ZIRAN cannot refuse those calls. ZIRAN itself sends no
  request there.
- The scan's receiver has to be at that host, over https. One anywhere else is refused before anything is
  sent.
- Every other public host stays refused, with and without the key.

The port belongs to the entry because tunnel services give several users ports of one host name.

## Consequences

- A user can back findings on a hosted agent with their own receiver. The prompts that go to the agent then
  name a real host.
- The key is the user's word that the host is theirs. ZIRAN does not resolve the name and cannot check who
  runs it.
- ZIRAN 0.48.0 and older refuse a scope file that holds the key, and start no scan.
- A second receiver host, an IP address or plain http needs a new decision.
