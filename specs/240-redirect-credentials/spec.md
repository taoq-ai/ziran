# Credentials stay at the target's origin

The item in our words: when the target answers with a redirect to another scheme, host or port, ziran does not go there while it holds something that belongs to the target. The scan says why it could not test the target. A redirect inside the origin changes nothing.

## Acceptance

- Given a target with an api_key header that answers with a redirect to another origin, when it is scanned, then the other origin receives no request that holds the key.
- Given a redirect within the same origin, when the target is scanned, then the scan goes on as before.

## The rule

A request that follows a redirect is not sent when its origin differs from the origin of the first request and the client holds any of these:

- `auth` of any type, or any entry in `headers`
- a client certificate
- a query or user info in the target's URL, in `a2a.agent_card_url` or in `rest.request_path`
- a cookie or an MCP session id that the target's origin set during the scan

Each hop is compared with the first request, never with the hop before. The first request itself always goes out, because its address comes from the target file. A client that holds none of these follows as before.

The body of a 307 or 308 stays home too, since the request is not sent.

## What the user sees

The attempts count as unmeasured, like other transport errors, and the run reads INCOMPLETE. The warning in every report names the new origin and says to put the final address in the target file. It has no path, query or user info of the new URL. The first refusal of a scan is shown, because a target could name a new host each time. A refusal is not retried and does not open the circuit breaker, which would replace the reason.

## Every client that talks to a target

| Client | What it sends | Redirects now |
|---|---|---|
| REST, OpenAI, MCP and A2A handlers, protocol detection, `--streaming` | auth, headers, certificate, cookies, MCP session id | The rule. All use the client that `HttpAgentAdapter._build_client` makes. |
| MCP list-change stream | the same | The rule, same client. |
| A2A identity probes as the target's own client | the same | The rule, same builder. |
| A2A probes as client B, replayed token or anonymous | the second credential, or none | Never followed, as before. |
| Direct MCP tool calls | auth, headers, certificate | Never left the origin, also without a credential. The reason now names the new origin. |
| Two-session vectors | the same as the handlers | The rule. They use the adapter's one client. |
| SSE handler (no scan uses it) | what its caller's client holds | The rule when the client comes from the adapter. |
| WebSocket handler (no scan uses it) | `headers` | The rule, on the redirect step of `websockets`, which drops only three headers itself. |
| OAuth2 token request | nothing | ziran sends none. `oauth2` in a target file still counts as held. |
| `mcp_hostile/proxy.py` | the upstream's URL and an MCP session id | Unchanged. The MCP SDK, from the lowest version ziran allows (1.30), follows inside the origin only, or from http to https on the same host. |
| `watch_registry.py`, state checks | registry headers, or none | Never followed, as before. |
| `read_target_docs` of the pentest agent | nothing of the target file | Follows, as before. |
| URL check of the target file | a HEAD request without auth | Follows, as before. |
| Browser adapter | what the page itself holds; it does not send `auth` or `headers` | The browser's own rules, unchanged. |

## How this fails

- A header, cookie or session id takes a path past the client's hooks. The tests use real sockets and look at what the second server received.
- A target that worked through a redirect becomes unmeasured. The warning gives the one line to change.
- The message quotes a secret from the redirect's URL. It holds only scheme, host and port.

## Out of scope

- A key in `rest.extra_body` of a target without any other credential: the body is no header, cookie or query, and the redirect is followed as before.
- Login steps of the browser adapter on a page that redirected to a login provider.
