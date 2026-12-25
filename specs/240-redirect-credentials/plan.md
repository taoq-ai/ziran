# Plan

`redirect_guard.py` in the adapters folder has the rule: what counts as held, the origin, the error and two httpx hooks. `HttpAgentAdapter._build_client` adds the hooks to each client, after the exploitation scope's own check. httpx calls the request hook at each hop and carries request extensions along the chain, so the first origin travels there. The response hook notes a cookie or MCP session id from the target.

The error is an `httpx.RequestError`, so every handler already turns it into a `ProtocolError`. The adapter raises it without a retry and keeps its text in `scan_warnings`. The result builder adds that to the warnings, which all reports print.

The WebSocket handler has no httpx client. It wraps the redirect step of `websockets` with the same check.

## Assumptions

- An upgrade from http to https on the same host counts as another origin. The acceptance names the origin, the script fix in pull request 867 uses the same rule, and following it would send the key in clear on every request. Many target files with `http://` and a key that rely on the upgrade would overturn this.
- A query or an `@` in the target's URL and any field of `rest.extra_body` count as a credential, because ziran cannot tell a key from another value.
- Any cookie from the target counts, also one of a load balancer. A target without auth that sets a cookie and redirects to another origin now needs its final address in the target file.
- A redirect of a request to `a2a.agent_card_url` is compared with that URL's own origin, since the operator chose it.

Rollback: revert the pull request. No stored data or format changes.
