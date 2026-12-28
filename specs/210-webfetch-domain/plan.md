# Plan

- `ziran/domain/tool_aliases.py`: `confined_fetch` replaces the two copies of the domain-rule test.
- `ziran/domain/tool_roles.py` and `chain_analyzer.py`: the scoped fetch as a disclosure target. The
  existing destination table already grades a fixed `/url` as possible.
- `ziran/application/knowledge_graph/guards.py`: `call_hosts` replaces `call_host` and `_host`, and
  `host_matches` replaces the second matcher in `flow_policies.py`.
- `analyzer_service.py`: a trace records the named hosts and the other ones apart. `delivery_use`
  reads the second group only under an allow-list. `sent_outside` stops an allow-list from lowering
  the tier of a call that went around it.

The change uses the standard library only (`re`, `ipaddress`, the `idna` codec). Every expression is
anchored or scans without overlap, so it is linear.

Known limits: beside a listed `url`, a host with no dot, an IPv4 address written as one number, and
a schemeless host under a name with no address word are not seen. A name such as `filename` or
`email_body`, whose last word says it holds a file or a text, has none. A redirect is not recorded.
In the other direction, a version such as `1.2.3.4` reads as an IP address. A shell command other than `curl` or `wget` counts as a send only when it holds a URL or a
known network command. A call recorded with no arguments keeps the static reading of the list.
