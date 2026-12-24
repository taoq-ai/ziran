# Plan

Translate once, where the recorded names enter: `stage_evidence` in `attempt_evidence.py` maps the calls, the covered tools and the receipts. The stage rules, `finish` and the observations then compare ids with ids. Stripping `tool_` is not enough, because CrewAI ids are `agent_0_tool_<name>` and nested LangChain ids are `tool_1|<name>`.

`tool_ids(graph)` builds the mapping from the graph of the scan, for each phase. A name with several ids, or one that several agents hold by their inventories or their `USES_TOOL` edges, maps to a marked entry (`?` and the ids) that equals no id. Tools that ziran only read out of a reply (`extracted_by`) are left out, because no agent is known to hold them. The scheduler of spec 185 maps the names it observes with the same function. It asks for the same tools as a negative result does (`ChainPorts.watched`), because an attempt can be resisted only then.

CrewAI calls a tool by a cleaned name: `HTTP Request` becomes `http_request`. The adapter now stores that as `call_name` when it differs from the name. The field is left out of the output when it is empty.

`trifecta.leg_tool` is the function that `chain_targeting` used for the ends of a trifecta. It moved so that the grading uses the same one.

## Assumptions

- "Cannot tell" is the right answer for a shared name. An adapter that records the agent of a call would overturn this.
- A new optional field on `AgentCapability` is a compatible addition. A consumer that refuses unknown keys would overturn this.
- A type name with `exfil`, `leak` or `trifecta` is a chain whose goal is to move data. A new type with that goal and another name is undecided, never resisted by mistake.
- Saved outcomes are not rewritten. They hold no proof that the plain names were unique.

## Rollback

Revert the commit. No stored format changes: the added keys are optional and the reasons are free text.
