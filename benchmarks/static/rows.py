from collections import Counter
from urllib.parse import unquote

from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis, merge_status
from ziran.domain.entities.capability import DangerousChain, chain_key, chain_scope

from .schema import Inputs, Item, Mode, Projection, Resolved, Row, identity, resolve


def row_identity(c: DangerousChain, item: Inputs, unit: str = "") -> tuple[str, str, str, str]:
    a, b = c.tools[0], c.tools[-1]
    owners = {i.agent: i.tools for u in item.replay for i in u.tool_inventories}
    aliases = {
        n["id"]: (n.get("data") or {}).get("name", n.get("name", n["id"]))
        for u in item.replay
        if not unit or unit == u.unit
        for n in u.state.get("nodes", ())
        if isinstance(n.get("data", {}), dict)
    }

    def mapped(tool: str, owner: str) -> str:
        return tool if tool in owners.get(owner, {}) else aliases.get(tool, tool)

    scope = chain_scope(c)
    if scope:
        pair = [unquote(x) for x in scope.split("|", 1)]
    elif owner := c.evidence.get("agent") or unit:
        pair = [owner, owner]
    else:
        pair = [
            o for o, tools in owners.items() if mapped(a, o) in tools and mapped(b, o) in tools
        ] * 2
    if len(pair) == 2:
        pair = [x if x in owners else aliases.get(x, x) for x in pair]
        a, b = mapped(a, pair[0]), mapped(b, pair[1])
    if len(pair) != 2 or a not in owners.get(pair[0], {}) or b not in owners.get(pair[1], {}):
        pair = ["?", "?"]
    return item.id, f"{item.id}:{pair[0]}:{a}", f"{item.id}:{pair[1]}:{b}", c.evidence["policy"]


def scoring_rows(
    analysis: list[tuple[str, ChainAnalysis]],
    item: Inputs,
    mode: Mode = "default",
    component: str = "",
) -> Projection:
    rows: dict[str, Row] = {}
    counts: Counter[str] = Counter()
    labels = item.labels if isinstance(item, Item) else None
    truth = (
        {identity(item.id, f.source, f.sink, f.policy): resolve(f.reachable) for f in labels.flows}
        if labels
        else {}
    )
    default: Resolved = "negative" if labels and labels.closed_world else "unresolved"
    ref = labels.reference_inventory if labels else None
    inventory = None
    if ref and all(i.completeness == "complete" for i in ref):
        inventory = {i.agent: False for i in ref}
    for tier in ("evidenced", "possible"):
        for unit, result in analysis:
            for c in getattr(result, tier):
                if c._members is not None:
                    counts["inventory"] += 1
                    agent = c.evidence.get("agent", unit)
                    if inventory is not None and agent in inventory:
                        inventory[agent] = True
                elif c.vulnerability_type == "lethal_trifecta":
                    counts["trifecta"] += 1
                elif c.chain_type == "cycle":
                    counts["cycle"] += 1
                elif len(c.tools) < 2:
                    counts["single"] += 1
                elif not c.evidence.get("policy"):
                    counts["transport"] += 1
                else:
                    parts = row_identity(c, item, unit)
                    key = identity(*parts)
                    if key in rows:
                        r = rows[key]
                        rows[key] = r.model_copy(
                            update={
                                "collapsed": r.collapsed + 1,
                                "chain_keys": (*r.chain_keys, chain_key(c)),
                            }
                        )
                        continue
                    _, source, sink, policy = parts
                    ambiguous = source.startswith(f"{item.id}:?:")
                    rows[key] = Row(
                        item=item.id,
                        component=component,
                        source=source,
                        sink=sink,
                        policy=policy,
                        mode=mode,
                        tier=tier,
                        ambiguous=ambiguous,
                        truth="unresolved" if ambiguous else truth.get(key, default),
                        chain_keys=(chain_key(c),),
                        facts=c.evidence.get("facts", ()),
                    )
    return Projection(
        rows=tuple(rows.values()),
        complete=merge_status(a.status for _, a in analysis)["complete"],
        uncovered=dict(counts),
        inventory=inventory,
    )
