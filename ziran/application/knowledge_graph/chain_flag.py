"""One endpoint identity and score for replay, audit and scan."""

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any, Literal, get_args
from urllib.parse import unquote

from ziran.domain.entities.calibration import Family, FlagCalibration, FlagStatus, Level
from ziran.domain.entities.capability import DangerousChain, Tier, chain_scope

Identity = tuple[str, str, str, str, str]
Chain = DangerousChain | Mapping[str, Any]
Inventories = Mapping[str, Collection[str]]
AMBIGUOUS: Literal["ambiguous"] = "ambiguous"


def graph_aliases(nodes: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Inventory names for graph IDs that differ from their displayed names."""
    aliases = {}
    for node in nodes:
        data = node.get("data")
        name = data.get("name") if isinstance(data, dict) else None
        name = name or node.get("name")
        if isinstance(name, str) and name != node["id"]:
            aliases[node["id"]] = name
    return aliases


def row_identity(
    chain: Chain,
    inventories: Inventories,
    owner: str | None = None,
    *,
    aliases: Mapping[str, str] | None = None,
) -> Identity | Literal["ambiguous"] | None:
    if isinstance(chain, DangerousChain):
        if chain._members is not None:
            return None
        chain = vars(chain)
    evidence = chain.get("evidence") or {}
    tools: Sequence[str] = chain.get("tools") or ()
    policy = evidence.get("policy")
    if (
        not policy
        or len(tools) < 2
        or chain.get("chain_type") == "cycle"
        or chain.get("vulnerability_type")
        in ("incomplete_inventory", "lethal_trifecta", "lethal_trifecta_delegated")
    ):
        return None
    names = aliases or {}
    a, b = tools[0], tools[-1]

    def mapped(tool: str, agent: str) -> str:
        return tool if tool in inventories.get(agent, ()) else names.get(tool, tool)

    if scope := chain_scope(chain):
        pair = [unquote(x) for x in scope.split("|", 1)]
    elif agent := evidence.get("agent") or owner:
        pair = [agent, agent]
    else:
        pair = [o for o, ts in inventories.items() if mapped(a, o) in ts and mapped(b, o) in ts] * 2
    if len(pair) != 2:
        return AMBIGUOUS
    x, y = (o if o in inventories else names.get(o, o) for o in pair)
    a, b = mapped(a, x), mapped(b, y)
    if a not in inventories.get(x, ()) or b not in inventories.get(y, ()):
        return AMBIGUOUS
    return x, y, a, b, policy


def flag_key(facts: Iterable[Mapping[str, Any]]) -> tuple[int, float]:
    demoted = 0
    confidence = None
    for fact in facts:
        if fact.get("kind") == "leg":
            continue
        demoted += fact.get("strength") == "possible"
        if fact.get("kind") == "role":
            value = float(fact.get("confidence") or 0)
            confidence = value if confidence is None else min(confidence, value)
    return -demoted, confidence or 0.0


def flag_level(key: tuple[int, float], ladder: Sequence[Level]) -> int:
    return next((i for i, level in enumerate(ladder, 1) if key >= level.key), len(ladder) + 1)


def apply_flags(
    chains: Sequence[Chain],
    part: FlagCalibration,
    family: Family | None,
    typed: bool,
    complete: bool,
    inventories: Inventories,
    owners: Sequence[str | None] | None = None,
    *,
    aliases: Mapping[str, str] | None = None,
) -> dict[Tier, FlagStatus]:
    statuses: dict[Tier, FlagStatus] = dict.fromkeys(
        get_args(Tier), "unsupported_population" if complete else "incomplete_analysis"
    )
    if not complete:
        return statuses
    cells = {c.tier: c for c in part.cells if c.family == family and c.typed == typed}
    statuses.update({t: c.status for t, c in cells.items()})
    rows: dict[Identity, dict[Tier, list[dict[str, Any]]]] = {}
    for i, chain in enumerate(chains):
        identity = row_identity(chain, inventories, owners[i] if owners else None, aliases=aliases)
        if not isinstance(identity, tuple):
            continue
        data = vars(chain) if isinstance(chain, DangerousChain) else chain
        rows.setdefault(identity, {}).setdefault(data.get("tier", "evidenced"), []).append(
            data["evidence"]
        )
    for tiers in rows.values():
        tier: Tier = "evidenced" if "evidenced" in tiers else "possible"
        if statuses[tier] != "certified":
            continue
        copies = tiers[tier]
        level = flag_level(flag_key(copies[0].get("facts", ())), part.ladders[tier])
        for evidence in copies:
            evidence["flag"] = {"level": level, "flagged": level <= (cells[tier].level or 0)}
    return statuses
