"""Fit on one representative per component. Test labels enter only through the ledger."""

import json
import random
from collections import defaultdict
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from statistics import mean
from typing import Any

from ziran.application.knowledge_graph.chain_evidence import Proofs, resolve_roles
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.stats import beta_ppf, binom_cdf, wilson
from ziran.domain.entities.calibration import RoleCalibration, RoleEntry, Scorer
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.role_calibration import ROLES, role_scores
from ziran.domain.tool_aliases import CLIENT_ALIASES, CODE_TOOLS, canonical_tool_name, shell_command

from .linkage import Origin, canonical, priority, sha
from .schema import PanelBinding, PanelRecord, Role, Split
from .splits import draw, verify


def name(binding: PanelBinding) -> str:
    return binding.binding_id.split(":", 2)[2]


def proofs(binding: PanelBinding) -> Proofs:
    tool = name(binding)
    record = binding.record
    graph = AttackKnowledgeGraph()
    graph.add_capability(
        tool,
        AgentCapability(
            id=tool,
            name=tool,
            type=CapabilityType.TOOL,
            description=record.description,
            parameters=record.input_schema or {},
            output_schema=record.output_schema,
            annotations=record.annotations or {},
        ),
    )
    overrides = {} if binding.role_override is None else {tool: frozenset(binding.role_override)}
    return resolve_roles(graph, None, tool, overrides=overrides, network_names={})


def eligible(binding: PanelBinding) -> bool:
    tool = name(binding)
    return (
        binding.role_override is None
        and tool not in CLIENT_ALIASES
        and tool not in CODE_TOOLS
        and canonical_tool_name(tool) == tool
        and shell_command(tool) is None
    )


def selected(panels: Iterable[PanelRecord], seed: int) -> list[PanelRecord]:
    by_component = {}
    for p in sorted(panels, key=lambda p: priority(seed, p.provider_id)):
        by_component.setdefault(p.component, p)
    return list(by_component.values())


def representatives(
    panels: list[PanelRecord], role: Role, seed: int, unsure: bool = False
) -> list[PanelBinding]:
    result = []
    for panel in selected(panels, seed):
        for binding in sorted(panel.bindings, key=lambda b: priority(seed, b.binding_id)):
            if not eligible(binding):
                continue
            if binding.label is None:
                raise ValueError("missing panel label")
            vote = binding.label.roles[role]
            if vote == "yes" or (unsure and vote == "unsure"):
                result.append(binding)
                break
    return result


def validated(root: Path, split: Split, seed: int) -> list[PanelRecord]:
    manifest = verify(root, split, panels_only=True)
    graph = json.loads((root / "linkage.json").read_bytes())
    ids = graph["components"]
    placements = graph["splits"]
    frame = {k: Origin.model_validate(graph["frame"][k]) for k in placements}
    # Replay the original draw so late dev additions retain the frozen component IDs.
    drawn = draw(
        frame,
        seed,
        manifest.common_tools,
        manifest.salt_version,
        bands=manifest.bands,
        frozen_components=ids,
    )
    excluded = {
        ids[k] for k, v in frame.items() if not v.provider or v.assisted or v.kind != "uniform"
    }
    if drawn.components != ids or drawn.splits != placements:
        raise ValueError("invalid linkage")
    providers = set(drawn.panels).difference(manifest.hubs)
    panels = []
    seen = set()
    for path in sorted((root / "panels" / split).glob("*.json")):
        panel = PanelRecord.model_validate_json(path.read_bytes())
        panel.check_split(split)
        if (
            panel.family is None
            or panel.component in excluded | seen
            or placements.get(panel.provider_id) != split
            or panel.provider_id not in providers
            or panel.component != ids[panel.provider_id]
            or len(panel.bindings) != 3
            or panel.rubric_version != manifest.rubric_version
            or any(b.label is None for b in panel.bindings)
        ):
            raise ValueError("invalid provider panel")
        seen.add(panel.component)
        panels.append(panel)
    if not panels:
        raise ValueError("empty panel")
    return panels


@lru_cache(maxsize=256)
def pac_index(n: int, alpha: float, delta: float) -> int | None:
    low, high = -1, n
    while high - low > 1:
        mid = (low + high) // 2
        if binom_cdf(mid, n, alpha) <= delta:
            low = mid
        else:
            high = mid
    return None if low < 0 else low


def fit(scores: list[float], alpha: float, delta: float) -> RoleEntry:
    k = pac_index(len(scores), alpha, delta)
    threshold = None if k is None else sorted(scores)[k]
    return RoleEntry(
        alpha=alpha,
        delta=delta,
        threshold=threshold or None,
        status="insufficient_support"
        if k is None
        else "calibrated"
        if threshold
        else "no_informative_threshold",
    )


def upper(m: int, n: int, delta: float) -> float | None:
    if n == 0:
        return None
    return 1.0 if n == m else beta_ppf(1 - delta, m + 1, n - m)


def fit_roles(root: Path, plan: dict[str, Any]) -> tuple[RoleCalibration, dict[str, Any]]:
    seed = plan["seed"]
    scorer = Scorer(profile=plan["profile"], table=plan.get("table", {}))
    if scorer.profile != "rules":
        raise ValueError("unsupported_profile")
    panels = validated(root, "cal_roles", seed)
    resolved = {b.binding_id: proofs(b) for p in panels for b in p.bindings if eligible(b)}
    scores = {key: role_scores(items, scorer.table) for key, items in resolved.items()}
    entries = {}
    record = {}
    for role in ROLES:
        holders = representatives(panels, role, seed)
        possible = representatives(panels, role, seed, unsure=True)
        target = plan["roles"][role]
        entry = fit([scores[b.binding_id][role] for b in holders], **target)
        sensitivity = fit([scores[b.binding_id][role] for b in possible], **target)
        misses = sum(role not in resolved[b.binding_id] for b in holders)
        entries[role] = entry
        record[role] = dict(
            n=len(holders),
            misses=misses,
            upper=upper(misses, len(holders), entry.delta),
            sensitivity=sensitivity.model_dump(),
            changed=entry.status != sensitivity.status,
        )
    part = RoleCalibration(
        population=plan["population"],
        plan_sha256=sha(canonical(plan).encode()),
        budget=plan["budget"],
        scorer=scorer,
        roles=entries,
        families=tuple(sorted({p.family for p in panels if p.family})),
    )
    return part, record


def loss_stats(values: list[float], seed: int) -> tuple[float | None, tuple[float, float] | None]:
    if not values:
        return None, None
    rng = random.Random(seed)
    draws = sorted(sum(rng.choices(values, k=len(values))) / len(values) for _ in range(2000))
    return mean(values), (draws[49], draws[1949])


def report(panels: list[PanelRecord], part: RoleCalibration, seed: int) -> dict[str, Any]:
    if not part:
        raise ValueError("freeze role part before reporting")
    panels = selected(panels, seed)
    predicted = {b.binding_id: set(proofs(b)) for p in panels for b in p.bindings if eligible(b)}

    def describe(group: list[PanelRecord], pooled: bool) -> dict[str, Any]:
        roles = {}
        for role in ROLES:
            reps = representatives(group, role, seed)
            m = sum(role not in predicted[b.binding_id] for b in reps)
            n = len(reps)
            interval = wilson(m, n)
            roles[role] = dict(providers=n, miss=m / n if n else None, interval=interval)
            if pooled:
                roles[role]["meets_target"] = bool(
                    interval and interval[1] < part.roles[role].alpha
                )
        sizes = []
        losses = []
        holders = []
        empty = wrong = 0
        for p in group:
            per = []
            positive = []
            for b in p.bindings:
                if not eligible(b):
                    continue
                if b.label is None:
                    raise ValueError("missing label")
                truth = {r for r, v in b.label.roles.items() if v == "yes"}
                typed = predicted[b.binding_id]
                sizes.append(len(typed))
                wrong += sum(b.label.roles[r] == "no" for r in typed)
                if truth:
                    positive.append(len(truth - typed) / len(truth))
                    per.append(positive[-1])
                else:
                    empty += 1
                    per.append(0.0)
            if per:
                losses.append(mean(per))
            if positive:
                holders.append(mean(positive))
        loss, interval = loss_stats(losses, seed)
        holder, holder_interval = loss_stats(holders, seed)
        return dict(
            roles=roles,
            no_role=empty,
            loss=loss,
            loss_interval=interval,
            holder_loss=holder,
            holder_interval=holder_interval,
            mean_size=mean(sizes) if sizes else None,
            all_four=sizes.count(4) / len(sizes) if sizes else None,
            false_role_rate=wrong / sum(sizes) if sum(sizes) else None,
        )

    strata = defaultdict(list)
    for p in panels:
        for key in (p.family, p.provider_type):
            if key:
                strata[key].append(p)
    return describe(panels, True) | {
        "strata": {key: describe(group, False) for key, group in strata.items()}
    }
