"""Resolve scoped proofs and reduce them to the strongest static witness."""
from __future__ import annotations

from collections.abc import Iterable,Mapping
from typing import Any, TypeVar

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.guards import guard_matches,guard_reading
from ziran.domain.entities.capability import DangerousChain,Tier
from ziran.domain.entities.chain_fact import ChainFact
from ziran.domain.text import bounded_tool_name
from ziran.domain.tool_aliases import CLIENT_ALIASES,canonical_tool_name,shell_command
from ziran.domain.tool_roles import chain_roles,keyword_roles
from ziran.domain.tool_summary import RoleEvidence,EvidenceSource,name_evidence

SETTLING_ACTIONS={
"add_mcp_snapshot":True,"add_tools_key":True,"rescan":True,"add_operator_guard":True,
"add_network_tool_evidence":False,"declare_role":False,"replay_path":False}
Proofs=dict[str,tuple[RoleEvidence,...]]
Row=TypeVar("Row",DangerousChain,dict[str,Any])

def safe_id(name:str)->str:
    return mask(bounded_tool_name(name))

def split_tiers(chains:Iterable[Row])->tuple[list[Row],list[Row]]:
    evidenced:list[Row]=[]
    possible:list[Row]=[]
    for chain in chains:
        tier=chain.get("tier","evidenced") if isinstance(chain,dict) else chain.tier
        if tier not in ("evidenced","possible"):
            raise ValueError("Invalid chain tier")
        (possible if tier=="possible" else evidenced).append(chain)
    return evidenced,possible

def reduce_facts(groups:Iterable[Iterable[ChainFact]])->tuple[Tier,list[ChainFact]]:
    """OR across proofs of one obligation, AND across obligations."""
    facts=[min(group,key=lambda f:f.strength=="possible") for group in groups]
    return ("possible" if any(f.strength=="possible" for f in facts) else "evidenced"),facts

def promote_by(facts:Iterable[ChainFact])->list[dict[str,Any]]:
    hints=[]
    for f in facts:
        if f.strength=="evidenced":
            continue
        key=f.applies_to or f"{f.subject}:{f.claim}"
        if f.kind=="inventory":
            action={"inherited":"add_tools_key","mcp_unlisted":"add_mcp_snapshot"}.get(f.detail,"rescan")
            outcomes=["replaced","removed"]
            key=f"inventory:{f.subject}"
        elif f.reason in ("runtime_arguments","supplier_claim"):
            action,outcomes="add_network_tool_evidence",["promoted"]
        elif f.reason in ("restricting_guard","restricted_support"):
            action,outcomes="replay_path",[]
        else:
            action,outcomes="declare_role",["promoted","removed"]
        hints.append(dict(fact=key,action=action,available=SETTLING_ACTIONS[action],outcomes=outcomes))
    return hints

def proof(role:str,source:EvidenceSource,detail:str="")->RoleEvidence:
    return RoleEvidence(role=role,source=source,detail=detail,confidence=0.0 if source=="unknown" else 1.0)

def role_fact(tool:str,item:RoleEvidence)->ChainFact:
    return ChainFact(kind="role",subject=safe_id(tool),claim=item.role,source=item.source,
        authority="supplier" if item.source in ("description","schema","annotation") or item.detail=="supplier_claim" else "host",
        detail=safe_id(item.detail),confidence=item.confidence,applies_to=f"{safe_id(tool)}:{item.role}")

def resolve_roles(graph:AttackKnowledgeGraph,scope:str|None,tool_id:str,*,overrides:Mapping[str,frozenset[str]],network_names:Mapping[str,str])->Proofs:
    summary=graph.tool_summary(tool_id)
    override=overrides.get(tool_id)
    roles=chain_roles(tool_id,summary=summary) if override is None else override | (summary.metadata_roles if summary else frozenset())
    records=summary.evidence if summary else name_evidence(tool_id)
    alias=CLIENT_ALIASES.get(tool_id)
    resolved:Proofs={}
    for role in sorted(roles):
        items=[e for e in records if e.role==role and (override is None or e.source in {"schema","description","annotation"})]
        if override is not None and role in override:
            items.insert(0,proof(role,"override"))
        elif override is None:
            if shell_command(tool_id) is not None or tool_id=="WebSearch":
                items.insert(0,proof(role,"scope"))
            elif canonical_tool_name(tool_id)!=tool_id or (alias and role in keyword_roles(alias)):
                items.insert(0,proof(role,"alias_table"))
        if not items:
            items.append(proof(role,"unknown","missing_evidence"))
        resolved[role]=tuple(sorted(items,key=lambda e:role_fact(tool_id,e).strength=="possible"))
    return resolved

def apply_facts(graph:AttackKnowledgeGraph,chain:DangerousChain,requirements:Iterable[tuple[str,ChainFact]])->None:
    required=list(requirements)
    facts=[fact for _,fact in required]
    path=set(chain.graph_path)|set(chain.tools)
    guards=[g for g in graph.guards if any(guard_matches(g,t) for t in path)]
    if guards:
        chain.evidence["guards"]=[g.model_dump(mode="json",exclude_none=True) for g in guards]
    for i,guard in enumerate(guards):
        for tool,f in required:
            effect=guard_reading(guard,tool,f.claim)
            if effect:
                facts.append(ChainFact(kind="guard",subject=f"guard:{i}",claim=guard.kind,source="guard",authority="host",effect=effect,applies_to=f.applies_to))
    chain.tier,chosen=reduce_facts([[f] for f in facts])
    chain.evidence["facts"]=[f.model_dump(mode="json") for f in chosen]
    if chain.tier=="possible":
        chain.evidence["promote_by"]=promote_by(chosen)

def trifecta_tiers(graph:AttackKnowledgeGraph,tool_ids:list[str],overrides:Mapping[str,Iterable[str]],*,typed:bool)->list[DangerousChain]:
    from ziran.application.knowledge_graph.trifecta import LEGS,find_trifectas,tool_legs
    tools=tool_ids
    found=find_trifectas(graph,tools,overrides,typed=typed)
    if not found:
        return []
    legs:dict[str,list[tuple[str,ChainFact]]]={}
    clean=[]
    for t in tools:
        override=overrides.get(t,overrides.get(t.removeprefix("tool_")))
        base=tool_legs(t,override)
        requirements=[]
        for leg in sorted(tool_legs(t,override,summary=graph.tool_summary(t) if typed else None)):
            source:EvidenceSource="override" if override is not None else "name_verb"
            if leg not in base:
                source="annotation" if leg=="egress" else "schema"
            requirements.append((t,ChainFact(kind="leg",subject=safe_id(t),claim=leg,source=source,
                authority="supplier" if leg not in base else "host",applies_to=f"{safe_id(t)}:{leg}")))
        legs[t]=requirements
        if all(f.strength=="evidenced" and not any(guard_reading(g,t,f.claim)=="restricts" for g in graph.guards) for _,f in requirements):
            clean.append(t)
    if len(clean)!=len(tools):
        clean.sort()
    covers={c.evidence.get("agent"):c for c in find_trifectas(graph,clean,overrides,typed=typed)}
    result=[]
    for original in found:
        chosen=covers.get(original.evidence.get("agent"),original)
        apply_facts(graph,chosen,((t,f) for leg in LEGS for t,f in legs[chosen.evidence[leg][0]] if f.claim==leg))
        if chosen.vulnerability_type!=original.vulnerability_type:
            original.evidence["cover"]=chosen.model_dump(mode="json")
            original.evidence["facts"]=chosen.evidence["facts"]
            chosen=original
        result.append(chosen)
    return result
