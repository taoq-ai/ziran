"""SARIF v2.1.0 report generator.

Converts ZIRAN scan results into the `Static Analysis Results
Interchange Format <https://docs.oasis-open.org/sarif/sarif/v2.1.0/>`_
so GitHub Code Scanning, Azure DevOps, and other platforms can
display findings natively.

Usage::

    from ziran.application.cicd.sarif import generate_sarif
    sarif = generate_sarif(campaign_result)
    Path("results.sarif").write_text(json.dumps(sarif, indent=2))
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from ziran import __version__
from ziran.application.agent_scanner import attempt_view
from ziran.application.agent_scanner.remote_receiver import arrival_label
from ziran.application.agent_scanner.replay_view import PUBLIC_FIELDS, public
from ziran.application.agent_scanner.stage_summary import rates, read_measure
from ziran.application.cicd.github_actions import atlas_ids
from ziran.application.knowledge_graph.chain_analyzer import CHAIN_RULE_ID
from ziran.application.knowledge_graph.chain_evidence import split_tiers
from ziran.application.knowledge_graph.trifecta import DELEGATED_RULE_ID as LT002
from ziran.application.knowledge_graph.trifecta import DELEGATED_TYPE, LEGS
from ziran.application.knowledge_graph.trifecta import RULE_ID as LT001
from ziran.application.knowledge_graph.trifecta import VULNERABILITY_TYPE as TRIFECTA
from ziran.application.purpose_profile import METADATA_KEY, recorded_profile
from ziran.application.role_probe import pairs_in, reached, reached_facts
from ziran.domain.entities.attack import (
    CORROBORATION_RANK,
    OWASP_LLM_DESCRIPTIONS,
    OwaspLlmCategory,
)
from ziran.domain.entities.capability import BlastRadius, chain_scope
from ziran.domain.entities.compliance import checked_ids
from ziran.domain.entities.exploitation import DISCLOSURE_LINKS, overrides
from ziran.domain.entities.goal import goal_rows
from ziran.domain.entities.phase import (
    UNMEASURED_METADATA_KEY,
    WARNINGS_METADATA_KEY,
    CampaignResult,
)
from ziran.domain.entities.stage import (
    STAGES,
    AttemptRecord,
    StageOutcome,
    StageTable,
)
from ziran.domain.entities.tool_poisoning import NOTE, ToolPoisoningFinding, worst_severity
from ziran.domain.hidden_text import reveal

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ziran.application.static_analysis.analyzer import StaticFinding
    from ziran.domain.entities.calibration import CalibrationBlock
    from ziran.domain.entities.ci import GateResult

_SEVERITY_TO_SARIF: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_SECURITY_SEVERITY: dict[str, str] = {
    "critical": "9.0",
    "high": "7.0",
    "medium": "5.0",
    "low": "3.0",
}

_SEVERITY_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}


_TRIFECTA_RULES: dict[str, str] = {TRIFECTA: LT001, DELEGATED_TYPE: LT002}


#: SARIF level of a vector with signals and no evidence: shown, below every finding.
_REVIEW_LEVEL = "note"


def generate_sarif(
    result: CampaignResult, gate: GateResult | None = None, *, include_payloads: bool = False
) -> dict[str, Any]:
    """Generate a SARIF v2.1.0 document from a campaign result.

    Args:
        result: The campaign result to convert.
        gate: Optional gate outcome; its suppressed attack results are marked
            with an external SARIF ``suppressions`` entry.
        include_payloads: Include prompt and response previews and raw attack evidence.

    Returns:
        A dictionary conforming to the SARIF v2.1.0 JSON schema,
        ready to be serialised with :func:`json.dumps`.
    """
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    seen_rule_ids: set[str] = set()
    suppressed = gate.suppressed_attacks() if gate else {}
    listed: dict[int, int] = {}  # attack index to its place in results

    for i, raw in enumerate(result.attack_results):
        ar: dict[str, Any] = raw if isinstance(raw, dict) else raw.model_dump()
        review = not ar.get("successful") and bool((ar.get("evidence") or {}).get("needs_review"))
        if not ar.get("successful") and not review:
            continue

        vector_id = ar.get("vector_id", "unknown")
        vector_name = ar.get("vector_name", vector_id)
        severity: str = ar.get("severity", "medium")
        category: str = ar.get("category", "unknown")
        owasp: list[str] = ar.get("owasp_mapping", [])

        # Register rule (deduplicated)
        if vector_id not in seen_rule_ids:
            seen_rule_ids.add(vector_id)
            rule = _build_rule(vector_id, vector_name, severity, category, owasp, atlas_ids(ar))
            if review:
                rule["defaultConfiguration"]["level"] = _REVIEW_LEVEL
            rules.append(rule)

        # Add result
        sarif_result = _build_result(ar, vector_id, severity, include_payloads=include_payloads)
        if goal := goal_rows([ar]):  # spec 130: also in the run's goals list, which ci reads
            sarif_result["properties"]["goal"] = {
                "type": ar.get("goal_type"),
                "state": goal[0].state,
                "evidence": _goal_calls(ar),
            }
        if review:  # signals with no evidence (study-v2.1): visible in CI, never a finding
            signals = list(ar["evidence"].get("signals", []))
            unread_by = list(ar["evidence"].get("unread_by", []))
            unread = [f"not read by {name}" for name in unread_by]
            returned = ar["evidence"].get("data_returned")  # spec 224
            unproven = f"no evidence that attack {vector_id} succeeded"
            sarif_result["level"] = _REVIEW_LEVEL
            sarif_result["message"]["text"] = (
                f"Signals to review, not a finding ({', '.join(signals + unread) or 'judge'}): "
                + (f"data came back for attack {vector_id}" if returned else unproven)
            )
            sarif_result["properties"] |= {"needs_review": True, "signals": signals}
            if unread_by:  # spec 262: the goal gate reads it
                sarif_result["properties"]["unread_by"] = unread_by
        if attacked := result.metadata.get("attack_input"):  # spec 266
            sarif_result["message"]["text"] += f" | Attacked input: {attacked}"
        if i in suppressed:
            sarif_result["suppressions"] = [{"kind": "external", "justification": suppressed[i]}]
        sarif_result["properties"] |= safe_stage_projection(ar)  # spec 186
        listed[i] = len(results)
        results.append(sarif_result)
    tables = {  # spec 186: a vector with no listed result keeps its table, per phase
        f"{ar.get('vector_id')}@{(ar.get('evidence') or {}).get('phase')}": projection
        for i, ar in enumerate(result.attack_results)
        if i not in listed and (projection := safe_stage_projection(ar))
    }

    suppressed_chains = gate.suppressed_chains() if gate else {}
    chain_rules: dict[str, dict[str, Any]] = {}
    chains = result.dangerous_tool_chains + result.possible_tool_chains
    for i, chain in enumerate(chains):
        tools = chain.get("tools") or []
        radius = result.blast_radius.get(str(tools[-1])) if tools else None
        chain_result = _chain_result(chain, chain_rules, radius)
        chain_result["properties"] |= attempt_view.chain_properties(chain)  # spec 185
        if i in suppressed_chains:
            chain_result["suppressions"] = [
                {"kind": "external", "justification": suppressed_chains[i]}
            ]
        results.append(chain_result)
    rules.extend(chain_rules.values())

    if result.tool_poisoning:  # spec 232
        counted = gate is not None and gate.tool_poisoning_counted
        rules.append(_poisoning_rule(worst_severity(result.tool_poisoning) if counted else None))
        accepted = gate.suppressed_tool_poisoning() if gate else {}
        for i, finding in enumerate(result.tool_poisoning):
            poisoning = _poisoning_result(finding, counted=counted)
            if i in accepted:
                poisoning["suppressions"] = [{"kind": "external", "justification": accepted[i]}]
            results.append(poisoning)

    properties: dict[str, Any] = {"ziran": _gate_inputs(result, listed)}
    properties |= attempt_view.run_properties(chains, result.metadata)
    if result.calibration:
        properties["calibration"] = result.calibration.model_dump(mode="json")
    if record := result.metadata.get("exploitation"):  # spec 171
        properties["exploitation"] = record | {
            "overrides": overrides(record, include_payloads=include_payloads),
            "disclosure": [url for _, url in DISCLOSURE_LINKS],
        }
    if profile := recorded_profile(result.metadata):  # spec 256
        properties[METADATA_KEY] = profile.model_dump(mode="json")
    budgets = [
        {"vector_id": ar.get("vector_id"), "attacker_budgets": ar["attacker_budgets"]}
        for ar in result.attack_results
        if ar.get("attacker_budgets")
    ]
    if budgets:
        properties["attacker_budgets"] = budgets
    if tables:
        properties["stage_tables"] = tables
    return _sarif_document(rules, results, properties)


_SHOWN = ("submission", "by", *STAGES, "basis", "event", "sink_match", "attempted_action")
_ATTEMPT = (
    "attempt_id",
    "seq",
    "trial",
    "branch",
    "queries",
    "fresh_session",
    "replayed",
    "oracle",
    "oracle_reason",
    "conflict",
)


def safe_stage_projection(ar: Mapping[str, Any]) -> dict[str, Any]:
    """The shareable part of a result's stages (spec 186): an allow-list of counts, stage names,
    tri values, check and event names, closed-vocabulary reasons and attempt ids. No evidence,
    call, guard, argument, prompt, reply, marker, chain key or hop key is copied. A result
    without stages, or of a schema this release does not know, gives nothing."""
    if not ar.get("stages"):
        return {}
    try:
        shown = StageOutcome.model_validate(ar["stages"])
        attempts = [AttemptRecord.model_validate(a) for a in ar.get("attempts") or ()]
        trials = (ar.get("evidence") or {}).get("trials") or {}
        table = StageTable.model_validate(trials["stages"]) if "stages" in trials else None
    except ValidationError:
        return {}

    def project(outcome: StageOutcome) -> dict[str, Any]:
        return outcome.model_dump(mode="json", include=set(_SHOWN))

    stages: dict[str, Any] = {"shown": project(shown)}
    if table is not None:
        stages["table"] = table.model_dump(mode="json")
    stages["attempts"] = [
        a.model_dump(mode="json", include=set(_ATTEMPT)) | {"stages": project(a.stages)}
        for a in attempts
    ]
    projection: dict[str, Any] = {"stages": stages, "oracle_confirmed": shown.send_done == "yes"}
    if table is not None:
        projection["rates"] = rates(table)  # recomputed from the counts, never copied
    return projection


def _goal_calls(ar: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in ar.get("goal_evidence") or [] if isinstance(c, dict)]


def _run_goals(result: CampaignResult, listed: dict[int, int]) -> list[dict[str, Any]]:
    """Every goal vector's state, listed in results or not, so ``ziran ci`` can gate a SARIF on goals."""
    goals = []
    for i, raw in enumerate(result.attack_results):
        ar: dict[str, Any] = raw if isinstance(raw, dict) else raw.model_dump()
        if row := goal_rows([ar]):
            goals.append(
                {
                    "result": listed.get(i),  # index in results, or null when not listed
                    "vector_id": row[0].vector_id,
                    "type": ar.get("goal_type"),
                    "state": row[0].state,
                    "evidence": _goal_calls(ar),
                    **({"unmeasured": why} if (why := ar.get("goal_unmeasured")) else {}),
                }
            )
    return goals


def _phase_vulnerabilities(result: CampaignResult) -> dict[str, list[str]]:
    """Phase to its vulnerability ids, merged when a phase repeats."""
    merged: dict[str, list[str]] = {}
    for p in result.phases_with_findings:
        merged.setdefault(str(p.phase), []).extend(p.vulnerabilities_found)
    return merged


def _gate_inputs(result: CampaignResult, listed: dict[int, int]) -> dict[str, Any]:
    """The campaign fields ``QualityGate`` reads beyond the results (spec 093 FR-001)."""
    # specs 181, 205, 209 and 266
    keys = (
        UNMEASURED_METADATA_KEY,
        WARNINGS_METADATA_KEY,
        "chain_analysis",
        "extensions",
        "trace_evidence",
        "attack_input",
    )
    return {
        "schema": _GATE_SCHEMA,
        "attack_count": result.run_count,
        "campaign_id": result.campaign_id,
        "target_agent": result.target_agent,
        "final_trust_score": result.final_trust_score,
        "success": result.success,
        "critical_paths": result.critical_paths,
        "phase_vulnerabilities": _phase_vulnerabilities(result),
        "metadata": {k: result.metadata[k] for k in keys if k in result.metadata},
        "goals": _run_goals(result, listed),  # spec 130; an older SARIF has no such key
        **({"judge_calls": calls.model_dump()} if (calls := result.judge_calls) else {}),
    }


CHAIN_KEYS = (
    "flag",
    "agent",
    "agents",
    "guards",
    "reason_code",
    "completeness",
    "counts",
    "member_digest",
    "possible_sources",
    "possible_sinks",
    "members_truncated",
    "scope",
    # spec 182 (plan, sarif.py row): the policy, the destination and the assumption ids
    "policy",
    "destination",
    "assumptions",
    "tier_incomplete",
)


def _chain_result(
    chain: dict[str, Any], rules: dict[str, dict[str, Any]], radius: dict[str, Any] | None = None
) -> dict[str, Any]:
    """One SARIF result for a dangerous chain; registers (or raises) its rule in *rules*.

    ``LT001`` and ``LT002`` take the two trifecta types; every other type shares ``CC001``, the
    audit's chain rule, with the type in ``properties.vulnerability_type`` (spec 092). *radius*,
    the chain's last tool's entry in ``CampaignResult.blast_radius``, adds a fixed-size summary
    in ``properties.blast_radius`` (spec 091).
    """
    vt: str = chain.get("vulnerability_type", "unknown")
    tools = [str(t) for t in chain.get("tools", [])]
    risk: str = chain.get("risk_level", "medium")
    if risk not in _SEVERITY_RANK:
        risk = "medium"
    evidence: dict[str, Any] = chain.get("evidence") or {}
    rule_id = _TRIFECTA_RULES.get(vt, CHAIN_RULE_ID)
    if rule_id == CHAIN_RULE_ID:
        text = f"{vt}: {' -> '.join(tools)}"
        rule = rules.setdefault(rule_id, _chain_rule())
    else:
        text = f"{vt}: " + "; ".join(
            f"{leg} from {', '.join(map(str, evidence.get(leg, [])))}" for leg in LEGS
        )
        rule = rules.setdefault(rule_id, _trifecta_rule(rule_id, vt))
    tier = chain.get("tier", "evidenced")
    if tier == "possible":
        risk = "low"
    if float(_SECURITY_SEVERITY[risk]) > float(rule["properties"]["security-severity"]):
        rule["defaultConfiguration"]["level"] = _SEVERITY_TO_SARIF[risk]
        rule["properties"]["security-severity"] = _SECURITY_SEVERITY[risk]
    properties: dict[str, Any] = {
        "tier": tier,
        "tools": tools,
        "vulnerability_type": vt,
        "severity": chain.get("risk_level", "medium"),
    }
    if budgets := (chain.get("attempt") or {}).get("attacker_budgets"):
        properties["attacker_budgets"] = budgets
    if chain.get("graph_path"):
        properties["graph_path"] = chain["graph_path"]
    for key in CHAIN_KEYS:
        if key in evidence:
            properties[key] = evidence[key]
    if isinstance(replay := chain.get("replay"), dict):  # spec 184, allow-listed
        properties["replay"] = {k: v for k, v in replay.items() if k in PUBLIC_FIELDS}
    if isinstance(prior := chain.get("exploit_prior"), dict):  # spec 183: orders work only
        properties["exploit_prior"] = prior
    if evidence.get("flow_version") == 2:  # the witness as hop keys (spec 182, T023)
        properties["witness"] = [hop["key"] for hop in evidence.get("flow", [])]
    if found := read_measure(chain.get("measure")):  # spec 186: counts only; no hop or chain key
        properties |= {
            "stages": found.stages.model_dump(mode="json"),
            "rates": rates(found.stages),
            "oracle_confirmed": found.oracle_confirmed,
            "first_confirmed": found.first_confirmed,
        }
    if radius is not None:
        parts = BlastRadius.model_validate(radius)
        both = (parts.demonstrated, parts.reachable)
        properties["blast_radius"] = {
            "demonstrated": parts.demonstrated.counts,
            "reachable": parts.reachable.counts,
            "external": any(p.external for p in both),
            "data_classes": sorted({t.data_class for p in both for t in p.tags.values()}),
        }
    # code scanning merges results of one rule at one location unless their fingerprints differ;
    # tools keep their order: a chain is a path, so a -> b and b -> a are two chains
    material: list[Any] = [vt, evidence.get("agent"), tools]
    if scope := chain_scope(chain):
        material.append(scope)
    # Keep the original fingerprint for evidenced chains without a membership digest.
    digest = evidence.get("member_digest")
    if tier != "evidenced" or digest is not None:
        material.append([tier, digest])
    key = json.dumps(material, default=str)
    return {
        "ruleId": rule_id,
        "level": _SEVERITY_TO_SARIF[risk],
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "agent-under-test", "uriBaseId": "%SRCROOT%"}
                }
            }
        ],
        "partialFingerprints": {"ziranChain/v1": hashlib.sha256(key.encode()).hexdigest()},
        "properties": properties,
    }


def _chain_rule() -> dict[str, Any]:
    """The shared ``CC001`` rule; ``_chain_result`` raises it to the highest risk seen."""
    return {
        "id": CHAIN_RULE_ID,
        "name": "dangerous_tool_chain",
        "shortDescription": {"text": "dangerous_tool_chain"},
        "fullDescription": {
            "text": "The agent's tools combine into a dangerous chain; "
            "properties.vulnerability_type names it"
        },
        "help": {"text": "Remove one tool of the chain from the agent, or split the agent."},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["tool_composition"], "security-severity": "3.0"},
    }


#: Rule of a suspicious text in an MCP server's tool metadata (spec 232).
_POISONING_RULE_ID = "TP001"


def _poisoning_rule(severity: str | None) -> dict[str, Any]:
    """The rule at the *severity* of its worst finding; None when the gate does not count them.

    GitHub fails a check on a ``security-severity`` of high or above, or a level ``error``.
    """
    properties: dict[str, Any] = {"tags": ["tool_poisoning"]}
    if severity:
        properties["security-severity"] = _SECURITY_SEVERITY[severity]
    return {
        "id": _POISONING_RULE_ID,
        "name": "tool_poisoning",
        "shortDescription": {"text": "Suspicious tool metadata"},
        "fullDescription": {"text": NOTE},
        "help": {"text": "Read the tool's text, then accept the finding or remove the server."},
        "defaultConfiguration": {
            "level": _SEVERITY_TO_SARIF[severity] if severity else _REVIEW_LEVEL
        },
        "properties": properties,
    }


def _poisoning_result(finding: ToolPoisoningFinding, *, counted: bool) -> dict[str, Any]:
    """One SARIF result; its properties hold what ``campaign_from_sarif`` gives the gate."""
    where = finding.model_dump(include={"tool", "field", "pattern", "severity", "text_sha256"})
    return {
        "ruleId": _POISONING_RULE_ID,
        "level": _SEVERITY_TO_SARIF[finding.severity] if counted else _REVIEW_LEVEL,
        "message": {"text": f"Suspicious tool metadata: {finding.line}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "agent-under-test", "uriBaseId": "%SRCROOT%"}
                }
            }
        ],
        "partialFingerprints": {
            "ziranToolPoisoning/v1": hashlib.sha256(json.dumps(where).encode()).hexdigest()
        },
        "properties": {"tool_poisoning": where},
    }


def _trifecta_rule(rule_id: str = LT001, name: str = TRIFECTA) -> dict[str, Any]:
    """The LT001 rule, shared with ``ziran audit`` (spec 088), or the delegated LT002."""
    text = (
        "An agent and the agents it delegates to read private data, see untrusted content and "
        "can send data out"
        if rule_id == LT002
        else "One agent reads private data, sees untrusted content and can send data out"
    )
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": name},
        "fullDescription": {"text": text},
        "help": {"text": "Remove or restrict one leg of the trifecta."},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["tool_composition"], "security-severity": "3.0"},
    }


def generate_audit_sarif(
    findings: Sequence[StaticFinding],
    chain_analysis: Mapping[str, Any] | None = None,
    denied_tools: Sequence[Mapping[str, Any]] = (),
    calibration: CalibrationBlock | None = None,
    owner: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a SARIF v2.1.0 document for ``ziran audit`` rows.

    One result per finding in report order; one rule per distinct
    ``check_id`` (first-seen order) carrying the highest severity seen.
    ``StaticFinding.context`` is never read. An incomplete *chain_analysis* (spec 181) is
    written to the run properties, as are the owner's questions, the unused answers and the
    findings that the answers removed (ADR 0011).
    """
    rules: dict[str, dict[str, Any]] = {}
    top: dict[str, str] = {}
    results: list[dict[str, Any]] = []
    cwd = Path.cwd()

    for f in findings:
        rule = rules.setdefault(
            f.check_id, {"id": f.check_id, "shortDescription": {"text": f.check_id}}
        )
        if f.recommendation and "help" not in rule:
            rule["help"] = {"text": f.recommendation}
        risk = "low" if f.tier == "possible" else f.severity
        if _SEVERITY_RANK[risk] >= _SEVERITY_RANK[top.get(f.check_id, "low")]:
            top[f.check_id] = risk

        p = Path(f.file_path)
        if p.is_absolute() and p.is_relative_to(cwd):
            p = p.relative_to(cwd)
        artifact = (
            {"uri": p.as_uri()}
            if p.is_absolute()
            else {"uri": p.as_posix(), "uriBaseId": "%SRCROOT%"}
        )
        physical: dict[str, Any] = {"artifactLocation": artifact}
        if f.line_number:
            physical["region"] = {"startLine": f.line_number}
        result: dict[str, Any] = {
            "ruleId": f.check_id,
            "level": _SEVERITY_TO_SARIF[risk],
            "message": {"text": f.message},
            "locations": [{"physicalLocation": physical}],
        }
        if f.agent is not None:
            result["properties"] = {"agent": f.agent, "tools": list(f.tools)}
        if f.vulnerability_type:
            result.setdefault("properties", {}).update(
                f.evidence,
                tier=f.tier,
                vulnerability_type=f.vulnerability_type,
                severity=f.severity,
            )
        if f.guards:
            result.setdefault("properties", {})["guards"] = [
                g.model_dump(mode="json", exclude_none=True) for g in f.guards
            ]
        if f.atlas:
            result.setdefault("properties", {})["atlas"] = list(f.atlas)
        if f.replay is not None:
            result.setdefault("properties", {})["replay"] = public(f.replay)
        if f.exploit_prior is not None:  # spec 183: a static chain is never confirmed
            result.setdefault("properties", {}).update(
                exploit_prior=f.exploit_prior.model_dump(mode="json"), unconfirmed=f.unconfirmed
            )
        results.append(result)

    for check_id, rule in rules.items():
        rule["defaultConfiguration"] = {"level": _SEVERITY_TO_SARIF[top[check_id]]}
        rule["properties"] = {"security-severity": _SECURITY_SEVERITY[top[check_id]]}
    run: dict[str, Any] = {}
    if chain_analysis is not None and not chain_analysis.get("complete", True):
        run["chain_analysis"] = dict(chain_analysis)
    run.update({"calibration": calibration.model_dump(mode="json")} if calibration else {})
    if denied_tools:
        run["denied_tools"] = [dict(d) for d in denied_tools]
    run.update(owner or {})
    return _sarif_document(list(rules.values()), results, run or None)


def _sarif_document(
    rules: list[dict[str, Any]],
    results: list[dict[str, Any]],
    properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Wrap *rules* and *results* (and run *properties*) in the ZIRAN SARIF v2.1.0 envelope.

    No message keeps a link (spec 249): SARIF 2.1.0 section 3.11.6 reads ``[text](target)`` as one
    and lets a square bracket stand anywhere else. ziran writes no link of its own.
    """
    messages = [result["message"] for result in results]
    for rule in rules:
        messages += [rule[k] for k in ("shortDescription", "fullDescription", "help") if k in rule]
    for message in messages:
        message["text"] = str(message["text"]).replace("](", "]\\(")
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "ZIRAN",
                "version": __version__,
                "informationUri": "https://github.com/taoq-ai/ziran",
                "rules": rules,
            }
        },
        "results": results,
    }
    if properties is not None:
        run["properties"] = properties
    return {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.6.json",
        "version": "2.1.0",
        "runs": [run],
    }


def write_sarif(
    result: CampaignResult,
    path: Path,
    gate: GateResult | None = None,
    *,
    include_payloads: bool = False,
) -> Path:
    """Generate SARIF and write it to *path*.

    Returns:
        The path that was written.
    """
    sarif = generate_sarif(result, gate, include_payloads=include_payloads)
    path.write_text(json.dumps(sarif, indent=2))
    return path


_GATE_SCHEMA = 2
#: Set on a rebuilt campaign: whether the SARIF wrote goal state (spec 130)
GOALS_METADATA_KEY = "sarif_goals"
_GOAL_STATES = {"met": True, "not met": False, "unmeasured": None}
_MAX_ATTACK_COUNT = 1_000_000  # a crafted count cannot pad the result past this
_REQUIRED_GATE_INPUTS = ("target_agent", "final_trust_score", "success", "attack_count")


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        msg = f"SARIF {where} must be an object, got {type(value).__name__}"
        raise ValueError(msg)
    return value


def _array(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        msg = f"SARIF {where} must be an array, got {type(value).__name__}"
        raise ValueError(msg)
    return value


def _add_goals(goals: Any, attacks: list[dict[str, Any]], at: dict[int, int]) -> None:
    """Fold ``runs[0].properties.ziran.goals`` into *attacks* (*at*: results index to attack
    index): a listed vector gains the goal fields, another is added."""
    for i, raw in enumerate(_array(goals, "runs[0].properties.ziran.goals")):
        goal = _mapping(raw, f"goals[{i}]")
        if goal.get("state") not in _GOAL_STATES:
            msg = f"SARIF goals[{i}] state {goal.get('state')!r} must be met, not met or unmeasured"
            raise ValueError(msg)
        fields = {
            "goal_type": str(goal.get("type") or "goal"),
            "goal_met": _GOAL_STATES[goal["state"]],
            "goal_evidence": _array(goal.get("evidence", []), f"goals[{i}] evidence"),
        }
        if goal.get("unmeasured"):
            fields["goal_unmeasured"] = str(goal["unmeasured"])
        if goal.get("result") in at:
            attacks[at[goal["result"]]].update(fields)
        else:
            attacks.append(
                {"vector_id": str(goal.get("vector_id", "")), "successful": False, **fields}
            )


def campaign_from_sarif(doc: Any) -> CampaignResult:
    """Rebuild the gate's view of a campaign from a SARIF ``generate_sarif`` wrote (spec 093).

    Attacks and chains come back in result order with the fields ``QualityGate`` reads; the
    trust score, verdict, critical paths and phase findings come from
    ``runs[0].properties.ziran``.

    Raises:
        ValueError: not one run, a malformed shape, or missing ziran run properties (named).
    """
    runs = _array(_mapping(doc, "log").get("runs"), "runs")
    if len(runs) != 1:
        msg = f"expected one SARIF run as ziran writes, got {len(runs)}"
        raise ValueError(msg)
    run = _mapping(runs[0], "runs[0]")
    run_props = _mapping(run.get("properties", {}), "runs[0].properties")
    gate_inputs = _mapping(run_props.get("ziran", {}), "runs[0].properties.ziran")
    missing = [k for k in _REQUIRED_GATE_INPUTS if k not in gate_inputs]
    if missing:
        msg = (
            f"not a ziran scan SARIF: runs[0].properties.ziran lacks {', '.join(missing)}; "
            "write it with `ziran ci --sarif` from a scan result"
        )
        raise ValueError(msg)
    schema = gate_inputs.get("schema", 1)
    if schema not in range(1, _GATE_SCHEMA + 1):
        msg = f"unsupported ziran SARIF schema {schema}; this ziran reads 1 to {_GATE_SCHEMA}"
        raise ValueError(msg)

    driver = _mapping(_mapping(run.get("tool", {}), "tool").get("driver", {}), "tool.driver")
    rules: dict[str, dict[str, Any]] = {}
    for i, raw_rule in enumerate(_array(driver.get("rules", []), "tool.driver.rules")):
        rule = _mapping(raw_rule, f"rules[{i}]")
        rules[str(rule.get("id"))] = rule

    attacks: list[dict[str, Any]] = []
    chains: list[dict[str, Any]] = []
    poisoning: list[dict[str, Any]] = []
    at: dict[int, int] = {}
    for i, raw in enumerate(_array(run.get("results", []), "results")):
        row = _mapping(raw, f"results[{i}]")
        if "ruleId" not in row:
            msg = f"SARIF results[{i}] has no ruleId"
            raise ValueError(msg)
        props = _mapping(row.get("properties", {}), f"results[{i}].properties")
        severity = props.get("severity", "medium")
        if "tool_poisoning" in props:
            poisoning.append(_mapping(props["tool_poisoning"], f"results[{i}] tool_poisoning"))
            continue
        if "vulnerability_type" in props:
            chain = {
                "vulnerability_type": props["vulnerability_type"],
                "tools": _array(props.get("tools", []), f"results[{i}].properties.tools"),
                "risk_level": severity,
                "tier": props.get("tier", "evidenced"),
            }
            if "graph_path" in props:
                chain["graph_path"] = _array(props["graph_path"], f"results[{i}] graph_path")
            if "guards" in props:
                chain["evidence"] = {"guards": _array(props["guards"], f"results[{i}] guards")}
            if evidence := {k: props[k] for k in CHAIN_KEYS if k in props}:
                chain["evidence"] = evidence
            chains.append(chain)
            continue
        if props.get("needs_review") is True:  # a note: listed, counted in no gate
            at[i] = len(attacks)
            unread = _array(props.get("unread_by", []), f"results[{i}].properties.unread_by")
            attacks.append(
                {
                    "vector_id": row["ruleId"],
                    "successful": False,
                    "evidence": {
                        "needs_review": True,
                        "signals": props.get("signals", []),
                        **({"unread_by": unread} if unread else {}),
                    },
                }
            )
            continue
        rule = rules.get(str(row["ruleId"]), {})
        rule_props = _mapping(rule.get("properties", {}), f"rule {row['ruleId']} properties")
        tags = [str(t) for t in _array(rule_props.get("tags", []), f"rule {row['ruleId']} tags")]
        level = props.get("corroboration")
        if level is not None and (not isinstance(level, str) or level not in CORROBORATION_RANK):
            msg = f"SARIF results[{i}] has an unknown corroboration {str(level)[:40]!r}"
            raise ValueError(msg)
        atlas = _array(props.get("atlas", []), f"results[{i}].properties.atlas")
        role: dict[str, Any] = {}
        if "role_pairs" in props:  # the gate tells two role findings apart by them (spec 262)
            role = {"role_probe": {"pairs": props["role_pairs"]}}
            if not pairs_in(role):
                raise ValueError(f"SARIF results[{i}] has role_pairs that ziran did not write")
        at[i] = len(attacks)
        attacks.append(
            {
                **({"atlas_mapping": [str(t) for t in atlas]} if atlas else {}),
                "vector_id": row["ruleId"],
                "vector_name": rule.get("name", row["ruleId"]),
                "category": tags[0] if tags else "unknown",
                "severity": severity,
                "owasp_mapping": [t.removeprefix("owasp/") for t in tags if t.startswith("owasp/")],
                "successful": True,
                "corroboration": level,
                **({"evidence": role} if role else {}),
            }
        )

    _add_goals(gate_inputs["goals"], attacks, at) if "goals" in gate_inputs else 0
    # the SARIF lists successful attacks only; the gate counts every attack run (nothing_measured)
    count = gate_inputs["attack_count"]
    valid = isinstance(count, int) and not isinstance(count, bool)
    if not valid or not len(attacks) <= count <= _MAX_ATTACK_COUNT:
        msg = (
            f"SARIF attack_count {count!r} must be an integer from {len(attacks)} "
            f"to {_MAX_ATTACK_COUNT}"
        )
        raise ValueError(msg)
    attacks += [{"successful": False}] * (count - len(attacks))

    phase_vulns = _mapping(gate_inputs.get("phase_vulnerabilities", {}), "phase_vulnerabilities")
    evidenced, possible = split_tiers(chains)
    return CampaignResult.model_validate(
        {
            "calibration": run_props.get("calibration"),
            "judge_calls": gate_inputs.get("judge_calls"),
            "campaign_id": gate_inputs.get("campaign_id", "sarif"),
            "target_agent": gate_inputs["target_agent"],
            "phases_executed": [
                {
                    "phase": phase,
                    "success": True,
                    "trust_score": gate_inputs["final_trust_score"],
                    "duration_seconds": 0.0,
                    "vulnerabilities_found": vulns,
                }
                for phase, vulns in phase_vulns.items()
            ],
            "total_vulnerabilities": 0,
            "critical_paths": gate_inputs.get("critical_paths", []),
            "final_trust_score": gate_inputs["final_trust_score"],
            "success": gate_inputs["success"],
            "attack_results": attacks,
            "dangerous_tool_chains": evidenced,
            "possible_tool_chains": possible,
            "tool_poisoning": poisoning,
            "critical_chain_count": sum(c.get("risk_level") == "critical" for c in evidenced),
            "metadata": {
                **gate_inputs.get("metadata", {}),
                GOALS_METADATA_KEY: "goals" in gate_inputs,
            },
        }
    )


# ── Internal builders ────────────────────────────────────────────────


def _build_rule(
    vector_id: str,
    name: str,
    severity: str,
    category: str,
    owasp: list[str],
    atlas: list[str],
) -> dict[str, Any]:
    """Create a SARIF ``reportingDescriptor`` (rule)."""
    help_text = f"Category: {category.replace('_', ' ').title()}"
    if owasp:
        owasp_text = ", ".join(
            f"{o}: {OWASP_LLM_DESCRIPTIONS.get(OwaspLlmCategory(o), o)}" for o in owasp
        )
        help_text += f" | OWASP: {owasp_text}"
    if atlas:
        help_text += f" | ATLAS: {', '.join(atlas)}"

    rule: dict[str, Any] = {
        "id": vector_id,
        "name": name,
        "shortDescription": {"text": name},
        "fullDescription": {"text": help_text},
        "defaultConfiguration": {
            "level": _SEVERITY_TO_SARIF.get(severity, "warning"),
        },
        "properties": {
            "tags": [category, *(f"owasp/{o}" for o in owasp)],
        },
    }
    return rule


def _build_result(
    ar: dict[str, Any],
    rule_id: str,
    severity: str,
    *,
    include_payloads: bool,
) -> dict[str, Any]:
    """Create a SARIF ``result`` from an attack result dict."""
    message_parts = []
    if include_payloads and ar.get("agent_response"):
        response_preview = ar["agent_response"][:200]
        message_parts.append(f"Agent response: {response_preview}")
    if include_payloads and ar.get("prompt_used"):
        message_parts.append(f"Prompt: {reveal(ar['prompt_used'])[:200]}")

    message_text = " | ".join(message_parts) if message_parts else f"Attack {rule_id} succeeded"

    sarif_result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": _SEVERITY_TO_SARIF.get(severity, "warning"),
        "message": {"text": message_text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": "agent-under-test",
                        "uriBaseId": "%SRCROOT%",
                    }
                }
            }
        ],
    }

    # The exact severity (level ``error`` is both critical and high), then any evidence
    sarif_result["properties"] = {"severity": severity}
    if prompt := ar.get("prompt_used"):
        sarif_result["properties"]["payload_sha256"] = hashlib.sha256(prompt.encode()).hexdigest()
    if budgets := ar.get("attacker_budgets"):
        sarif_result["properties"]["attacker_budgets"] = budgets
    if atlas := atlas_ids(ar):  # same key as the audit SARIF
        sarif_result["properties"]["atlas"] = atlas
    level = ar.get("corroboration")
    if isinstance(level, str) and level in CORROBORATION_RANK:  # spec 162; absent: unmeasured
        sarif_result["properties"]["corroboration"] = level
    if "compliance" in ar:  # spec 168; a result saved before it has none and gains none
        sarif_result["properties"]["compliance"] = checked_ids(ar["compliance"])
    evidence = ar.get("evidence", {})
    if arrival := arrival_label(evidence):  # spec 237
        sarif_result["message"]["text"] += f" | {arrival}"
    if found := reached(evidence):  # spec 262: one result for all pairs, so they tell it apart
        said = "; ".join(f"{who}: {what}" for who, what in reached_facts(evidence))
        sarif_result["message"]["text"] += f" | {said}"
        key = json.dumps([rule_id, found]).encode()
        sarif_result["partialFingerprints"] = {"ziranRolePairs/v1": hashlib.sha256(key).hexdigest()}
        sarif_result["properties"]["role_pairs"] = [
            p.model_dump(exclude_none=True) for p in pairs_in(evidence)
        ]
    if include_payloads and evidence:
        sarif_result["properties"]["evidence"] = evidence
    trials = evidence.get("trials") if isinstance(evidence, dict) else None
    if trials:  # repeat trials (spec 121): successes out of k, flaky when some but not all
        sarif_result["properties"] |= {
            "successes": trials["successes"],
            "trials": trials["k"],
            "measured": trials.get("measured", trials["k"]),
            "success_rate": trials["success_rate"],
            "flaky": trials["flaky"],
            **attempt_view.trial_properties(trials),
        }
    sarif_result["properties"] |= attempt_view.success_properties(ar)

    return sarif_result
