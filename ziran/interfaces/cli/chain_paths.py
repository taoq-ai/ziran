"""Plain-text lines for a flow finding's labelled path and the assumption ledger (spec 182).

Shared by the terminal, Markdown and HTML reports; escaping is left to each renderer. Names
pass through ``safe_id``; hosts are already references (``host#<i>``) in the evidence.
"""

from __future__ import annotations

from typing import Any

from ziran.application.knowledge_graph.chain_evidence import safe_id


def _audience(audience: dict[str, Any], *, readers: bool = False) -> str:
    if audience.get("scope") == "anyone":
        return "public" if readers else "anyone"
    if audience.get("scope") == "unknown":
        return "unknown"
    return ", ".join(sorted(audience.get("principals") or ())) or "nobody"


def _label(label: dict[str, Any]) -> str:
    def doubt(dimension: str) -> str:
        return "?" if label.get(f"{dimension}_strength") == "possible" else ""

    readers = _audience(label.get("readers") or {}, readers=True)
    return f"{label['integrity']}{doubt('integrity')}, readers {readers}{doubt('readers')}"


def labelled_path(chain: dict[str, Any]) -> str:
    """``tools (type): hop [label] → hop [label] → to <audience> (<kind>)``; "" for a finding
    without version 2 flow evidence."""
    ev = chain.get("evidence") or {}
    if ev.get("flow_version") != 2:
        return ""
    hops = []
    for hop in ev.get("flow", ()):
        name = safe_id(str(hop.get("node") or hop.get("key", "")))
        port = f" {safe_id(str(hop['port']))}" if hop.get("port") else ""
        label = f" [{_label(hop['label'])}]" if hop.get("label") else ""
        hops.append(name + port + label)
    if dest := ev.get("destination"):
        audience = dest["audience"] if isinstance(dest.get("audience"), dict) else {}
        hops.append(f"to {_audience(audience)} ({dest.get('kind', '')})")
    tools = " → ".join(safe_id(t) for t in chain.get("tools", ()))
    policy = ev.get("policy") or chain.get("vulnerability_type", "")
    return f"{tools} ({policy}): " + " → ".join(hops)


def flow_path_lines(chains: list[dict[str, Any]], *, limit: int = 10) -> list[str]:
    """The labelled paths of the flow findings, at most *limit*, then how many were left out."""
    lines = [line for c in chains if (line := labelled_path(c))]
    return lines[:limit] + ([f"{len(lines) - limit} omitted"] if len(lines) > limit else [])


def assumption_lines(assumptions: list[dict[str, Any]]) -> list[str]:
    """Each host-side fact that made a flow safe, its provenance and the uses it covers."""
    lines = []
    for a in assumptions:
        where = a.get("file") or "unknown file"
        if a.get("line"):
            where += f":{a['line']}"
        port = f" {a['port']}" if a.get("port") else ""
        lines.append(f"{a['kind']}: {a['tool']}{port} ({where}), covers {a['uses_covered']} use(s)")
    return lines
