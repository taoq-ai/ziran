"""The Python agents of an audit baseline (spec 255).

An agent is known by its file, relative to the scanned folder, and its name; agents of one name in a
file by their order. Its combinations stay accepted until it gains something. Then a row says what,
as severe as the agent's worst combination: an agent without one fails no audit.
"""

from __future__ import annotations

import dataclasses
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.chain_evidence import safe_id
from ziran.application.knowledge_graph.trifecta import VULNERABILITY_TYPE as TRIFECTA
from ziran.application.static_analysis.analyzer import AnalysisReport, StaticFinding
from ziran.application.static_analysis.claude_code_baseline import (
    BaselineChain,
    BaselineNarrowing,
    PythonBaselineAgent,
)
from ziran.domain.text import bounded_tool_name, printable

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.application.static_analysis.python_agents import PythonAgent
    from ziran.application.static_analysis.python_tools import PythonTool

_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_LINE = re.compile(
    r" at line \d+"
)  # in a gap and in the name of a lambda; moves with the code above
# the tools of an agent have gaps of this form too, after their name
_SIDES = re.compile(r"(?:'[^']*'|the list) has more than one value")
_REC = "Take it back, or review it and re-record the baseline with --write-baseline."
_NOT_HELD = (
    "The baseline holds no Python agents, so their combinations count in full. To accept them, "
    "review them and record the baseline again with --write-baseline."
)
_Recorded = dict[str, list[PythonBaselineAgent]]


def _name(text: str) -> str:
    """*text* for the file; masked before it is cut, since a cut name ends in its hash."""
    return printable(bounded_tool_name(mask(_LINE.sub("", text))))


def _place(file: str, root: Path) -> str:
    path, folder = Path(file), root if root.is_dir() else root.parent
    return _name(path.relative_to(folder).as_posix() if path.is_relative_to(folder) else path.name)


def _gaps(one: PythonAgent | PythonTool) -> list[str]:
    """What was not read, once for each expression, wherever the lines break."""
    return [gap for gap, nodes in one.unread.items() for _ in nodes] + [
        gap for gap in dict.fromkeys(one.gaps) if gap not in one.unread
    ]


def _key(chain: BaselineChain) -> tuple[str, tuple[str, ...]]:
    """An agent has one trifecta row, and the order of its tools picks the ones it names."""
    kind = chain.vulnerability_type
    return kind, () if kind == TRIFECTA else tuple(chain.tools)


def _read(
    report: AnalysisReport, root: Path
) -> Iterator[tuple[str, PythonBaselineAgent, PythonAgent, list[StaticFinding]]]:
    """Each agent of *report*: its file, what a baseline holds of it, itself, its combinations."""
    rows = defaultdict(list)
    for f in report.findings:
        if f.python_agent is not None:
            rows[id(f.python_agent)].append(f)
    for agent in report.python_agents:
        tools: dict[str, list[str]] = defaultdict(list)
        gaps = _gaps(agent)
        for tool in agent.tools:
            tools[_name(tool.name)] += tool.effects
            gaps += [f"{tool.name}: {gap}" for gap in _gaps(tool)]
        named = {safe_id(t.name): _name(t.name) for t in agent.tools}
        chains = [
            BaselineChain(
                tools=[named.get(t, t) for t in f.tools],
                vulnerability_type=f.vulnerability_type or "",
                severity=f.severity,
            )
            for f in rows[id(agent)]
        ]
        entry = PythonBaselineAgent(
            name=_name(agent.name),
            tools={name: sorted(tools[name]) for name in sorted(tools)},
            gaps=sorted(_name(gap) for gap in gaps),
            chains=chains,
        )
        yield _place(agent.file, root), entry, agent, rows[id(agent)]


def record_python_agents(report: AnalysisReport, root: Path) -> _Recorded | None:
    """What a baseline holds of the Python agents of *report*; None when it has none."""
    recorded: _Recorded = defaultdict(list)
    for place, entry, _, _ in _read(report, root):
        entry.chains.sort(key=lambda c: (c.tools, c.vulnerability_type))
        recorded[place].append(entry)
    return dict(recorded) or None


def _effects(agent: PythonBaselineAgent) -> Counter[tuple[str, str]]:
    return Counter((tool, effect) for tool, effects in agent.tools.items() for effect in effects)


def _gains(old: PythonBaselineAgent, new: PythonBaselineAgent) -> Iterator[tuple[str, str, str]]:
    """The rule, the tool and the text of each thing that *new* has and *old* has not."""
    gained: dict[str, list[str]] = defaultdict(list)
    for tool, effect in _effects(new) - _effects(old):
        gained[tool].append(effect)
    for tool, effects in gained.items():
        what = ", ".join(effects)
        if tool not in old.tools:
            yield "BL001", tool, f" gains tool '{tool}' ({what}) not in the baseline"
        else:
            yield "BL005", tool, f": tool '{tool}' gains the effect {what}, not in the baseline"
    fewer = {*map(_key, old.chains)} - {*map(_key, new.chains)}
    for gap in Counter(new.gaps) - Counter(old.gaps):
        if fewer and _SIDES.fullmatch(gap):
            continue  # a combination that a newer ZIRAN knows to stand on two sides
        yield "BL006", "", f" has a part that was not read and is not in the baseline: {gap}"


def _losses(
    old: PythonBaselineAgent, new: PythonBaselineAgent, label: str
) -> Iterator[BaselineNarrowing]:
    for tool in sorted(old.tools.keys() - new.tools.keys()):
        yield BaselineNarrowing(agent=label, change="tool_removed", tools=[tool])
    for tool in sorted({t for t, _ in _effects(old) - _effects(new) if t in new.tools}):
        yield BaselineNarrowing(agent=label, change="effect_removed", tools=[tool])
    if Counter(old.gaps) - Counter(new.gaps):
        yield BaselineNarrowing(agent=label, change="gap_removed")
    current = set(map(_key, new.chains))
    for chain in old.chains:
        if _key(chain) not in current:
            yield BaselineNarrowing(agent=label, change="chain_removed", tools=chain.tools)


def apply_python_baseline(
    report: AnalysisReport, root: Path, recorded: _Recorded | None
) -> list[BaselineNarrowing]:
    """Move the accepted rows of *report* to ``accepted``, add what an agent gained."""
    if recorded is None:
        if any(f.python_agent is not None for f in report.findings):
            report.warnings.append(_NOT_HELD)
        return []
    left = {place: list(agents) for place, agents in recorded.items()}
    kept: dict[int, StaticFinding | None] = {}  # by the id of a row; None when it is accepted
    gained: list[StaticFinding] = []
    narrowed: list[BaselineNarrowing] = []
    for place, new, agent, rows in _read(report, root):
        known = left.get(place, [])
        old = next((a for a in known if a.name == new.name), None)
        if old is None:
            why = "the agent is not in the baseline"
            accepted = {}
        else:
            known[:] = [a for a in known if a is not old]
            why = "not in the baseline"
            accepted = {_key(c): _RANK.get(c.severity, -1) for c in old.chains}
            narrowed += _losses(old, new, f"{place}: {new.name}")
        for row, chain in zip(rows, new.chains, strict=True):
            is_accepted = accepted.get(_key(chain), -1) >= _RANK[row.severity]
            kept[id(row)] = (
                None if is_accepted else dataclasses.replace(row, message=f"{row.message} ({why})")
            )
        if old is None or not rows:
            continue
        worst = max(rows, key=lambda r: _RANK[r.severity])
        gained += [
            StaticFinding(
                check_id=rule,
                message=f"Agent '{new.name}'{text}",
                severity=worst.severity,
                file_path=agent.file,
                line_number=agent.line,
                recommendation=_REC,
                agent=worst.agent,
                tools=(tool,) if tool else (),
                atlas=worst.atlas,
            )
            for rule, tool, text in _gains(old, new)
        ]
    # an agent of a file that could not be read is not gone, and a possible row names the file
    unread = {
        _place(f.file_path, root)
        for f in report.possible_findings
        if f.python_agent is None and f.evidence.get("completeness") == "partial"
    }
    narrowed += [
        BaselineNarrowing(agent=f"{place}: {a.name}", change="agent_removed")
        for place, agents in left.items()
        if place not in unread
        for a in agents
    ]
    report.accepted = [f for f in report.findings if kept.get(id(f), f) is None]
    report.findings = [
        now for f in report.findings if (now := kept.get(id(f), f)) is not None
    ] + gained
    return narrowed
