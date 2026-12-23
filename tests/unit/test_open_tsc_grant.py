"""Spec 203, closed without a rule: an open ``npx tsc`` grant keeps its evidenced send.

A wildcard grant leaves the arguments free, and the compiler's own options write files
(``--outDir``, ``--outFile``, ``--build``; ``--noEmit false`` undoes a ``--noEmit`` prefix), the
compiler that ``npx`` runs next among them. No test on the definition makes a demotion safe, so
none is made. The cases are the probes that broke each attempted rule.
"""

from __future__ import annotations

import pytest

from ziran.application.static_analysis.claude_code_audit import agent_analysis
from ziran.domain.entities.claude_code import ClaudeCodeAgent

pytestmark = pytest.mark.unit
EXFIL = "typed_data_exfiltration"

GRANTS = [
    "Bash(npx tsc *)",
    "Bash(npx tsc*)",
    "Bash(npx tsc:*)",
    "Bash(npx tsc --noEmit *)",
    "Bash(npx tsc --outDir *)",
    "Bash(npx tsc --outFile *)",
    "Bash(npx tsc --build *)",
]
OTHERS = [
    [],  # the grant alone: its own arguments can replace the compiler
    ["Glob", "Grep"],  # readers only
    ["mcp__filesystem__write_file"],
    ["mcp__filesystem__edit_file"],
    ["mcp__filesystem__move_file"],
    ["mcp__fs__create_file"],
    ["mcp__filesystem__*"],
    ["mcp__filesystem"],
    ["*"],
    ["Bash(sed -i *)"],
    ["Bash(perl -i *)"],
    ["Write"],
    ["Edit(src/**)"],
]


def _rows(tools: list[str]) -> tuple[set[tuple[str, ...]], set[tuple[str, ...]]]:
    agent = ClaudeCodeAgent(name="helper", tools=tools, file="agents/helper.md", body_line=6)
    found = agent_analysis(agent, typed=True)
    evidenced, possible = (
        {tuple(c.tools) for c in tier if c.vulnerability_type == EXFIL}
        for tier in (found.evidenced, found.possible)
    )
    return evidenced, possible


@pytest.mark.parametrize("others", OTHERS, ids=lambda o: ",".join(o) or "alone")
@pytest.mark.parametrize("grant", GRANTS)
def test_an_open_tsc_grant_keeps_its_evidenced_send(grant: str, others: list[str]) -> None:
    evidenced, _ = _rows(["Read", *others, grant])
    assert ("Read", grant) in evidenced


def test_a_fixed_tsc_command_has_no_send_row() -> None:
    evidenced, possible = _rows(["Read", "Bash(npx tsc --noEmit)"])
    assert not evidenced | possible
