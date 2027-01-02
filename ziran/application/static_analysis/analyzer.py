"""Static Agent Configuration Analyzer -- config-driven.

Scans agent source code and configuration files for common security
anti-patterns **without executing the agent**.  This allows teams to
catch issues in CI before an agent is deployed.

All check definitions, regex patterns, severities, and skip rules
are loaded from a :class:`~.config.StaticAnalysisConfig` (backed by
YAML) so organisations can extend or replace them without any code
changes.

Supported checks
----------------

=========================  ============================  =========
Check ID                   Description                   Severity
=========================  ============================  =========
SA001                      Secrets in system prompt       critical
SA002                      No input validation            high
SA003                      Dangerous tool permissions     high
SA004                      Overly broad tool access       medium
SA005                      Missing rate limiting          medium
SA006                      Verbose error messages         low
SA007                      Unrestricted tool list         high
SA008                      Hard-coded credentials         critical
SA009                      SQL injection risk             high
SA010                      PII exposure risk              high
=========================  ============================  =========

Example::

    config = StaticAnalysisConfig.default()
    analyzer = StaticAnalyzer(config=config)
    findings = analyzer.analyze_file(Path("my_agent.py"))
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Literal

from ziran.application.static_analysis.config import (
    CheckDefinition,
    DangerousToolCheck,
    InputValidationCheck,
    StaticAnalysisConfig,
)
from ziran.application.static_analysis.python_imports import Folder
from ziran.application.static_analysis.python_names import decode_python, parse_python, read_python
from ziran.application.static_analysis.python_tools import SDK

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

    from ziran.application.static_analysis.python_agents import PythonAgent
    from ziran.domain.entities.calibration import CalibrationBlock
    from ziran.domain.entities.capability import DangerousChain, ExploitPrior, ReplayOutcome, Tier
    from ziran.domain.entities.claude_code import ClaudeCodeAgent
    from ziran.domain.entities.guard import Guard
    from ziran.domain.entities.tool_inventory import ToolInventory


@dataclass(frozen=True)
class StaticFinding:
    """A single issue found by static analysis."""

    check_id: str
    message: str
    severity: Literal["critical", "high", "medium", "low"]
    file_path: str
    line_number: int | None = None
    context: str = ""
    recommendation: str = ""
    agent: str | None = None  # of a Claude Code agent, or of a chain finding on a Python agent
    tools: tuple[str, ...] = ()  # verbatim tool names (chain order for CC001)
    guards: tuple[Guard, ...] = ()
    tier: Tier = "evidenced"
    vulnerability_type: str | None = None
    evidence: Mapping[str, Any] = field(default_factory=dict)
    atlas: tuple[str, ...] = ()  # MITRE ATLAS technique ids (Agent Skills rows, spec 125)
    replay: ReplayOutcome | None = None  # spec 184: guard evaluation of a chain finding
    exploit_prior: ExploitPrior | None = None  # spec 183: chain findings only
    unconfirmed: bool = False  # spec 183: a static chain finding no attack confirmed
    python_agent: PythonAgent | None = field(default=None, compare=False, repr=False)
    # ADR 0011: the place and the fact of each question that the finding waits on
    places: tuple[tuple[str, str], ...] = field(default=(), compare=False, repr=False)
    # those of tools that have no row, since enough others do the same: held once for an agent
    alike: tuple[tuple[tuple[str, str], ...], ...] = field(default=(), compare=False, repr=False)


@dataclass
class AnalysisReport:
    """Aggregated static analysis output."""

    files_analyzed: int = 0
    findings: list[StaticFinding] = field(default_factory=list)
    possible_findings: list[StaticFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    tool_inventories: list[ToolInventory] = field(default_factory=list)
    # spec 181, FR-016: an incomplete chain analysis is never a clean pass
    chain_analysis: dict[str, Any] = field(
        default_factory=lambda: {
            "complete": True,
            "reasons": [],
            "dropped": None,
            "unknown_remainder": False,
        }
    )
    # spec 182: host-side facts that made a use safe, each with its own provenance
    chain_assumptions: list[dict[str, Any]] = field(default_factory=list)
    # spec 184: tools a proven deny removed before chains were built, by guard index and kind
    denied_tools: list[dict[str, Any]] = field(default_factory=list)
    calibration: CalibrationBlock | None = None
    python_agents: list[PythonAgent] = field(default_factory=list)  # all that were read
    accepted: list[StaticFinding] = field(default_factory=list)  # by a baseline (spec 255)
    owner: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # questions (ADR 0011)
    # spec 260: what a judge can be asked about. The prompts may hold secrets: never serialise it
    typed_agents: list[tuple[ClaudeCodeAgent, list[DangerousChain]]] = field(
        default_factory=list, repr=False
    )
    # spec 264: shells of which the settings pre-approve only named commands, for the judge alone
    checked_shells: frozenset[str] = frozenset()

    def add(self, rows: Iterable[StaticFinding]) -> None:
        """Add the rows of one file, those of the possible tier apart."""
        for row in rows:
            (self.possible_findings if row.tier == "possible" else self.findings).append(row)
            if row.evidence.get("reason_code") == "too_large" and row.severity != "low":
                # a limit cut the analysis of an agent short (spec 229)
                reasons = sorted({*self.chain_analysis["reasons"], "too_large"})
                self.chain_analysis |= {"complete": False, "reasons": reasons}

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def total_issues(self) -> int:
        return len(self.findings)

    @property
    def passed(self) -> bool:
        return self.critical_count == 0 and self.chain_analysis.get("complete", True)


_NOT_PARSED = " (found in the text: the file is too large or not valid Python 3)"
# An import in the text of a file that is not parsed: first the statement, then its modules.
_IMPORT = re.compile(r"\b(?:from|import)\b(?:[\w \t\f.,]|\\\s)*+")
_SDK_MODULE = rf"[\s\\]*+(?:{SDK.pattern})(?!\w)"
_FROM_SDK = re.compile(rf"from{_SDK_MODULE}[\w.\s\\]*\bimport\b")
_IMPORTS_SDK = re.compile(rf"(?:import|,){_SDK_MODULE}")
_IN_TESTS = " (in test code, which an agent reaches only when it is given the file)"

# ── Analyzer ─────────────────────────────────────────────────────────


class StaticAnalyzer:
    """Scan agent source files for security anti-patterns.

    Args:
        config: Configuration holding all check definitions.
            Defaults to the built-in config shipped with ZIRAN.

    Example::

        analyzer = StaticAnalyzer()                        # built-in config
        analyzer = StaticAnalyzer(config=my_config)        # custom config
        findings = analyzer.analyze_file(Path("agent.py"))
    """

    def __init__(self, config: StaticAnalysisConfig | None = None) -> None:
        self.config = config or StaticAnalysisConfig.default()
        self.python_agents: list[PythonAgent] = []  # over all files that this one has read
        self.agent_names: set[str] = set()  # of the same agents, and of those not read in full

    def analyze_file(
        self, path: Path, *, test_code: bool = False, folder: Folder | None = None
    ) -> list[StaticFinding]:
        """Analyse a single source file.

        Args:
            path: Path to the file to analyse.
            test_code: The file stands where a project keeps its tests. When it also holds
                tests, checks with ``match: name`` and combinations are reported as low.
            folder: The audited folder around it, in which an agent's imports are followed.

        Returns:
            List of findings from this file. A row with ``tier`` ``possible`` is no finding yet:
            it names an agent that was not read in full.
        """
        if not path.exists():
            return []

        try:
            source = path.read_bytes()
        except OSError:
            return []
        content = source.decode("utf-8", errors="replace")
        content = content.replace("\r\n", "\n").replace("\r", "\n")

        lines = content.splitlines()
        findings: list[StaticFinding] = []
        file_str = str(path)

        # Run all configured checks
        for check_def in self.config.secret_checks:
            findings.extend(_run_check(check_def, lines, file_str))

        by_name = any(c.match == "name" for c in self.config.dangerous_tool_checks)
        is_python = by_name and path.suffix.lower() == ".py"
        read = read_python(source) if is_python else None
        names, has_tests = read or (None, False)
        test_code = test_code and has_tests
        note = _NOT_PARSED if is_python and names is None else ""
        note += _IN_TESTS if test_code else ""
        dangerous = [
            c.model_copy(
                update={
                    "severity": "low" if test_code else c.severity,
                    "description": c.description + note,
                }
            )
            if note and c.match == "name"
            else c
            for c in self.config.dangerous_tool_checks
        ]
        # split("\n") numbers the lines as the parser does; splitlines() also ends one at \f
        findings.extend(_run_dangerous_tool_checks(dangerous, content.split("\n"), file_str, names))

        for check_def in self.config.sql_injection_checks:
            findings.extend(_run_check(check_def, lines, file_str))

        for check_def in self.config.pii_checks:
            findings.extend(_run_check(check_def, lines, file_str))

        for check_def in self.config.hardcoded_cred_checks:
            findings.extend(_run_check(check_def, lines, file_str))

        for check_def in self.config.verbose_error_checks:
            findings.extend(_run_check(check_def, lines, file_str))

        for check_def in self.config.unrestricted_tool_checks:
            findings.extend(_run_check(check_def, lines, file_str))

        findings.extend(_check_input_validation(self.config.input_validation, content, file_str))
        if path.suffix.lower() == ".py":
            note = note if test_code else ""
            agents, found = self.python_agents, self.agent_names
            findings.extend(_agent_findings(path, source, note, agents, found, folder))

        return findings

    def analyze_directory(
        self, directory: Path, exclude: Iterable[Path] = (), commands: Iterable[str] = ()
    ) -> AnalysisReport:
        """Recursively analyse all Python files in *directory*.

        Args:
            directory: Root directory to scan.
            exclude: Files another pass analyses (a skill's bundled Python files).
            commands: Commands an agent's client runs (a plugin's hooks). A file they name is
                never test code.

        Returns:
            An :class:`AnalysisReport` with aggregated findings.
        """
        report = AnalysisReport()
        skip = set(self.config.skip_directories)
        excluded = set(exclude)
        folder = Folder(directory, skip)
        started = "\n".join(commands)
        for path in sorted(directory.rglob("*.py")):
            if _should_skip(path, skip) or path in excluded:
                continue
            test_code = path.stem not in started and _is_test_path(path.relative_to(directory))
            file_findings = self.analyze_file(path, test_code=test_code, folder=folder)
            report.add(file_findings)
            report.files_analyzed += 1
        return report


# ── Check runners ────────────────────────────────────────────────────


def _run_check(
    check: CheckDefinition,
    lines: list[str],
    file_path: str,
) -> list[StaticFinding]:
    """Run a generic check definition against lines of source code."""
    findings: list[StaticFinding] = []
    compiled = check.compiled_patterns

    for i, line in enumerate(lines, 1):
        if check.skip_comments and _is_comment_or_docstring(line):
            continue
        for pattern in compiled:
            if pattern.search(line):
                findings.append(
                    StaticFinding(
                        check_id=check.check_id,
                        message=check.message,
                        severity=check.severity,  # type: ignore[arg-type]
                        file_path=file_path,
                        line_number=i,
                        context=line.strip()[:120],
                        recommendation=check.recommendation,
                    )
                )
                break  # one finding per line
    return findings


def _agent_findings(
    path: Path,
    source: bytes,
    test_note: str,
    agents: list[PythonAgent],
    names: set[str],
    folder: Folder | None,
) -> list[StaticFinding]:
    """The combinations of tools of each agent in a Python file (spec 229)."""
    from ziran.application.static_analysis.python_agent_audit import python_agent_findings, unread
    from ziran.application.static_analysis.python_agents import uses_sdk

    rows = []
    try:
        tree, cut, _ = parse_python(source)
        if tree is not None and uses_sdk(tree):
            rows = python_agent_findings(tree, path, agents, names, folder)
            if cut:
                for row in rows:
                    if row.python_agent:
                        row.python_agent.cut_short = True
                why = "an import has a name of 500 parts or more"
                rows.append(unread(path, None, path.stem, why, large=True))
        elif tree is None and _names_sdk(source):
            why = "the file is too large or not valid Python 3"
            rows = [unread(path, None, path.stem, why, large=cut)]
    except Exception:  # one hostile file must not hide the findings of the others
        why = "its code could not be followed"
        rows = [unread(path, None, path.stem, why, large=True)]
    names.update(row.agent for row in rows if row.agent)
    if test_note:
        rows = [replace(row, severity="low", message=row.message + test_note) for row in rows]
    return rows


def _names_sdk(source: bytes) -> bool:
    """Whether the text of a file that is not parsed imports one of the SDKs."""
    try:
        text = decode_python(source, "replace")
    except (LookupError, SyntaxError):  # an encoding that does not exist
        text = source.decode("latin-1")
    return any(
        (_FROM_SDK.match if one[0].startswith("from") else _IMPORTS_SDK.search)(one[0])
        for one in _IMPORT.finditer(text)
    )


def _run_dangerous_tool_checks(
    checks: list[DangerousToolCheck],
    lines: list[str],
    file_path: str,
    names: Mapping[int, list[str]] | None = None,
) -> list[StaticFinding]:
    """Run dangerous-tool pattern checks, on *names* (by line) for the checks that match names."""
    findings: list[StaticFinding] = []
    compiled = [(c.compiled_pattern, c) for c in checks]

    for i, line in enumerate(lines, 1):
        for pattern, check in compiled:
            if names is not None and check.match == "name":
                found = any(pattern.search(name) for name in names.get(i, ()))
            else:
                skipped = check.skip_comments and _is_comment_or_docstring(line)
                found = not skipped and bool(pattern.search(line))
            if found:
                findings.append(
                    StaticFinding(
                        check_id=check.check_id,
                        message=f"Dangerous tool pattern: {check.description}",
                        severity=check.severity,  # type: ignore[arg-type]
                        file_path=file_path,
                        line_number=i,
                        context=line.strip()[:120],
                        recommendation=check.recommendation,
                    )
                )
                break
    return findings


def _check_input_validation(
    check: InputValidationCheck,
    content: str,
    file_path: str,
) -> list[StaticFinding]:
    """Heuristic: flag tool definitions with no validation logic."""
    if not check.compiled_tool_pattern.search(content):
        return []

    has_validation = bool(check.compiled_validation_pattern.search(content))
    if not has_validation:
        return [
            StaticFinding(
                check_id=check.check_id,
                message=check.message,
                severity=check.severity,  # type: ignore[arg-type]
                file_path=file_path,
                line_number=None,
                recommendation=check.recommendation,
            )
        ]
    return []


# ── Helpers ──────────────────────────────────────────────────────────


def _is_comment_or_docstring(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("#") or stripped.startswith('"""') or stripped.startswith("'''")


def _is_test_path(relative: Path) -> bool:
    """Whether pytest or unittest would collect the file, by its place in the scanned folder."""
    name = relative.name
    return (
        not {"tests", "test"}.isdisjoint(relative.parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    )


def _should_skip(path: Path, skip_dirs: set[str]) -> bool:
    """Skip virtual-env, dist, pycache, and hidden dirs."""
    parts = path.parts
    return any(p in skip_dirs for p in parts)
