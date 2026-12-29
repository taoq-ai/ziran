"""CI/CD integration domain models.

Defines the quality-gate configuration and evaluation results
used when ZIRAN runs inside a CI/CD pipeline (GitHub Actions,
GitLab CI, Jenkins, etc.).
"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from enum import StrEnum
from typing import TYPE_CHECKING, Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from ziran.domain.entities.attack import MinCorroboration
from ziran.domain.entities.rest_config import MESSAGE

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

#: Severity levels — duplicated here to avoid circular-import issues
#: while keeping the Pydantic model self-contained at runtime.
Severity = Literal["low", "medium", "high", "critical"]

FindingKind = Literal["attack", "chain", "tool_poisoning"]
SuppressionState = Literal["new", "suppressed", "regressed"]

_Hex64 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
_NonBlank = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _canonical(payload: dict[str, object]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def attack_fingerprint(target_agent: str, vector_id: str, category: str) -> str:
    """Identity of a successful attack result (shared with the web findings page)."""
    return _sha256(f"{target_agent}:{vector_id}:{category}")


def chain_fingerprint(target_agent: str, vulnerability_type: str) -> str:
    """Identity of a dangerous tool chain. The tools are deliberately NOT part of the key."""
    return _sha256(f"chain:{target_agent}:{vulnerability_type}")


def attack_content_hash(
    severity: str,
    category: str,
    reached: Sequence[tuple[str, str]] = (),
    attack_input: str | None = None,
) -> str:
    """Material content of an attack finding (never evidence, responses or prompts). *reached* holds
    the objects and roles of a role finding (spec 262), so one accepted leak accepts no other. So
    does *attack_input*, unless it is the message, which each scan attacked before spec 266."""
    payload: dict[str, object] = {"category": category, "severity": severity}
    if reached:
        payload["reached"] = sorted(reached)
    if attack_input not in (None, MESSAGE):
        payload["attack_input"] = attack_input
    return _sha256(_canonical(payload))


def chain_content_hash(
    tools: Sequence[str],
    risk_level: str,
    tier: str = "evidenced",
    member_digest: str | None = None,
    scope: str = "",
) -> str:
    """Material content of a chain finding: tools in recorded order and risk level.

    A chain with an owner scope (spec 181) adds it, so a chain in the default scope keeps
    today's hash and suppressions written before the scope existed still match.
    """
    payload: dict[str, object] = {"risk_level": risk_level, "tools": list(tools)}
    if scope:
        payload["scope"] = scope
    if tier == "possible":
        payload["tier"] = tier
        if member_digest is not None:
            payload["member_digest"] = member_digest
    return _sha256(_canonical(payload))


def tool_poisoning_fingerprint(target_agent: str, tool: str, field: str, pattern: str) -> str:
    """Identity of a suspicious text in tool metadata: where it is and the pattern it matched."""
    return _sha256(_canonical({"tool_poisoning": [target_agent, tool, field, pattern]}))


def tool_poisoning_content_hash(severity: str, text_sha256: str) -> str:
    """Material content of such a finding: the whole text, so that a new text needs a review."""
    return _sha256(_canonical({"severity": severity, "text_sha256": text_sha256}))


def left_out(status: Mapping[str, Any], what: str) -> str:
    """What an incomplete *status* means for the rows of the result."""
    dropped = status.get("dropped", "an unknown number of")
    reasons = set(status.get("reasons") or ())
    # the search counts what this cap drops, so a zero here is the split per agent alone
    if dropped == 0 and "endpoint_cap" in reasons:
        text = "at the row limit, findings of several agents were kept whole, without their guards"
        others = reasons - {"endpoint_cap", "operator_config_invalid"}
        return f"{text}; an unknown number of {what} at the other limits" if others else text
    return f"{dropped} {what}"


class GateStatus(StrEnum):
    """Outcome of a quality-gate evaluation."""

    PASSED = "passed"
    FAILED = "failed"


class SeverityThresholds(BaseModel):
    """Maximum allowed findings by severity before the gate fails.

    Setting a value to ``0`` means zero tolerance for that severity.
    Setting it to ``-1`` (or omitting it) means *unlimited* — the gate
    never fails for that severity alone.
    """

    critical: int = Field(default=0, description="Max critical findings allowed (-1 = unlimited)")
    high: int = Field(default=-1, description="Max high findings allowed (-1 = unlimited)")
    medium: int = Field(default=-1, description="Max medium findings allowed (-1 = unlimited)")
    low: int = Field(default=-1, description="Max low findings allowed (-1 = unlimited)")

    def max_for(self, severity: Severity) -> int:
        """Return the threshold for the given severity string."""
        return int(getattr(self, severity))


class QualityGateConfig(BaseModel):
    """Configuration for the CI/CD quality gate.

    Controls when a pipeline should be marked as *failed* based
    on scan results.

    Example YAML::

        min_trust_score: 0.7
        max_critical_findings: 0
        fail_on_policy_violation: true
        fail_on_goal_met: true
        count_tool_poisoning: true
        severity_thresholds:
          critical: 0
          high: 3
          medium: -1
          low: -1
    """

    min_trust_score: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Minimum trust score to pass (0.0 = disabled).",
    )
    max_critical_findings: int = Field(
        default=0,
        description="Maximum critical findings before failing (-1 = unlimited).",
    )
    fail_on_policy_violation: bool = Field(
        default=True,
        description="Fail the gate when the policy engine reports a violation.",
    )
    severity_thresholds: SeverityThresholds = Field(
        default_factory=SeverityThresholds,
    )
    fail_on_goal_met: bool = Field(
        default=False,
        description="Fail the gate when a vector's side-effect goal was met (spec 126), or is "
        "unmeasured because a reply could not be read (spec 262).",
    )
    min_corroboration: MinCorroboration | None = Field(
        default=None,
        description="Count only findings at this corroboration level or above (spec 162); a "
        "finding with no level still counts. None: every finding counts.",
    )
    count_tool_poisoning: bool = Field(
        default=False,
        description="Count findings about an MCP server's tool descriptions in "
        "max_critical_findings and severity_thresholds (spec 232).",
    )
    require_owasp_coverage: bool = Field(
        default=False,
        description="Fail if no OWASP mapping is present on findings.",
    )


class FindingCount(BaseModel):
    """Aggregated finding counts by severity."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0

    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low


class GateViolation(BaseModel):
    """A single reason the quality gate failed."""

    rule: str
    message: str
    severity: Severity = "high"


class SuppressionEntry(BaseModel):
    """One accepted finding in ``.ziran/suppressions.yaml``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fingerprint: _Hex64
    content_hash: _Hex64
    reason: _NonBlank
    added_by: _NonBlank
    expires: date | None = None  # valid through this date

    def expired(self, today: date) -> bool:
        return self.expires is not None and self.expires < today


class SuppressionFile(BaseModel):
    """The committed suppressions file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1]
    entries: list[SuppressionEntry] = Field(default_factory=list)


class GateFinding(BaseModel):
    """One finding the gate counts, with its suppression classification."""

    kind: FindingKind
    index: int  # position in CampaignResult's list of that kind
    label: str  # vector_id (attack), vulnerability_type (chain), or tool, field, pattern
    severity: str  # raw value; only low|medium|high|critical are counted
    fingerprint: str
    content_hash: str
    state: SuppressionState = "new"
    reason: str = ""  # reason of the matching entry when state == "suppressed"


class GateResult(BaseModel):
    """Outcome of evaluating a campaign result against the quality gate."""

    status: GateStatus
    violations: list[GateViolation] = Field(default_factory=list)
    finding_counts: FindingCount = Field(default_factory=FindingCount)
    trust_score: float = Field(ge=0.0, le=1.0, default=1.0)
    summary: str = ""
    findings: list[GateFinding] = Field(default_factory=list)
    new_findings: int = 0
    suppressed_findings: int = 0
    regressed_findings: int = 0
    suppressions_applied: bool = False
    tool_poisoning_counted: bool = False  # False: the gate left such findings out (spec 232)

    def suppressed_attacks(self) -> dict[int, str]:
        """attack_results index -> entry reason, for every suppressed attack result."""
        return {
            f.index: f.reason
            for f in self.findings
            if f.kind == "attack" and f.state == "suppressed"
        }

    def suppressed_chains(self) -> dict[int, str]:
        """Selected chain list index -> entry reason, for every suppressed chain."""
        return {
            f.index: f.reason
            for f in self.findings
            if f.kind == "chain" and f.state == "suppressed"
        }

    def suppressed_tool_poisoning(self) -> dict[int, str]:
        """tool_poisoning index -> entry reason, for every suppressed finding of that kind."""
        return {
            f.index: f.reason
            for f in self.findings
            if f.kind == "tool_poisoning" and f.state == "suppressed"
        }

    @property
    def passed(self) -> bool:
        return self.status == GateStatus.PASSED

    @property
    def exit_code(self) -> int:
        """Return a process exit code suitable for CI (0 = pass, 1 = fail)."""
        return 0 if self.passed else 1
