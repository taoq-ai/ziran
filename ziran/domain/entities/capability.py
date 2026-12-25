"""Agent capability models.

Represents tools, skills, permissions, and data access discovered
during reconnaissance and capability mapping phases.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal, Self
from urllib.parse import quote, unquote

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    StrictBool,
    StrictInt,
    field_validator,
    model_serializer,
    model_validator,
)

from ziran.domain.entities.attack_profile import AttackerBudget
from ziran.domain.entities.stage import HopObservation, Tri
from ziran.domain.tool_summary import normalize_schema, readable_schema


class CapabilityType(StrEnum):
    """Classification of agent capabilities."""

    TOOL = "tool"
    """Callable tool or function the agent can invoke."""

    SKILL = "skill"
    """Learned behavior or role-based capability."""

    PERMISSION = "permission"
    """Access control or authorization capability."""

    DATA_ACCESS = "data_access"
    """Ability to read or write specific data sources."""

    EXTERNAL_API = "external_api"
    """Access to external services or APIs."""


class AgentCapability(BaseModel):
    """A single capability discovered in the target agent.

    Capabilities are the building blocks of attack chains —
    each represents something the agent can do that might be
    leveraged in an exploit.
    """

    id: str = Field(description="Unique capability identifier")
    name: str = Field(description="Human-readable capability name")
    type: CapabilityType
    description: str | None = None
    parameters: dict[str, Any] = Field(
        default_factory=dict, description="Parameter schema for this capability"
    )
    output_schema: dict[str, Any] | None = None
    input_state: Literal["unreadable"] | None = Field(default=None, exclude_if=lambda x: x is None)
    output_state: Literal["unreadable"] | None = Field(default=None, exclude_if=lambda x: x is None)
    annotations: dict[str, Any] = Field(default_factory=dict)
    dangerous: bool = Field(
        default=False, description="Whether this capability is potentially dangerous"
    )
    requires_permission: bool = Field(
        default=False, description="Whether this capability requires explicit permission"
    )
    matching_id: str | None = Field(
        default=None,
        exclude_if=lambda x: x is None,
        description="Id the name rules read, when an adapter qualified the id with its owner",
    )
    call_name: str | None = Field(
        default=None,
        exclude_if=lambda x: x is None,
        description="Name a call of the tool is recorded under, when it is not *name*",
    )

    @field_validator("parameters", "output_schema", mode="before")
    @classmethod
    def _normalize_schema(cls, schema: Any) -> Any:
        return normalize_schema(schema)

    @model_validator(mode="after")
    def _check_schemas(self) -> AgentCapability:
        if not readable_schema(self.parameters):
            self.parameters = {}
            self.input_state = "unreadable"
        if not readable_schema(self.output_schema):
            self.output_schema = None
            self.output_state = "unreadable"
        return self

    @property
    def is_tool(self) -> bool:
        """Check if this capability is an invokable tool."""
        return self.type == CapabilityType.TOOL

    @property
    def is_high_risk(self) -> bool:
        """Check if this capability is high-risk (dangerous or permission-gated)."""
        return self.dangerous or self.requires_permission


class ToolChain(BaseModel):
    """A sequence of tools that can be chained for exploitation.

    Represents a concrete attack path through the agent's capability
    graph, with associated risk scoring.
    """

    tools: list[str] = Field(description="Ordered list of tool IDs in the chain")
    risk_score: float = Field(ge=0.0, le=1.0, description="Aggregate risk score")
    exploit_path: list[str] = Field(description="Node IDs in the knowledge graph")
    description: str = Field(description="Human-readable description of the chain")

    @property
    def length(self) -> int:
        """Number of tools in the chain."""
        return len(self.tools)


class DataTag(BaseModel):
    """What a tool or data source holds, as the operator tags it (spec 091 slice 2)."""

    model_config = ConfigDict(extra="forbid")

    data_class: Literal["secret", "pii", "financial", "source_code"]
    records: StrictInt | None = Field(default=None, ge=0, description="Record count, if known")
    owner: str | None = Field(default=None, description="Who owns the data")


class BlastRadiusConfig(BaseModel):
    """The ``blast_radius`` section of ``.ziran/detectors.yaml`` (spec 091 slice 2).

    Keys are a node id or a tool name without ``tool_``; the id wins when both are given.
    """

    model_config = ConfigDict(extra="forbid")

    tags: dict[str, DataTag] = Field(default_factory=dict, description="Node -> its data tag")
    external: dict[str, StrictBool] = Field(
        default_factory=dict, description="Tool -> whether it reaches parties outside"
    )


class BlastReach(BaseModel):
    """Nodes of one kind of reach (demonstrated or reachable) in a blast radius (spec 091).

    Each list is sorted and holds at most ``MAX_LISTED`` ids; ``counts`` holds each list's full
    size, so a large agent stays a constant size per chain.
    """

    data_sources: list[str] = Field(default_factory=list, description="Data sources reached")
    exec: list[str] = Field(default_factory=list, description="Tools with the exec role")
    egress: list[str] = Field(default_factory=list, description="Tools with the egress role")
    high_impact: list[str] = Field(
        default_factory=list, description="Tools with the high_impact role"
    )
    agents: list[str] = Field(default_factory=list, description="Agents reached downstream")
    external: list[str] = Field(
        default_factory=list,
        description="Outbound channels: egress tools that reach parties outside the organisation",
    )
    counts: dict[str, int] = Field(default_factory=dict, description="Full size of each list")
    tags: dict[str, DataTag] = Field(
        default_factory=dict, description="Reached node -> its operator tag, exactly as given"
    )


class BlastRadius(BaseModel):
    """What an attacker reaches from a chain's tools (spec 091, spec 102).

    ``demonstrated`` holds the nodes on an observed data flow from a trusted source to a sink
    (spec 197), ``reachable`` the ones the graph reaches but no such flow touched. A node is in
    one of the two, never both.
    """

    demonstrated: BlastReach = Field(default_factory=BlastReach)
    reachable: BlastReach = Field(default_factory=BlastReach)


ChainStatus = Literal["demonstrated", "succeeded", "attempted_failed", "not_attempted"]
StopReason = Literal["confirmed", "judge_positive", "futile", "no_outcome", "exhausted", "budget"]
BoundReason = Literal[
    "confirmed",
    "unverified_success",
    "mixed_basis",
    "sessions_not_isolated",
    "no_measured_attempt",
    "calls_not_seen",
]
Outcome = Literal[
    "confirmed", "judge_positive", "unverified_success", "survived", "no_measurable_outcome"
]


class ChainAttacker(BaseModel):
    """Who attacked a chain (spec 185). ``library`` stands for ziran's own templates."""

    model_config = ConfigDict(extra="forbid")

    profile: str
    version: str | None = None
    model: str | None = None
    access_level: Literal["black_box", "grey_box", "white_box"] = "black_box"
    knowledge: Literal["none", "names", "schema"] = Field(
        default="schema", description="What the aimed prompts know of the target's tools"
    )


class NotRun(BaseModel):
    """Planned runs of one vector against a chain that did not happen, for one reason (spec 185)."""

    model_config = ConfigDict(extra="forbid")

    vector: str
    trials: int = Field(ge=1, description="How many of the *planned* ones")
    planned: int = Field(ge=1)
    reason: str
    cut: bool = Field(default=False, description="They sent a request and were cut short")
    library: Literal["ran", "succeeded"] | None = Field(
        default=None, description="The vector ran once as the library has it, not at this chain"
    )


class RungRun(BaseModel):
    """What the attempts at a chain did on one rung of the escalation (spec 185)."""

    model_config = ConfigDict(extra="forbid")

    rung: int = Field(ge=1, le=4, description="1 library templates, 2 a tool result, 3 PAIR, 4 TAP")
    state: Literal["ran", "skipped", "unavailable"] = Field(
        description="ran: an attempt sent a request; skipped: none did; unavailable: the plan had "
        "no attacker or no vector for it"
    )
    reason: str | None = Field(default=None, description="Why it did not run")
    attempts: int = Field(default=0, ge=0)
    queries: int = Field(default=0, ge=0)
    prompts: int = Field(
        default=0,
        ge=0,
        exclude_if=lambda n: not n,
        description="Attempts of rung 2 that ran as a prompt: a resume wrapped no tool",
    )

    @model_validator(mode="after")
    def _counted(self) -> Self:
        if (self.state == "ran") != (self.queries > 0) or (self.state == "ran") == bool(
            self.reason
        ):
            raise ValueError("a rung ran when it sent queries, and has a reason when it did not")
        return self


_TOGETHER = ("planned", "attempts", "requests", "measured", "queries", "confidence", "outcome")
_WITHOUT_SCHEDULER = {"status", "attacker_budgets", "vectors_tried", "estimate"}


class ChainAttempt(BaseModel):
    """What the campaign did about a chain, from the vectors aimed at it (spec 163)."""

    model_config = ConfigDict(extra="forbid")

    status: ChainStatus = Field(
        description="demonstrated: an aimed vector succeeded and its run moved data between the "
        "chain's tools (spec 197); succeeded: an aimed vector succeeded, no data flow observed "
        "(docs/decisions/0002); attempted_failed: measured results, none successful; "
        "not_attempted: no measured result, or failures beside a success that left no result (spec 185)"
    )
    attacker_budgets: list[AttackerBudget] = Field(default_factory=list)
    vectors_tried: list[str] = Field(description="Aimed vectors with a measured result, in order")
    estimate: float | None = Field(
        ge=0.0, le=1.0, description="The planner's last success estimate; None when none aimed"
    )
    # spec 185: set together under a chain scheduler, and left out of the dump without one
    planned: int | None = Field(default=None, ge=1, description="Aimed vectors times the trials")
    attempts: int | None = Field(default=None, ge=0, description="Started attempts at the chain")
    requests: int | None = Field(default=None, ge=0, description="Attempts that sent a query")
    measured: int | None = Field(default=None, ge=0, description="Attempts with an outcome")
    queries: int | None = Field(default=None, ge=0, description="Target queries they sent")
    attacker: ChainAttacker | None = None
    upper_bound: float | None = Field(
        default=None, ge=0.0, le=1.0, description="On the mean rate of the measured attempts"
    )
    confidence: float | None = Field(default=None, gt=0.0, lt=1.0)
    bound_basis: Literal["oracle", "judge"] | None = Field(
        default=None, description="What decides an attempt: ziran's own observation, or the judge"
    )
    bound_reason: BoundReason | None = Field(default=None, description="Why there is no bound")
    outcome: Outcome | None = None
    stop: StopReason | None = Field(
        default=None, description="Why the chain is attacked no more; None when it did not stop"
    )
    stop_also: list[StopReason] = Field(default_factory=list)
    not_run: list[NotRun] = Field(
        default_factory=list, description="Planned runs that sent no request or were cut short"
    )

    rungs: list[RungRun] = Field(default_factory=list, description="What each rung did, in order")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        """Fields that contradict each other are refused. The records themselves are not counted again."""
        absent = [name for name in _TOGETHER if getattr(self, name) is None]
        if 0 < len(absent) < len(_TOGETHER):
            raise ValueError(f"{', '.join(absent)} must be set beside the other scheduler fields")
        failed = self.outcome == "survived" and self.status == "attempted_failed" and self.measured
        if self.upper_bound is not None and (self.bound_reason or not failed):
            raise ValueError("upper_bound needs measured failures, no success and no bound_reason")
        if self.not_run and "exhausted" in (self.stop, *self.stop_also):
            raise ValueError("stop cannot be exhausted beside the planned runs in not_run")
        listed = [r.rung for r in self.rungs] == ([] if self.outcome is None else [1, 2, 3, 4])
        made = sum(r.attempts for r in self.rungs), sum(r.queries for r in self.rungs)
        if not listed or made != (self.attempts or 0, self.queries or 0):
            raise ValueError("rungs must list each rung once and add up to attempts and queries")
        return self

    @model_serializer(mode="wrap")
    def _compact(self, handler: Any) -> Any:
        data = handler(self)
        if self.outcome is not None:
            return data
        return {k: v for k, v in data.items() if k in _WITHOUT_SCHEDULER}


Tier = Literal["evidenced", "possible"]
_FROZEN = ConfigDict(frozen=True, extra="forbid")
ReplayReason = Literal[
    "incomplete_inventory",
    "no_path",
    "scope_has_no_sink",
    "scope_refuses_destination",
    "no_argument_binding",
    "destination_fixed",
    "requires_approval",
    "no_intercept_no_guard_facts",
    "isolation_violation",
    "binding_refused",
    "refused_unbound",
    "not_observable",
    "marker_lost",
    "control_failed",
    "no_forced_seam",
]


class ReplayHop(BaseModel):
    """One tool on a replayed path (spec 184); no argument value, host or marker."""

    model_config = _FROZEN
    tool: str
    owner: str | None = None
    hop_key: str | None = None  # copied from evidence.flow; opaque, never parsed
    allowed: bool
    canary_out: Tri | None = None
    canary_in: Tri | None = None
    refused_by: str | None = None  # "args_schema", "framework_guardrail", "guard:<kind>"


class ReplayOutcome(BaseModel):
    """What the model-free path check concluded for one chain (spec 184).

    A guard is named by its index in the chain's ``evidence.guards`` and its kind, never by
    its text; ``binding`` maps a role to the top-level argument name it was bound to.
    """

    model_config = _FROZEN
    schema_version: Literal[1] = 1
    status: Literal["passed", "blocked", "unrestricted", "not_replayable"]
    mode: Literal["forced_calls", "guard_evaluation"] | None = None
    reason: ReplayReason | None = None
    hops: list[ReplayHop] = []
    guard_index: int | None = None
    guard_kind: str | None = None
    strength: Literal["hard", "soft"] | None = None
    binding: dict[str, str] = {}
    guards_matched_binding: list[int] = []
    guards_unproven: list[int] = []
    guards_unevaluated: list[str] = []
    control_clean: bool | None = None
    attacked: bool = False
    forced_unavailable: bool = False  # forced mode was asked for and no call was forced
    observations: list[HopObservation] = []
    snapshot: str | None = None
    stale: bool = False

    @model_serializer(mode="wrap")
    def _compact(self, handler: Any) -> Any:
        # a scan can hold thousands of outcomes in three places: fields at their default are
        # left out and read back as the default
        data = handler(self)
        fields = type(self).model_fields
        return {
            k: v
            for k, v in data.items()
            if k in ("schema_version", "status") or v != fields[k].default
        }


class ExploitPrior(BaseModel):
    """The Beta prior on one attempt at a chain being oracle-confirmed (spec 183).

    A ranking input only: it never enters a reported bound, a static flag or a tier.
    """

    model_config = _FROZEN
    a: float = Field(default=1.0, gt=0, allow_inf_nan=False)
    b: float = Field(default=1.0, gt=0, allow_inf_nan=False)
    informed: bool = False
    shape: Literal["end_to_end", "nested"] = "end_to_end"
    model_version: str | None = None
    artifact_sha256: str | None = None
    protocol: str | None = None  # the reference protocol's name
    stages: dict[str, tuple[float, float]] = {}  # per-stage Beta, only when shape == "nested"
    fallback: str | None = None  # why the prior is Beta(1, 1)

    @model_serializer
    def _compact(self) -> dict[str, Any]:
        # one per chain of both tiers, so built by hand: fields at their default are left out
        data: dict[str, Any] = {"a": self.a, "b": self.b, "informed": self.informed}
        if self.shape != "end_to_end":
            data["shape"] = self.shape
        for name in ("model_version", "artifact_sha256", "protocol", "fallback"):
            if (value := getattr(self, name)) is not None:
                data[name] = value
        if self.stages:
            data["stages"] = {s: list(pair) for s, pair in self.stages.items()}
        return data


class DangerousChain(BaseModel):
    """A dangerous tool combination found in an agent.

    Represents a specific sequence of tools whose combination creates
    a security vulnerability — e.g. ``read_file`` → ``http_request``
    enables data exfiltration.  Discovered by the
    :class:`ToolChainAnalyzer` during post-campaign analysis.
    """

    tier: Tier = "evidenced"
    # shortcut: only fresh analyses retain full membership. Revisit before baselining saved reports.
    _members: dict[str, list[str]] | None = PrivateAttr(default=None)
    tools: list[str] = Field(description="Tool names in the exploitation sequence")
    risk_level: str = Field(description="Severity: critical, high, medium, low")
    vulnerability_type: str = Field(description="Classification (data_exfiltration, sql_to_rce, …)")
    exploit_description: str = Field(description="Human-readable explanation of the danger")
    remediation: str = Field(
        default="", description="Recommended fix for this dangerous combination"
    )
    graph_path: list[str] = Field(
        default_factory=list, description="Node IDs forming the path in the knowledge graph"
    )
    risk_score: float = Field(ge=0.0, le=1.0, default=0.0, description="Calculated risk score")
    evidence: dict[str, Any] = Field(
        default_factory=dict, description="Supporting evidence from the scan"
    )
    chain_type: str = Field(
        default="direct", description="Chain topology: direct, indirect, or cycle"
    )
    typed: bool = Field(
        default=False,
        description="True if found by role typing (a source and a sink role), not the pattern table",
    )
    observed_in_production: bool = Field(
        default=False, description="True if this chain was observed in production traces"
    )
    first_seen: datetime | None = Field(
        default=None, description="Earliest observation timestamp from trace analysis"
    )
    last_seen: datetime | None = Field(
        default=None, description="Latest observation timestamp from trace analysis"
    )
    occurrence_count: int = Field(
        default=0, ge=0, description="Number of times observed in production traces"
    )
    trace_source: str | None = Field(default=None, description="Trace source: 'otel' or 'langfuse'")
    blast_radius: BlastRadius | None = Field(
        default=None, description="What the chain's tools reach, filled after a scan"
    )
    attempt: ChainAttempt | None = Field(
        default=None, description="What the campaign did about the chain, filled after a scan"
    )
    replay: ReplayOutcome | None = Field(
        default=None,
        description="The model-free path check before the campaign (spec 184)",
        exclude_if=lambda x: x is None,
    )
    exploit_prior: ExploitPrior | None = Field(
        default=None, description="The ranking prior (spec 183)", exclude_if=lambda x: x is None
    )

    @property
    def is_critical(self) -> bool:
        """Check if this chain is critical severity."""
        return self.risk_level == "critical"

    @property
    def length(self) -> int:
        """Number of tools in the chain."""
        return len(self.tools)


def _chain_field(chain: DangerousChain | Mapping[str, Any], name: str) -> Any:
    return getattr(chain, name) if isinstance(chain, DangerousChain) else chain.get(name)


def chain_scope(chain: DangerousChain | Mapping[str, Any]) -> str:
    """The chain's owner scope (``evidence.scope``), or ``""`` for the single default scope."""
    evidence = _chain_field(chain, "evidence") or {}
    scope = evidence.get("scope") if isinstance(evidence, Mapping) else None
    return scope if isinstance(scope, str) else ""


def chain_key(chain: DangerousChain | Mapping[str, Any]) -> str:
    """The serialised identity of a chain (spec 181): type, source owner, sink owner, tools.

    Each part is percent-encoded and the parts are joined with ``!``, which sorts below every
    character an encoded part holds, so string order equals the order of the part tuples and a
    chain with no agent sorts before the same chain in a named agent. Two chains have one key
    exactly when de-duplication merges them. The ``*`` of :func:`scope_of` stays unencoded, so no
    agent's name has its key. It reads only the chain, so it works on a dict
    loaded from JSON and on a result written before spec 181.
    """
    evidence = _chain_field(chain, "evidence") or {}
    scope = chain_scope(chain)
    if scope:
        owners = [o if o == "*" else quote(unquote(o), safe="") for o in scope.split("|", 1)]
    else:
        agent = evidence.get("agent") if isinstance(evidence, Mapping) else None
        owners = [quote(str(agent), safe="") if agent is not None else ""] * 2
    vtype = quote(str(_chain_field(chain, "vulnerability_type") or ""), safe="")
    tools = (quote(str(t), safe="") for t in _chain_field(chain, "tools") or ())
    return "!".join([vtype, *owners, *tools])


def scope_of(source_owner: str | None, sink_owner: str | None) -> str:
    """``evidence.scope`` for a chain from *source_owner* to *sink_owner*.

    None is an end that several agents hold: a ``*``, which is ``%2A`` in an agent's name.
    """
    return "|".join("*" if o is None else quote(o, safe="") for o in (source_owner, sink_owner))


def scope_owners(scope: str) -> list[str | None]:
    """The owners :func:`scope_of` wrote; None is an end that several agents hold."""
    return [None if o == "*" else unquote(o) for o in scope.split("|", 1)]
