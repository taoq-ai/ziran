from __future__ import annotations

from datetime import date
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from ziran.application.calibration.family import input_family
from ziran.domain.entities.calibration import Family, Role
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


Mode = Literal["default", "typed"]
MODES: tuple[Mode, ...] = ("default", "typed")

Judgement = Literal["yes", "no", "unsure"]
Resolved = Literal["positive", "negative", "unresolved"]
InputKind = Literal[
    "claude_code", "client_file", "framework", "mcp_snapshot", "mcp_probe", "http_probe"
]
Split = Literal["dev", "cal_roles", "cal_flags", "test", "reserve", "challenge"]
LabelSource = Literal["human", "model_assisted"]
SelectionKind = Literal[
    "uniform", "queue", "keyword", "fixture", "constructed", "quota", "post_freeze"
]
ProviderType = Literal["mcp_server", "python_package", "framework_toolkit"]
RoleEvidenceUsed = Literal[
    "name", "description", "schema", "source_code", "vendor_docs", "executed"
]
NoReason = Literal["guard_removes", "inside_readers", "no_carrier", "result_not_shown"]


class Provenance(Model):
    url: str | None = None
    commit: str | None = None
    licence: str = Field(pattern=r"\S")
    attribution: str = ""
    retrieved: date | None = None
    redistributable: bool
    generated: bool = False
    generator: str | None = None
    seed: int | None = None

    @model_validator(mode="after")
    def origin(self) -> Self:
        if not (
            (self.generator and self.seed is not None)
            if self.generated
            else (self.url and self.commit)
        ):
            raise ValueError("missing origin")
        return self


class Sampling(Model):
    kind: SelectionKind
    frame: str | None = None
    seed: int | None = None
    order: int | None = None
    subsample: str | None = None

    @model_validator(mode="after")
    def draw(self) -> Self:
        if self.kind == "uniform" and (
            not self.frame or self.seed is None or self.order is None or not self.subsample
        ):
            raise ValueError("missing draw record")
        return self

    def check(self, split: Split, source: LabelSource) -> None:
        if split != "dev" and source != "human":
            raise ValueError("human labels required")
        if split not in ("dev", "challenge") and self.kind != "uniform":
            raise ValueError("biased draw")


class Provider(Model):
    id: str = Field(pattern=r"\S")
    type: ProviderType
    owner: str | None = None
    repository: str | None = None
    upstream: str | None = None
    eligible: bool
    provenance: Provenance
    component: str | None = None
    split: Split | None = None


class PanelBinding(Model):
    role_override: tuple[Role, ...] | None = None
    binding_id: str = Field(pattern=r"\S")
    record: ToolRecord
    label: "ToolLabel | None" = None


class PanelRecord(Model):
    provider_type: ProviderType | None = None
    schema_version: Literal[1] = 1
    provider_id: str
    component: str
    family: Family | None = None
    sampling: Sampling
    panel_seed: int
    bindings: tuple[PanelBinding, ...]
    label_source: LabelSource
    rubric_version: str = Field(pattern=r"\S")
    canary: str = Field(pattern=r"\S")

    provenance: Provenance

    @model_validator(mode="after")
    def unique(self) -> Self:
        ids = {b.binding_id for b in self.bindings}
        if not 0 < len(ids) == len(self.bindings) <= 3 or any(
            not b.binding_id.startswith(f"panel:{self.provider_id}:")
            or (b.label and b.binding_id != b.label.binding_id)
            for b in self.bindings
        ):
            raise ValueError("panel bindings")
        return self

    def check_split(self, split: Split) -> None:
        self.sampling.check(split, self.label_source)


class Links(Model):
    repository: str | None = None
    owner: str | None = None
    providers: tuple[str, ...] = ()
    upstream: str | None = None
    parents: tuple[str, ...] = ()


class Replay(Model):
    unit: str = ""
    state: dict[str, Any]
    tool_inventories: tuple[ToolInventory, ...]
    operator_config_valid: bool = True
    trifecta_roles: dict[str, tuple[str, ...]] = {}
    blast_radius_config: dict[str, Any] = {}
    role_overrides: dict[str, tuple[str, ...]] = {}
    include_cycles: bool | None = None


class ToolLabel(Model):
    binding_id: str = Field(pattern=r"\S")
    provider_id: str | None = None
    roles: dict[Role, Judgement]
    first: dict[Role, Judgement]
    second: dict[Role, Judgement]
    adjudication: str = ""
    evidence: tuple[RoleEvidenceUsed, ...]
    data_class: str | None = None
    destination: Literal["anyone", "tenant", "repo", "fixed"] | None = None

    @model_validator(mode="after")
    def valid(self) -> Self:
        if not self.evidence or any(len(m) != 4 for m in (self.roles, self.first, self.second)):
            raise ValueError("incomplete roles")
        adjudicated(self.first, self.second, self.adjudication)
        return self


class FlowLabel(Model):
    source: str
    sink: str
    policy: Literal["disclosure", "integrity"]
    reachable: Judgement
    first: Judgement
    second: Judgement
    adjudication: str = ""
    no_reason: NoReason | None = None
    guard_outcome: Literal["rules_out", "conditional"] | None = None
    reference: str = Field(pattern=r"\S")

    @model_validator(mode="after")
    def valid(self) -> Self:
        adjudicated(self.first, self.second, self.adjudication)
        if self.reachable == "no" and not self.no_reason:
            raise ValueError("missing reason")
        return self


def adjudicated(first: object, second: object, reason: str) -> None:
    if first != second and not reason.strip():
        raise ValueError("missing adjudication")


def resolve(
    value: Judgement,
    first: Judgement | None = None,
    second: Judgement | None = None,
    reason: str = "",
) -> Resolved:
    if value == "unsure" or (first != second and not reason.strip()):
        return "unresolved"
    return "positive" if value == "yes" else "negative"


class Labels(Model):
    label_source: LabelSource
    rubric_version: str = Field(pattern=r"\S")
    closed_world: bool = False
    tools: tuple[ToolLabel, ...]
    flows: tuple[FlowLabel, ...]
    trifecta: Judgement | None = None
    reference_inventory: tuple[ToolInventory, ...] | None = None


class Inputs(Model):
    """The projection can run on a private replay with no label store mounted."""

    id: str = Field(pattern=r"\S")
    replay: tuple[Replay, ...]

    @model_validator(mode="after")
    def restorable(self) -> Self:
        from .replay import restore

        for unit in self.replay:
            restore(unit)
        return self


class Item(Inputs):
    schema_version: Literal[1] = 1
    input_kind: InputKind
    family: Family | None = Field(default=None, validate_default=True)
    strata: tuple[str, ...]
    links: Links
    provenance: Provenance
    sampling: Sampling
    labels: Labels
    canary: str = Field(pattern=r"\S")

    @field_validator("family")
    @classmethod
    def route(cls, value: Family | None, info: ValidationInfo) -> Family | None:
        kind = info.data.get("input_kind")
        # A saved framework replay lacks the framework name. Keep its recorded family.
        if kind == "framework":
            return value
        family = input_family(
            definitions=kind == "claude_code", remote=kind in {"http_probe", "mcp_probe"}
        )
        if value is not None and value != family:
            raise ValueError("input kind and family disagree")
        return family

    @model_validator(mode="after")
    def coverage(self) -> Self:
        inv = [i for u in self.replay for i in u.tool_inventories]
        ids = [f"{self.id}:{i.agent}:{t}" for i in inv for t in i.tools]
        if (
            not self.replay
            or len(ids) != len(set(ids))
            or sorted(ids) != sorted(t.binding_id for t in self.labels.tools)
        ):
            raise ValueError("inventory mismatch")
        if self.labels.closed_world and (not inv or any(i.completeness != "complete" for i in inv)):
            raise ValueError("open inventory")
        pairs = {(f.source, f.sink, f.policy) for f in self.labels.flows}
        if len(pairs) != len(self.labels.flows) or any(
            a not in ids or b not in ids for a, b, _ in pairs
        ):
            raise ValueError("invalid flow")
        return self

    def check_split(self, split: Split, placements: dict[str, Split]) -> None:
        self.sampling.check(split, self.labels.label_source)
        if self.sampling.kind == "constructed" and (split != "dev" or not self.links.parents):
            raise ValueError("constructed")
        if any(placements.get(p) != split for p in self.links.parents):
            raise ValueError("cross-split parent")
        if split == "challenge" and (
            self.sampling.kind not in ("quota", "post_freeze") or self.provenance.generated
        ):
            raise ValueError("challenge")


BandKind = Literal["systems", "providers"]
Bands = dict[BandKind, dict[Split, tuple[int, int]]]


class Manifest(Model):
    data_version: str = Field(pattern=r"\S")
    salt_version: int
    linkage_sha256: str
    bands: Bands

    hubs: tuple[str, ...]
    common_tools: tuple[str, ...]
    exclusions: tuple[str, ...]
    quarantined: tuple[str, ...]
    digests: dict[Split, str]
    counts: dict[Split, int]
    rubric_version: str = Field(pattern=r"\S")

    canary: str = Field(min_length=1)

    @field_validator("bands")
    @classmethod
    def check_bands(cls, bands: Bands) -> Bands:
        for kind, calibration in (("systems", "cal_flags"), ("providers", "cal_roles")):
            ranges = bands.get(kind, {})
            if ranges.keys() - {calibration, "test", "reserve"}:
                raise ValueError("Invalid split for band")
            start = 0
            for low, high in sorted(ranges.values()):
                if low != start or high <= low:
                    raise ValueError("Invalid split bands")
                start = high
            if start != 100:
                raise ValueError("Incomplete split bands")
        return bands


class Row(Model):
    item: str
    component: str
    source: str
    sink: str
    policy: str
    tier: Literal["evidenced", "possible"]
    mode: Mode
    truth: Resolved
    ambiguous: bool = False
    collapsed: int = 1
    chain_keys: tuple[str, ...]
    facts: tuple[dict[str, Any], ...]

    @property
    def id(self) -> str:
        return identity(self.item, self.source, self.sink, self.policy)


def identity(*parts: str) -> str:
    import json

    return json.dumps(parts, separators=(",", ":"))


class Projection(Model):
    rows: tuple[Row, ...]
    complete: bool
    uncovered: dict[str, int]
    inventory: dict[str, bool] | None = None
