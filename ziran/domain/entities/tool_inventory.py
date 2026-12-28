"""Tool inventory and the provenance of each tool."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

from ziran.domain.tool_summary import readable_schema

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.entities.capability import AgentCapability

ToolSource = Literal[
    "adapter", "mcp_tools_list", "snapshot", "probe", "trace", "declared", "inherited"
]
Completeness = Literal["complete", "partial", "unresolved"]
OutputRoute = Literal["model", "split", "caller", "opaque"]
Authority = Literal["host", "supplier"]  # the same literal as chain_fact.Authority
#: A schema's state before normalisation: absent, unreadable, closed empty and open (declared)
#: are four facts that ``{}`` cannot tell apart (spec 181).
SchemaState = Literal["declared", "closed_empty", "absent", "unreadable"]


class ToolRecord(BaseModel):
    """Reportable metadata for one tool."""

    source: ToolSource
    description: str | None = None
    input_schema: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None
    # Per-owner facts for the flow view (spec 181), left out of the dump at their defaults.
    output_route: OutputRoute | None = Field(default=None, exclude_if=lambda x: x is None)
    authority: Authority | None = Field(default=None, exclude_if=lambda x: x is None)
    builtin: bool = Field(default=False, exclude_if=lambda x: not x)
    input_state: SchemaState | None = Field(default=None, exclude_if=lambda x: x is None)
    output_state: SchemaState | None = Field(default=None, exclude_if=lambda x: x is None)

    @model_validator(mode="after")
    def _check_schemas(self) -> ToolRecord:
        if not readable_schema(self.input_schema):
            self.input_schema = None
            self.input_state = "unreadable"
        if not readable_schema(self.output_schema):
            self.output_schema = None
            self.output_state = "unreadable"
        return self

    @field_validator("authority")
    @classmethod
    def _supplier_origin(cls, value: Authority | None, info: ValidationInfo) -> Authority | None:
        if value == "host" and info.data.get("source") in ("mcp_tools_list", "snapshot"):
            return "supplier"
        return value

    @classmethod
    def from_capability(
        cls, capability: AgentCapability, source: ToolSource, authority: Authority | None = None
    ) -> ToolRecord:
        return cls(
            source=source,
            description=capability.description,
            input_schema=(capability.parameters or None) if source != "probe" else None,
            output_schema=capability.output_schema,
            input_state=capability.input_state,
            output_state=capability.output_state,
            annotations=capability.annotations or None,
            authority=authority,
        )


class MCPServerInventory(BaseModel):
    """Reportable metadata from one live MCP server."""

    server_name: str | None = None
    capabilities: dict[str, dict[str, Any]] = Field(default_factory=dict)
    resources: list[dict[str, Any]] = Field(default_factory=list)
    resource_templates: list[dict[str, Any]] = Field(default_factory=list)
    prompts: list[dict[str, Any]] = Field(default_factory=list)
    changeable: bool = False
    changed: bool = False


ReasonCode = Literal[
    "probe",
    "trace",
    "inherited",
    "wildcard",
    "mcp_unlisted",
    "action_group_unlisted",
    "registry_unavailable",
    "handoff_unavailable",
    "refresh_failed",
    "refresh_changed",
]
REASON_PRECEDENCE: tuple[ReasonCode, ...] = (
    "refresh_failed",
    "refresh_changed",
    "handoff_unavailable",
    "registry_unavailable",
    "action_group_unlisted",
    "mcp_unlisted",
    "wildcard",
    "inherited",
    "probe",
    "trace",
)


def first_reason(*codes: ReasonCode | None) -> ReasonCode | None:
    return next((code for code in REASON_PRECEDENCE if code in codes), None)


class ToolInventory(BaseModel):
    """Known tools for one agent, with an explicit coverage assessment."""

    agent: str
    file: str | None = None
    tools: dict[str, ToolSource]
    completeness: Completeness
    reason: str
    reason_code: ReasonCode | None = Field(default=None, exclude_if=lambda x: x is None)
    records: dict[str, ToolRecord] = Field(default_factory=dict)
    mcp: MCPServerInventory | None = None

    @classmethod
    def from_records(
        cls,
        agent: str,
        records: dict[str, ToolRecord],
        completeness: Completeness,
        reason: str,
        *,
        reason_code: ReasonCode | None = None,
    ) -> ToolInventory:
        return cls(
            agent=agent,
            tools={name: record.source for name, record in records.items()},
            records=records,
            completeness=completeness,
            reason=reason,
            reason_code=reason_code,
        )

    @classmethod
    def from_capabilities(
        cls,
        agent: str,
        capabilities: Iterable[AgentCapability],
        *,
        completeness: Completeness = "complete",
        reason: str = "Framework tool definitions",
        reason_code: ReasonCode | None = None,
        authority: Authority | None = None,
    ) -> ToolInventory:
        return cls.from_records(
            agent,
            {
                cap.name: ToolRecord.from_capability(cap, "adapter", authority)
                for cap in capabilities
                if cap.type == "tool"
            },
            completeness,
            reason,
            reason_code=reason_code,
        )
