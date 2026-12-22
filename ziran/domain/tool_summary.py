"""A deterministic inventory summary of a tool's declared capabilities."""

from __future__ import annotations

import hashlib
import json
import math
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict

from ziran.domain.tool_aliases import canonical_tool_name
from ziran.domain.tool_roles import EGRESS, EXEC, HIGH, _own_name, tool_roles
from ziran.domain.tool_words import READ_VERBS, WRITE_VERBS, tokens

if TYPE_CHECKING:
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.tool_inventory import SchemaState

EvidenceSource = Literal[
    "name_verb",
    "alias_table",
    "scope",
    "schema",
    "description",
    "annotation",
    "catalogue",
    "calibrated",
    "override",
    "fallback",
    "unknown",
]
DESTINATION_FIELDS = frozenset(
    [
        "url",
        "uri",
        "endpoint",
        "webhook",
        "host",
        "to",
        "cc",
        "recipient",
        "channel",
        "email",
        "phone",
    ]
)
_PATHS = frozenset({"path", "file", "dir"})
_CONTENT = frozenset({"content", "contents", "text", "body", "data"})
CODE_FIELDS = frozenset({"command", "script", "code", "query", "sql"})
# Common prepositions are meaningful as property names, but not as prose matches.
_DESTINATION_DESCRIPTIONS = DESTINATION_FIELDS - {"to", "cc"}


class RoleEvidence(BaseModel):
    """The basis of one role claim. Details identify fields or rules."""

    model_config = ConfigDict(frozen=True)

    role: str
    source: EvidenceSource
    detail: str
    confidence: float


class ToolSummary(BaseModel):
    """Normalized metadata and additive role evidence for one tool."""

    model_config = ConfigDict(frozen=True)

    name: str
    description: str | None
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None
    annotations: dict[str, Any]
    fingerprint: str
    evidence: tuple[RoleEvidence, ...]

    @property
    def roles(self) -> frozenset[str]:
        return frozenset(item.role for item in self.evidence)

    @property
    def metadata_roles(self) -> frozenset[str]:
        return frozenset(
            item.role
            for item in self.evidence
            if item.source in {"schema", "annotation", "description"}
        )


def normalize_schema(schema: Any) -> Any:
    """Accept legacy wrapped schemas and return the raw JSON Schema object."""
    if isinstance(schema, dict) and set(schema) == {"schema"} and type(schema["schema"]) is dict:
        return schema["schema"]
    return schema


def model_schema(model: Any) -> dict[str, Any]:
    """Read an adapter's optional Pydantic or JSON schema."""
    if isinstance(model, dict):
        return model
    if model is not None:
        try:
            schema = model.model_json_schema()
        except Exception:
            return {}
        if isinstance(schema, dict):
            return schema
    return {}


def plain_schema(schema: Any) -> bool:
    """Check raw declarations before encoding. Never dispatch to a supplied object's code."""
    # Bound expansion of shared containers as well as depth for both JSON encoders.
    remaining = 100_000

    def plain(value: Any, depth: int) -> bool:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 128:
            return False
        kind = type(value)
        if kind is dict:
            return all(
                type(k) is str and plain(k, depth + 1) and plain(v, depth + 1)
                for k, v in value.items()
            )
        if kind is list:
            return all(plain(v, depth + 1) for v in value)
        if kind is float:
            return math.isfinite(value)
        if kind is int:
            # Respect the interpreter's integer conversion limit.
            json.dumps(value)
            return True
        if kind is str:
            value.encode("utf-8")
            return True
        return value is None or kind is bool

    try:
        return plain(schema, 0)
    except (ValueError, RecursionError):
        return False


def schema_state(model: Any) -> tuple[dict[str, Any], SchemaState]:
    """:func:`model_schema` with the state it collapses into ``{}`` (spec 181)."""
    if model is None:
        return {}, "absent"
    schema = model
    if not isinstance(model, dict):
        try:
            schema = model.model_json_schema()
        except Exception:
            return {}, "unreadable"
    if type(schema) is not dict or not plain_schema(schema):
        return {}, "unreadable"
    raw = normalize_schema(schema)
    closed = (
        raw.get("type") == "object"
        and not raw.get("properties")
        and raw.get("additionalProperties") is False
    )
    return schema, "closed_empty" if closed else "declared"


def _free_string(field: dict[str, Any]) -> bool:
    if {"enum", "const", "$ref", "allOf", "not"} & field.keys():
        return False
    options = field.get("anyOf", field.get("oneOf"))
    if isinstance(options, list):
        return any(isinstance(option, dict) and _free_string(option) for option in options)
    kind = field.get("type")
    return kind == "string" or (isinstance(kind, list) and "string" in kind)


def _schema_evidence(schema: dict[str, Any]) -> list[RoleEvidence]:
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    evidence = []
    writes = any(set(tokens(name)) & _CONTENT for name in properties)
    for name, field in sorted(properties.items()):
        if not isinstance(field, dict):
            continue
        words = set(tokens(name))
        description = field.get("description")
        described = set(tokens(description)) if isinstance(description, str) else set()
        destination = (
            name.lower() in DESTINATION_FIELDS
            or words & _DESTINATION_DESCRIPTIONS
            or described & _DESTINATION_DESCRIPTIONS
            or (len(described) == 1 and described <= DESTINATION_FIELDS)
        )
        if destination and _free_string(field):
            evidence.append(
                RoleEvidence(role="egress", source="schema", detail=name, confidence=0.7)
            )
        if (words | described) & _PATHS:
            evidence.append(
                RoleEvidence(
                    role="high_impact" if writes else "source",
                    source="schema",
                    detail=name,
                    confidence=0.7,
                )
            )
        if (words | described) & CODE_FIELDS:
            evidence.append(RoleEvidence(role="exec", source="schema", detail=name, confidence=0.7))
    return evidence


def summarize_tool(capability: AgentCapability) -> ToolSummary:
    """Cache by a canonical fingerprint of the discovered declarations."""
    inputs = plain_schema(capability.parameters)
    outputs = plain_schema(capability.output_schema)
    serialized = json.dumps(
        {
            "name": capability.name,
            "description": capability.description,
            "input_schema": capability.parameters if inputs else {},
            "output_schema": capability.output_schema if outputs else None,
            "annotations": capability.annotations,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=_opaque_value,
    )
    material = serialized
    if not inputs or not outputs:
        material += json.dumps([capability.id, inputs, outputs])
    return _summarize(hashlib.sha256(material.encode()).hexdigest(), serialized)


def _opaque_value(value: object) -> None:
    # Unsupported objects in legacy adapters carry no JSON schema evidence.
    return None


@lru_cache(maxsize=1024)
def _summarize(fingerprint: str, serialized: str) -> ToolSummary:
    metadata = json.loads(serialized)
    name = metadata["name"]
    evidence = name_evidence(name)
    evidence.extend(_schema_evidence(metadata["input_schema"]))
    description = tokens(metadata["description"] or "")
    # Use action verbs at the start of descriptions. The claim is only additive.
    if description:
        verb = description[0]
        for role, verbs in (
            ("source", READ_VERBS),
            ("egress", EGRESS - READ_VERBS),
            ("exec", EXEC),
            ("high_impact", HIGH),
        ):
            if verb in verbs:
                evidence.append(
                    RoleEvidence(
                        role=role, source="description", detail="opening verb", confidence=0.5
                    )
                )
    for hint, role in (
        ("openWorldHint", "egress"),
        ("readOnlyHint", "source"),
        ("destructiveHint", "high_impact"),
    ):
        if metadata["annotations"].get(hint) is True:
            evidence.append(
                RoleEvidence(role=role, source="annotation", detail=hint, confidence=0.5)
            )
    return ToolSummary(**metadata, fingerprint=fingerprint, evidence=tuple(evidence))


def name_evidence(name: str) -> list[RoleEvidence]:
    base = tool_roles(name)
    source: EvidenceSource = "alias_table" if canonical_tool_name(name) != name else "name_verb"
    if (
        source == "name_verb"
        and base == {"high_impact"}
        and not (set(tokens(_own_name(name, None))) & (READ_VERBS | WRITE_VERBS))
    ):
        source = "fallback"
    return [
        RoleEvidence(role=role, source=source, detail="", confidence=1.0) for role in sorted(base)
    ]
