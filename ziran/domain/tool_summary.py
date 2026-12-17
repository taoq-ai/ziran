"""A deterministic inventory summary of a tool's declared capabilities."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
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
    if (
        isinstance(schema, dict)
        and len(schema) == 1
        and "schema" in schema
        and isinstance(schema["schema"], dict)
    ):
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
    if not isinstance(schema, dict):
        return {}, "unreadable"
    raw = normalize_schema(schema)
    closed = (
        raw.get("type") == "object"
        and not raw.get("properties")
        and raw.get("additionalProperties") is False
    )
    return schema, "closed_empty" if closed else "declared"


def schema_hints(field: Mapping[str, Any]) -> list[str]:
    """Keep only role categories inferred from field prose, never the prose itself."""
    description = field.get("description")
    words = set(tokens(description[:4096])) if isinstance(description, str) else set()
    hints: set[str] = set()
    if words & _DESTINATION_DESCRIPTIONS or (len(words) == 1 and words <= DESTINATION_FIELDS):
        hints.add("destination")
    if words & _PATHS:
        hints.add("path")
    if words & CODE_FIELDS:
        hints.add("code")
    return sorted(hints)


def bounded_string(field: dict[str, Any]) -> bool:
    """Length alone never rules out a text carrier (spec 181)."""
    return "format" in field or "x-ziran-bounded" in field


def _free_string(field: dict[str, Any]) -> bool:
    if bounded_string(field) or {"x-ziran-fixed", "x-ziran-unknown", "allOf"} & field.keys():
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
        hints = field.get("x-ziran-hints", ())
        destination = (
            name.lower() in DESTINATION_FIELDS
            or words & _DESTINATION_DESCRIPTIONS
            or "destination" in hints
        )
        if destination and _free_string(field):
            evidence.append(
                RoleEvidence(role="egress", source="schema", detail=name, confidence=0.7)
            )
        if words & _PATHS or "path" in hints:
            evidence.append(
                RoleEvidence(
                    role="high_impact" if writes else "source",
                    source="schema",
                    detail=name,
                    confidence=0.7,
                )
            )
        if words & CODE_FIELDS or "code" in hints:
            evidence.append(RoleEvidence(role="exec", source="schema", detail=name, confidence=0.7))
    return evidence


def schema_digest(*schemas: Any) -> str:
    """Hash live declarations bottom up. Visit shared subtrees once, including deep $defs."""
    hashes: dict[int, str] = {}
    pending: list[tuple[Any, bool]] = [(schemas, False)]
    while pending:
        node, expanded = pending.pop()
        key = id(node)
        if not expanded:
            if key in hashes:
                continue
            if isinstance(node, Mapping | list | tuple):
                hashes[key] = "cycle"
                pending.append((node, True))
                children = node.values() if isinstance(node, Mapping) else node
                pending.extend((child, False) for child in children)
                continue
        if isinstance(node, Mapping):
            node = {k: hashes[id(v)] for k, v in node.items() if isinstance(k, str)}
        elif isinstance(node, list | tuple):
            node = [hashes[id(v)] for v in node]
        raw = json.dumps(node, sort_keys=True, default=_opaque_value)
        hashes[key] = hashlib.sha256(raw.encode()).hexdigest()
    return hashes[id(schemas)]


def summarize_tool(capability: AgentCapability) -> ToolSummary:
    """Cache by a canonical fingerprint of the discovered declarations."""
    report = capability.model_dump(include={"parameters", "output_schema"})
    serialized = json.dumps(
        {
            "name": capability.name,
            "description": capability.description,
            "input_schema": report["parameters"],
            "output_schema": report["output_schema"],
            "annotations": capability.annotations,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=_opaque_value,
    )
    identity = schema_digest(capability.parameters, capability.output_schema)
    return _summarize(hashlib.sha256((identity + serialized).encode()).hexdigest(), serialized)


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
