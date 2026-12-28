"""A deterministic inventory summary of a tool's declared capabilities."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import is_dataclass
from datetime import date, time, timedelta
from decimal import Decimal
from enum import Enum
from functools import lru_cache
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, TypeAdapter
from pydantic_core import MultiHostUrl, Url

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
        and dict.keys(schema) == {"schema"}  # an overridden __iter__ may not end
        and issubclass(type(schema["schema"]), dict)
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


MAX_SCHEMA_BYTES = 32 * 1024 * 1024
# The report holds a schema inside graph_state as nodes[] > node > data.
REPORT_NESTING = 3
_JSON_VALUE = TypeAdapter(Any)
# What pydantic writes in an Any field, beside containers, dataclasses and its own types.
_SCALARS = (
    str,
    int,
    float,
    complex,
    bytes,
    bytearray,
    date,
    time,
    timedelta,
    Decimal,
    UUID,
    Enum,
    re.Pattern,
    Path,
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    Url,
    MultiHostUrl,
)


def readable_schema(schema: Any) -> bool:
    """Whether the summary and the report can both write *schema*, in ``MAX_SCHEMA_BYTES``."""
    if schema is None:
        return True
    seen: set[int] = set()

    def supported(value: Any) -> bool:
        # Both encoders read attributes of an unknown object, so look at its type only.
        kind = type(value)
        if value is None or issubclass(kind, _SCALARS):
            return True
        if hasattr(kind, "__pydantic_serializer__") or is_dataclass(kind):
            return True
        if id(value) in seen:
            return True
        seen.add(id(value))
        if issubclass(kind, dict):
            # JSON reads items(), which must end; the report reads what the dict holds.
            ends = next(islice(value.items(), MAX_SCHEMA_BYTES, None), seen) is seen
            return ends and all(map(supported, (*dict.keys(value), *dict.values(value))))
        if issubclass(kind, (Iterator, list, tuple, set, frozenset)):
            items = iter(value)  # may not end; reading an iterator empties it, as the report does
            return (
                all(map(supported, islice(items, MAX_SCHEMA_BYTES))) and next(items, seen) is seen
            )
        return False

    try:
        if not supported(schema):
            return False
        remaining = MAX_SCHEMA_BYTES
        encoder = json.JSONEncoder(ensure_ascii=False, sort_keys=True, default=_opaque_value)
        for chunk in encoder.iterencode(schema):
            remaining -= len(chunk.encode())
            if remaining < 0:
                return False
        for _ in range(REPORT_NESTING):
            schema = [schema]
        _JSON_VALUE.dump_json(schema)
    except Exception:
        return False
    return True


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
    serialized = json.dumps(
        {
            "name": capability.name,
            "description": capability.description,
            "input_schema": capability.parameters,
            "output_schema": capability.output_schema,
            "annotations": capability.annotations,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=_opaque_value,
    )
    return _summarize(hashlib.sha256(serialized.encode()).hexdigest(), serialized)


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


def claims_no_network(summary: ToolSummary) -> bool:
    """Whether the supplier's own description says that the tool has no network."""
    return any(
        claim in (summary.description or "")[:2000].lower()
        for claim in (
            "no network access",
            "no internet access",
            "network disabled",
            "offline sandbox",
            "air-gapped",
        )
    )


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
