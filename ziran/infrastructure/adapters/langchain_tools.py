"""Stored tool facts shared by the LangChain and LangGraph adapters."""

from __future__ import annotations

from inspect import getattr_static
from types import GetSetDescriptorType, MemberDescriptorType, MethodType
from typing import Any

from pydantic import BaseModel

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard, GuardSource
from ziran.domain.entities.tool_inventory import ToolRecord
from ziran.domain.tool_classifier import is_dangerous
from ziran.domain.tool_summary import schema_state


def stored(obj: Any, name: str, default: Any = None) -> Any:
    """Read instance data, bypassing overridden attributes and computed properties."""
    if obj is None:
        return default
    dictionary = getattr_static(type(obj), "__dict__", None)
    if isinstance(dictionary, GetSetDescriptorType | MemberDescriptorType):
        fields = dictionary.__get__(obj, type(obj))
        if name in fields:
            return fields[name]
    slot = getattr_static(type(obj), name, None)
    if isinstance(slot, MemberDescriptorType):
        return slot.__get__(obj, type(obj))
    # Flat hosts can declare immutable tool lists or names on the class.
    return slot if type(slot) in (str, tuple) else default


def _schema(tool: Any) -> Any:
    schema = stored(tool, "args_schema")
    if schema is None or isinstance(schema, dict):
        return schema
    if not isinstance(schema, type) or not issubclass(schema, BaseModel):
        return {}
    # Rendering a Pydantic schema may call user code, including on nested fields.
    if getattr_static(schema, "model_json_schema") is not getattr_static(
        BaseModel, "model_json_schema"
    ):
        return {}
    pending = [getattr_static(schema, "__pydantic_core_schema__", {})]
    seen: set[int] = set()
    while pending:
        part = pending.pop()
        if id(part) in seen:
            continue
        seen.add(id(part))
        if type(part) in (tuple, list):
            pending.extend(part)
        elif type(part) is dict:
            if callable(part.get("pydantic_js_extra")) or part.get(
                "pydantic_js_annotation_functions"
            ):
                return {}
            for fn in part.get("pydantic_js_functions", ()):
                if (
                    not isinstance(fn, MethodType)
                    or fn.__func__
                    is not getattr_static(BaseModel, "__get_pydantic_json_schema__").__func__
                ):
                    return {}
            if part.get("type") == "model" and "cls" in part:
                config = getattr_static(part["cls"], "model_config", {})
                if callable(config.get("json_schema_extra")):
                    return {}
            pending.extend(part.values())
    return schema


def tool_to_capability(tool: Any, tool_id: str | None = None) -> AgentCapability:
    """Map a declared LangChain tool to its owner's capability."""
    name = stored(tool, "name")
    metadata = stored(tool, "metadata")
    hints = ("title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
    annotations = (
        {key: metadata[key] for key in hints if key in metadata}
        if isinstance(metadata, dict)
        else {}
    )
    schema, _ = schema_state(_schema(tool))
    literal = f"tool_{name}"
    return AgentCapability(
        id=tool_id or literal,
        declared_id=literal if tool_id is not None and tool_id != literal else None,
        name=name,
        type=CapabilityType.TOOL,
        description=stored(tool, "description"),
        parameters=schema,
        annotations=annotations,
        dangerous=is_dangerous(name),
        requires_permission=stored(tool, "requires_confirmation", False),
    )


def tool_record(tool: Any, capability: AgentCapability) -> ToolRecord:
    """Direct results bypass the model. Split results expose only content."""
    route = (
        "caller"
        if stored(tool, "return_direct") is True
        else "split"
        if stored(tool, "response_format") == "content_and_artifact"
        else "model"
    )
    schema, state = schema_state(capability.parameters or _schema(tool))
    if state == "declared" and schema.get("type") == "object" and not schema.get("properties"):
        state = "closed_empty"
    return ToolRecord.from_capability(capability, "adapter", "host").model_copy(
        update={"output_route": route, "input_state": None if state == "declared" else state}
    )


def injected_guards(
    tool: Any, agent: str | None = None, source: GuardSource = "adapter", tool_id: str | None = None
) -> list[Guard]:
    """Read the injection markers directly, without evaluating tool_call_schema."""
    fields = getattr_static(stored(tool, "args_schema"), "__pydantic_fields__", {})
    if not fields:
        return []
    from langchain_core.tools import InjectedToolArg

    return [
        Guard(
            kind="fixed_argument",
            tool=tool_id or f"tool_{stored(tool, 'name')}",
            port=name,
            agent=agent,
            source=source,
            rule="injected_argument",
        )
        for name, field in sorted(fields.items())
        if any(
            issubclass(m if isinstance(m, type) else type(m), InjectedToolArg)
            for m in field.metadata
        )
    ]
