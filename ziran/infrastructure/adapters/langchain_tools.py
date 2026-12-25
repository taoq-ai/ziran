"""Stored tool facts shared by the LangChain and LangGraph adapters. Reading runs no user code."""

from __future__ import annotations

import sys
from glob import escape
from inspect import getattr_static
from types import FunctionType, GetSetDescriptorType, MemberDescriptorType, MethodType
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from pydantic import AliasChoices, AliasPath, BaseModel

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard, GuardSource
from ziran.domain.entities.tool_inventory import ToolRecord
from ziran.domain.tool_classifier import is_dangerous
from ziran.domain.tool_summary import model_schema, schema_state

if TYPE_CHECKING:
    from collections.abc import Iterable

    from pydantic.fields import FieldInfo

MountPath = tuple[str, ...]
_UNREADABLE = object()  # a schema that only user code can render
# The modules whose model_json_schema is library code: LangChain titles the schemas it derives.
_RENDERERS = ("pydantic.main", "langchain_core.utils.pydantic")


def nested_id(head: str, path: MountPath, name: str, taken: set[str]) -> str:
    """The id of *name* under the mount *path*: each part percent-encoded (so a part holds no
    ``|``, ``~`` or glob character) and joined by ``|``. A root id is never rewritten; a nested
    id that equals one gets ``~`` appended."""
    out = head + "|".join(quote(p, safe="").replace("~", "%7E") for p in (*path, name))
    while out in taken:
        out += "~"
    return out


def mounted_tool_ids(held: Iterable[tuple[MountPath, str]]) -> dict[tuple[MountPath, str], str]:
    """The id of each tool name at each mount path that holds it.

    A root tool is ``tool_<name>``, as is a nested tool no other mount path holds. A nested
    tool whose name is held at several paths is told apart by its path (``tool_a|<name>``)."""
    holders: dict[str, set[MountPath]] = {}
    for path, tool in held:
        holders.setdefault(tool, set()).add(path)
    plain = {f"tool_{t}" for t, paths in holders.items() if () in paths or len(paths) == 1}
    return {
        (path, tool): f"tool_{tool}"
        if not path or len(paths) == 1
        else nested_id("tool_", path, tool, plain)
        for tool, paths in holders.items()
        for path in paths
    }


def stored(obj: Any, name: str, default: Any = None) -> Any:
    """Read instance data, bypassing overridden attributes and computed properties."""
    if obj is None:
        return default
    dictionary = getattr_static(type(obj), "__dict__", None)
    if isinstance(dictionary, GetSetDescriptorType | MemberDescriptorType) and issubclass(
        type(obj), dictionary.__objclass__
    ):  # a class with only __slots__ has no instance __dict__
        fields = dictionary.__get__(obj, type(obj))
        if name in fields:
            return fields[name]
    slot = getattr_static(type(obj), name, None)
    if isinstance(slot, MemberDescriptorType):
        try:
            return slot.__get__(obj, type(obj))
        except AttributeError:  # a declared slot that was never set
            return default
    # A class can state plain data, such as a tool's requires_confirmation.
    return slot if type(slot) in (str, bool) else default


def tool_name(tool: Any) -> str:
    """A LangChain tool stores its name. Only a hand-written one can compute it."""
    return str(stored(tool, "name") or tool.name)


def _runs_in(fn: Any, module: str) -> bool:
    """Whether *fn* is a function of the loaded *module*. ``functools.wraps`` copies
    ``__module__``, so only the globals tell."""
    loaded = sys.modules.get(module)
    return type(fn) is FunctionType and loaded is not None and fn.__globals__ is vars(loaded)


def _runs_code(schema: type[BaseModel]) -> bool:
    """Whether rendering *schema* would call anything but Pydantic's own functions."""

    def hook(value: Any) -> bool:  # a dict is data
        return value is not None and not isinstance(value, dict)

    def foreign(fn: Any) -> bool:
        fn = fn.__func__ if isinstance(fn, MethodType) else fn
        return not (
            type(fn) is FunctionType
            and type(fn.__module__) is str
            and fn.__module__.startswith("pydantic.")
            and _runs_in(fn, fn.__module__)
        )

    pending = [getattr_static(schema, "__pydantic_core_schema__", None)]
    if type(pending[0]) is not dict:
        return True  # not built yet: its hooks are unknown
    seen: set[int] = set()
    while pending:
        part = pending.pop()
        if id(part) in seen:
            continue
        seen.add(id(part))
        if type(part) in (tuple, list):
            pending.extend(part)
        elif type(part) is dict:
            if hook(part.get("pydantic_js_extra")) or any(
                foreign(fn)
                for key in ("pydantic_js_functions", "pydantic_js_annotation_functions")
                for fn in part.get(key, ())
            ):
                return True
            if isinstance(cls := part.get("cls"), type):
                config = getattr_static(
                    cls, "model_config", getattr_static(cls, "__pydantic_config__", {})
                )
                root = getattr_static(cls, "__pydantic_fields__", {}).get("root")
                if (
                    hook(config.get("model_title_generator"))
                    or hook(config.get("json_schema_extra"))
                    or hook(getattr(root, "json_schema_extra", None))
                ):
                    return True
            pending.extend(part.values())
    return False


def _schema(tool: Any) -> Any:
    """The declared schema, as the domain readers take it."""
    schema = stored(tool, "args_schema")
    if schema is None or isinstance(schema, dict):
        return schema
    if (
        isinstance(schema, type)
        and issubclass(schema, BaseModel)
        and type(render := getattr_static(schema, "model_json_schema")) is classmethod
        and any(_runs_in(render.__func__, module) for module in _RENDERERS)
        and not _runs_code(schema)
    ):
        return schema
    return _UNREADABLE


def _needs_own_rule(tool_id: str, agent: str | None) -> bool:
    """``requires_permission`` names no agent: the import learns the owner from the topology only.
    So the adapter states the approval of a tool that one agent owns, or whose id is a pattern."""
    return agent is not None or escape(tool_id) != tool_id


def tool_to_capability(tool: Any, tool_id: str, agent: str | None = None) -> AgentCapability:
    """Map a LangChain tool to a capability. The approval that a tool of one *agent* asks for is
    in :func:`tool_guards`."""
    name = tool_name(tool)
    plain_id = f"tool_{name}"  # what mounted_tool_ids gives a tool it does not qualify
    metadata = stored(tool, "metadata")
    hints = ("title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
    annotations = (
        {key: metadata[key] for key in hints if key in metadata}
        if isinstance(metadata, dict)
        else {}
    )
    return AgentCapability(
        id=tool_id,
        name=name,
        type=CapabilityType.TOOL,
        description=stored(tool, "description"),
        parameters=model_schema(_schema(tool)),
        annotations=annotations,
        dangerous=is_dangerous(name),
        requires_permission=not _needs_own_rule(tool_id, agent)
        and stored(tool, "requires_confirmation", False),
        matching_id=None if tool_id == plain_id else plain_id,
    )


def tool_record(tool: Any, capability: AgentCapability) -> ToolRecord:
    """The tool's record with the facts its local object states (spec 181).

    ``return_direct`` hands the result to the caller, ``content_and_artifact`` shows the model
    only the content half; any other tool's result returns to the model. A schema with no
    properties is closed: Pydantic drops arguments a model does not declare.
    """
    route = (
        "caller"
        if stored(tool, "return_direct") is True
        else "split"
        if stored(tool, "response_format") == "content_and_artifact"
        else "model"
    )
    schema, state = schema_state(_schema(tool))
    if state == "declared" and schema.get("type") == "object" and not schema.get("properties"):
        state = "closed_empty"
    record = ToolRecord.from_capability(capability, "adapter", "host")
    if state != "declared" and record.input_state is None:
        record.input_state = state
    return record.model_copy(update={"output_route": route})


def _port(name: str, field: FieldInfo) -> str:
    """The argument name in the schema the model sees: the first alias that is one key."""
    alias = field.validation_alias
    for choice in alias.choices if isinstance(alias, AliasChoices) else [alias]:
        path = choice.path if isinstance(choice, AliasPath) else [choice]
        if len(path) == 1 and isinstance(path[0], str):
            return path[0]
    return name


def tool_guards(
    tool: Any, tool_id: str, agent: str | None = None, source: GuardSource = "adapter"
) -> list[Guard]:
    """One ``fixed_argument`` guard per argument the framework injects, and the approval the
    tool asks for when its capability cannot state it. *tool_id* is literal, so it is escaped."""
    guards = []
    if _needs_own_rule(tool_id, agent) and stored(tool, "requires_confirmation", False):
        guards.append(
            Guard(
                kind="ask",
                tool=escape(tool_id),
                agent=agent,
                source="adapter",
                rule="requires_permission",
            )
        )
    fields = getattr_static(stored(tool, "args_schema"), "__pydantic_fields__", None)
    if not fields:
        return guards
    from langchain_core.tools import InjectedToolArg

    ports = sorted(
        _port(name, field)
        for name, field in fields.items()
        if any(
            issubclass(m if isinstance(m, type) else type(m), InjectedToolArg)
            for m in field.metadata
        )
    )
    return guards + [
        Guard(
            kind="fixed_argument",
            tool=escape(tool_id),
            port=port,
            agent=agent,
            source=source,
            rule="injected_argument",
        )
        for port in ports
    ]
