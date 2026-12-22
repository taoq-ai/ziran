"""Bindings and their ports: what the model can read from a tool and fill into it (spec 181).

A binding is one use of a tool by one owner (an agent scope, ``""`` for the flat scope). Its
in-ports say whether the model can fill an argument, its out-ports whether the model can read a
result. The rules and the ``LOOP_CONTRACT`` table are in ``specs/181-handoff-edges/data-model.md``;
the first rule that applies wins. Schema ports are cached by schema and authority; the per-owner
overlay (route, guards, built-in table) is never cached, so two owners of one tool keep their
own facts.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Literal

from ziran.application.knowledge_graph.graph import NodeType
from ziran.application.knowledge_graph.guards import guard_matches
from ziran.application.knowledge_graph.trifecta import tool_scopes
from ziran.domain.entities.capability import CapabilityType
from ziran.domain.entities.chain_flow import Capacity, InPort, OutPort, PortKind, PortStatus
from ziran.domain.entities.tool_inventory import ToolRecord
from ziran.domain.schema_projection import MAX_SCHEMA_NODES, intersect, project_schema
from ziran.domain.tool_aliases import BUILTIN_PORTS, shell_command
from ziran.domain.tool_summary import _CONTENT, _PATHS, CODE_FIELDS, DESTINATION_FIELDS
from ziran.domain.tool_words import tokens

if TYPE_CHECKING:
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.chain_fact import Authority, DemotionReason
    from ziran.domain.entities.guard import Guard
    from ziran.domain.entities.tool_inventory import SchemaState

MAX_PORTS = 64
MAX_DEPTH = 4
REMAINDER = "*"
_NOT_BINDINGS = frozenset({CapabilityType.SKILL})

ContractRow = Literal["no_record", "builtin", "host", "mcp_protocol", "observed_call", "unknown"]

#: Which default a binding gets when no schema, route or table decides (owner decision 1), read
#: top to bottom: row, then (in-side, out-side) as (status, source, detail). A schema, when the
#: record has one, decides the in-side first; ``"keys"`` is one port per observed argument key.
LOOP_CONTRACT: tuple[
    tuple[ContractRow, tuple[PortStatus, str, str], tuple[PortStatus, str, str]], ...
] = (
    ("no_record", ("yes", "loop_default", ""), ("yes", "loop_default", "")),
    ("builtin", ("yes", "alias_table", ""), ("yes", "alias_table", "")),
    ("host", ("yes", "loop_default", ""), ("yes", "loop_default", "")),
    # MCP requires an inputSchema: a listed tool without one on its record lost it here
    (
        "mcp_protocol",
        ("yes", "loop_default", "mcp_protocol"),
        ("yes", "loop_default", "mcp_protocol"),
    ),
    ("observed_call", ("yes", "observed_call", "keys"), ("unknown", "unknown", "")),
    ("unknown", ("unknown", "unknown", ""), ("unknown", "unknown", "")),
)
_CONTRACT = {row: (inside, outside) for row, inside, outside in LOOP_CONTRACT}


@dataclass(frozen=True)
class ToolBinding:
    owner: str  # agent scope id; "" for the flat scope
    name: str  # the tool's own name
    node_id: str | None  # knowledge-graph id; None for an analysis-only binding
    record: ToolRecord | None  # None: no provenance (a hand-built graph, an old checkpoint)
    guards: tuple[Guard, ...]
    analysis_only: bool
    observed_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class BindingPorts:
    inputs: tuple[InPort, ...]  # fixed ports included, with controllable "no"
    outputs: tuple[OutPort, ...]


def authority(record: ToolRecord | None) -> Authority:
    """The record's authority; unstated is supplier-side, except client configuration."""
    if record is None:
        return "host"
    if record.authority is not None:
        return record.authority
    return "host" if record.source == "declared" else "supplier"


def contract_row(record: ToolRecord | None, observed_keys: tuple[str, ...] = ()) -> ContractRow:
    if record is None:
        return "no_record"
    if record.builtin:
        return "builtin"
    if record.source in ("mcp_tools_list", "snapshot"):
        return "mcp_protocol"
    if record.source in ("probe", "trace"):
        return "observed_call" if observed_keys else "unknown"
    if authority(record) == "host" and record.source in ("adapter", "declared"):
        return "host"
    return "unknown"


def port_kind(pointer: str) -> PortKind:
    last = pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~").lower()
    words = set(tokens(last))
    if last in DESTINATION_FIELDS or words & (DESTINATION_FIELDS - {"to", "cc"}):
        return "destination"
    if words & CODE_FIELDS:
        return "code"
    if words & _PATHS:
        return "path"
    if words & _CONTENT:
        return "payload"
    return "other"


def _escape(name: str) -> str:
    return name.replace("~", "~0").replace("/", "~1")


def schema_state_of(schema: dict[str, Any] | None, stated: SchemaState | None) -> SchemaState:
    if stated is not None:
        return stated
    return "declared" if schema is not None else "absent"


class _Walk:
    """Leaves of a projected schema as pointer -> class ("free", "bounded", "enum")."""

    def __init__(self) -> None:
        self.leaves: dict[str, str] = {}
        self.seen: dict[tuple[str, int], Any] = {}  # holds each node, so no id is reused
        self.overflow = False

    def walk(self, node: Any, pointer: str, depth: int) -> None:
        if (pointer, id(node)) in self.seen:
            return  # a field that several alternatives leave alone counts once
        self.seen[pointer, id(node)] = node
        if len(self.seen) > MAX_SCHEMA_NODES or depth > MAX_DEPTH:
            self.overflow = True
            return
        if "x-ziran-unknown" in node:
            self.overflow = True
            if len(node) == 1:
                return
        if "x-ziran-fixed" in node:
            self._leaf(pointer, "enum")
            return
        if pointer and ("format" in node or "x-ziran-bounded" in node):
            self._leaf(pointer, "bounded")
            return
        options = [o for key in ("anyOf", "oneOf") for o in node.get(key, ())]
        if options:
            common = {k: v for k, v in node.items() if k not in ("anyOf", "oneOf")}
            for option in options:  # what the node itself states holds in every alternative
                self.walk(intersect(common, option), pointer, depth)
            return
        properties = node.get("properties")
        if isinstance(properties, dict) and properties:
            for name, field in properties.items():
                self.walk(field, f"{pointer}/{_escape(str(name))}", depth + 1)
            return
        if node.get("type") == "array" or "items" in node:
            self.walk(node.get("items", {}), pointer, depth)
            return
        if not pointer:
            return  # the root itself is not an argument
        self._leaf(pointer, _classify(node))

    def _leaf(self, pointer: str, cls: str) -> None:
        rank = {"enum": 0, "bounded": 1, "free": 2}
        if rank[cls] >= rank.get(self.leaves.get(pointer, "enum"), 0):
            self.leaves[pointer] = cls  # free in any branch is free
        if len(self.leaves) > MAX_PORTS:
            self.overflow = True


def _classify(field: dict[str, Any]) -> str:
    kind = field.get("type")
    kinds = set(kind) if isinstance(kind, list) else {kind}
    if kinds <= {"boolean", "number", "integer", "null"}:
        return "bounded"
    return "free"  # an ordinary string, or a field that accepts anything


def _remainder(source: str = "unknown", reason: DemotionReason = "unknown_port") -> InPort:
    return InPort(
        name=REMAINDER,
        kind="other",
        controllable="unknown",
        capacity="text",
        source=source,  # type: ignore[arg-type]
        authority="supplier",
        reason=reason,
    )


@lru_cache(maxsize=1024)
def _schema_ports(
    serialized: str, state: SchemaState, side: Authority
) -> tuple[InPort, ...] | None:
    """In-port rules 4 to 10; None when no schema decides (rule 11)."""
    if state == "absent":
        return None
    if state == "unreadable":
        return (_remainder(),)
    schema = json.loads(serialized)
    if state == "closed_empty" and "x-ziran-unknown" not in schema:
        return () if side == "host" else (_remainder("schema", "supplier_declaration"),)
    walk = _Walk()
    walk.walk(schema, "", 0)
    ports = []
    for pointer, cls in sorted(walk.leaves.items())[:MAX_PORTS]:
        if cls == "enum":
            status: PortStatus = "no" if side == "host" else "unknown"
            capacity: Capacity = "bounded" if side == "host" else "text"
        else:
            status, capacity = "yes", "bounded" if cls == "bounded" else "text"
        ports.append(
            InPort(
                name=pointer,
                kind=port_kind(pointer),
                controllable=status,
                capacity=capacity,
                source="schema",
                authority=side,
                reason="supplier_declaration" if status == "unknown" else None,
            )
        )
    if walk.overflow or not walk.leaves:
        ports.append(_remainder())  # an open empty schema, a walk limit, an unsupported keyword
    elif side == "supplier" and not any(p.capacity == "text" for p in ports):
        ports.append(_remainder("schema", "supplier_declaration"))
    return tuple(ports)


def _bounded_only(schema: dict[str, Any] | None) -> bool:
    if not isinstance(schema, dict):
        return False
    walk = _Walk()
    walk.walk(project_schema(schema), "", 0)
    return bool(walk.leaves) and not walk.overflow and "free" not in walk.leaves.values()


def _contract_inputs(
    row: ContractRow, record: ToolRecord | None, observed_keys: tuple[str, ...]
) -> tuple[InPort, ...]:
    status, source, detail = _CONTRACT[row][0]
    if detail == "keys":
        return tuple(
            InPort(
                name="/" + _escape(key[:64]),
                kind=port_kind(key),
                controllable="yes",
                capacity="text",
                source="observed_call",
                authority="host",
            )
            for key in sorted(observed_keys)
        )
    if status == "unknown":
        return (_remainder(),)
    return (
        InPort(
            name="",
            kind="other",
            controllable=status,
            capacity="text",
            source=source,  # type: ignore[arg-type]
            authority=authority(record) if record else "host",
            detail=detail,
        ),
    )


def _builtin_inputs(name: str) -> tuple[InPort, ...] | None:
    table = BUILTIN_PORTS.get(name.split("(", 1)[0])
    if table is None:
        return None
    ports = [
        InPort(
            name="/" + arg,
            kind=port_kind(arg),
            controllable="yes",
            capacity="bounded" if bounded else "text",
            source="alias_table",
            authority="host",
        )
        for arg, bounded in table.items()
    ]
    base, _, spec = name.partition("(")
    spec = spec.removesuffix(")")
    if shell_command(name) is not None and spec.strip(" *:"):
        # in-port rule 2: a scoped shell rule fixes the command prefix
        residual = spec.endswith("*")
        ports = [
            InPort(
                name="command_prefix",
                kind="code",
                controllable="no",
                capacity="text",
                source="scope",
                authority="host",
            )
        ]
        if residual:
            ports.append(
                InPort(
                    name="residual",
                    kind="code",
                    controllable="yes",
                    capacity="text",
                    source="scope",
                    authority="host",
                )
            )
    elif base == "WebFetch" and spec.startswith("domain:") and spec[7:].strip(" *"):
        ports = [
            p.model_copy(update={"controllable": "no", "source": "scope"})
            if p.name == "/url"
            else p
            for p in ports
        ]
    return tuple(ports)


def _out(
    status: PortStatus,
    source: str,
    side: Authority,
    *,
    name: str = "result",
    capacity: Capacity = "text",
    detail: str = "",
    reason: DemotionReason | None = None,
) -> OutPort:
    if status == "unknown" and reason is None:
        reason = "supplier_declaration" if source == "schema" else "unknown_port"
    return OutPort(
        name=name,
        observable=status,
        capacity=capacity,
        source=source,  # type: ignore[arg-type]
        authority=side,
        detail=detail,
        reason=reason,
    )


def _outputs(record: ToolRecord | None, row: ContractRow, name: str) -> tuple[OutPort, ...]:
    route = record.output_route if record else None
    if route == "caller":
        return (_out("no", "framework", "host"),)
    if route == "split":
        return (
            _out("yes", "framework", "host", name="content", reason="split_content"),
            _out("no", "framework", "host", name="artifact"),
        )
    if route == "opaque":
        return (_out("unknown", "framework", "host", reason="opaque_route"),)
    if row == "builtin" and name.split("(", 1)[0] in BUILTIN_PORTS:
        return (_out("yes", "alias_table", "host"),)
    side = authority(record)
    if record is not None and _bounded_only(record.output_schema):
        if side == "supplier":
            return (_out("unknown", "schema", "supplier"),)
        return (_out("yes", "schema", "host", capacity="bounded"),)
    status, source, detail = _CONTRACT[row][1]
    if row == "host" and route == "model":
        source = "framework"
    return (_out(status, source, side if record else "host", detail=detail),)


def binding_ports(binding: ToolBinding) -> BindingPorts:
    """The ports of one binding: schema rules, then the per-owner overlay."""
    record = binding.record
    row = contract_row(record, binding.observed_keys)
    inputs: tuple[InPort, ...] | None = None
    if row == "builtin":
        inputs = _builtin_inputs(binding.name)
    if inputs is None and record is not None:
        state = schema_state_of(record.input_schema, record.input_state)
        inputs = _schema_ports(
            json.dumps(project_schema(record.input_schema or {}), sort_keys=True),
            state,
            authority(record),
        )
    if inputs is None:
        inputs = _contract_inputs(row, record, binding.observed_keys)
    return BindingPorts(_fix(inputs, binding), _outputs(record, row, binding.name))


def _fix(inputs: tuple[InPort, ...], binding: ToolBinding) -> tuple[InPort, ...]:
    """In-port rule 1: a ``fixed_argument`` guard for this owner, tool and port wins."""
    fixed = {
        "/" + _escape(g.port)
        for g in binding.guards
        if g.kind == "fixed_argument" and g.port and g.applies_to(binding.owner)
    }
    if not fixed:
        return inputs
    by_name = {p.name: p for p in inputs}
    out = [p for p in inputs if p.name not in fixed]
    for name in sorted(fixed):
        old = by_name.get(name)
        out.append(
            InPort(
                name=name,
                kind=port_kind(name),
                controllable="no",
                capacity=old.capacity if old else "text",
                source="guard",
                authority="host",
            )
        )
    return tuple(sorted(out, key=lambda p: p.name))


def _tool_name(graph: AttackKnowledgeGraph, node: str) -> str:
    data = graph.graph.nodes[node].get("data")
    if isinstance(data, dict) and isinstance(data.get("name"), str):
        return str(data["name"])
    return node


def binding_nodes(graph: AttackKnowledgeGraph) -> list[str]:
    """Tool nodes that can be bound: tools, and capabilities that are not skills."""
    nodes = []
    for node, data in graph.graph.nodes(data=True):
        kind = data.get("node_type")
        if kind == NodeType.TOOL:
            nodes.append(node)
        elif kind == NodeType.CAPABILITY:
            cap = data.get("data")
            if not (isinstance(cap, dict) and cap.get("type") in _NOT_BINDINGS):
                nodes.append(node)
    return nodes


def owner_of_inventory(graph: AttackKnowledgeGraph, agent: str, owners: set[str]) -> str:
    """The agent scope an inventory belongs to: by node id, then by the node's name."""
    if agent in owners:
        return agent
    for owner in sorted(owners):
        if owner and graph.graph.nodes[owner].get("name") == agent:
            return owner
    return ""


def bindings(graph: AttackKnowledgeGraph, tool_ids: list[str] | None = None) -> list[ToolBinding]:
    """One binding per (owner, tool name): inventory records first, then uncovered tool nodes."""
    tool_ids = binding_nodes(graph) if tool_ids is None else tool_ids
    scopes = {owner or "": tools for owner, tools in tool_scopes(graph, tool_ids)}
    records: dict[str, dict[str, ToolRecord]] = {}
    for inv in graph.tool_inventories:
        owner = owner_of_inventory(graph, inv.agent, set(scopes))
        for name, rec in inv.records.items():
            records.setdefault(owner, {}).setdefault(name, rec)
    known = {_tool_name(graph, t) for t in tool_ids} | set(tool_ids)
    shared = records.get("", {})  # an inventory that names no agent scope covers them all
    result = []
    for owner in sorted(scopes):
        own = records.get(owner, {})
        seen: set[str] = set()
        for node in scopes[owner]:
            name = _tool_name(graph, node)
            record: ToolRecord | None = own.get(name, own.get(node))
            if record is None:
                record = shared.get(name, shared.get(node))
            seen.update((name, node))
            result.append(_bind(graph, owner, name, node, record))
        for name, listed in sorted(own.items()):
            if name not in seen and name not in known:
                result.append(_bind(graph, owner, name, None, listed))
    return result


def _bind(
    graph: AttackKnowledgeGraph, owner: str, name: str, node: str | None, record: ToolRecord | None
) -> ToolBinding:
    if record is None and node:
        # Some adapters only supply capabilities. An unreadable input still overrides
        # the loop default even when the adapter has no inventory.
        data = graph.graph.nodes[node].get("data")
        if isinstance(data, dict) and (data.get("input_state") or data.get("output_state")):
            record = ToolRecord(
                source="adapter",
                input_schema=data.get("parameters") or None,
                output_schema=data.get("output_schema"),
                input_state=data.get("input_state"),
                output_state=data.get("output_state"),
            )
    target = node or name
    guards = tuple(g for g in graph.guards if g.applies_to(owner) and guard_matches(g, target))
    # argument keys a trace recorded for the tool (spec 181, FR-006)
    keys = tuple(graph.graph.nodes[node].get("observed_keys", ())) if node else ()
    return ToolBinding(owner, name, node, record, guards, node is None, keys)
