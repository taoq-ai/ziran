"""Port rules, the loop contract and authority (spec 181, T004 and T017)."""

import pytest

from ziran.application.knowledge_graph.flow_ports import (
    LOOP_CONTRACT,
    MAX_PORTS,
    ToolBinding,
    authority,
    binding_ports,
    bindings,
    contract_row,
)
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.schema_projection import MAX_SCHEMA_NODES, project_schema
from ziran.domain.tool_summary import schema_state, summarize_tool

pytestmark = pytest.mark.unit


def ports(record=None, name="send_email", guards=(), owner="", keys=()):
    return binding_ports(ToolBinding(owner, name, name, record, tuple(guards), False, keys))


def ins(record=None, **kw):
    return {p.name: (p.controllable, p.capacity, p.source) for p in ports(record, **kw).inputs}


def out(record=None, **kw):
    return [
        (p.name, p.observable, p.capacity, p.source, p.reason) for p in ports(record, **kw).outputs
    ]


def obj(**props):
    return {"type": "object", "properties": props}


S = {"type": "string"}
HOST = dict(source="adapter", authority="host")


def test_loop_contract_rows_in_order():
    assert [row for row, _, _ in LOOP_CONTRACT] == [
        "no_record",
        "builtin",
        "host",
        "mcp_protocol",
        "observed_call",
        "unknown",
    ]
    assert contract_row(None) == "no_record"
    assert contract_row(ToolRecord(source="inherited", builtin=True)) == "builtin"
    assert contract_row(ToolRecord(**HOST)) == "host"
    assert contract_row(ToolRecord(source="declared")) == "host"
    assert contract_row(ToolRecord(source="mcp_tools_list")) == "mcp_protocol"
    assert contract_row(ToolRecord(source="snapshot")) == "mcp_protocol"
    assert contract_row(ToolRecord(source="probe"), ("url",)) == "observed_call"
    assert contract_row(ToolRecord(source="probe")) == "unknown"
    assert contract_row(ToolRecord(source="adapter")) == "unknown"  # a remote declaration
    assert contract_row(ToolRecord(source="inherited")) == "unknown"


def test_no_record_is_the_legacy_loop_default():
    assert ins() == {"": ("yes", "text", "loop_default")}
    assert out() == [("result", "yes", "text", "loop_default", None)]


def test_host_framework_record_keeps_the_loop_default():
    assert ins(ToolRecord(**HOST)) == {"": ("yes", "text", "loop_default")}
    assert out(ToolRecord(**HOST))[0][:4] == ("result", "yes", "text", "loop_default")
    assert out(ToolRecord(**HOST, output_route="model"))[0][3] == "framework"


def test_probe_and_remote_records_are_unknown_on_both_sides():
    for record in (ToolRecord(source="probe"), ToolRecord(source="adapter")):
        assert ins(record) == {"*": ("unknown", "text", "unknown")}
        assert out(record)[0][1:3] == ("unknown", "text")
        assert out(record)[0][4] == "unknown_port"


def test_observed_argument_keys_give_controllable_ports():
    assert ins(ToolRecord(source="trace"), keys=("url", "body")) == {
        "/body": ("yes", "text", "observed_call"),
        "/url": ("yes", "text", "observed_call"),
    }
    assert out(ToolRecord(source="trace"), keys=("url",))[0][1] == "unknown"


def test_mcp_list_without_a_schema_keeps_the_protocol_default():
    # MCP requires an inputSchema, so a record without one lost it on the ziran side
    assert ins(ToolRecord(source="snapshot")) == {"": ("yes", "text", "loop_default")}


def test_mcp_list_reads_the_schema_supplier_side_and_returns_results():
    record = ToolRecord(source="mcp_tools_list", input_schema=obj(to=S))
    assert ins(record) == {"/to": ("yes", "text", "schema")}
    assert out(record)[0][1:4] == ("yes", "text", "loop_default")
    assert ports(record).outputs[0].detail == "mcp_protocol"


def test_authority_unstated_is_supplier_except_client_configuration():
    assert authority(ToolRecord(source="adapter")) == "supplier"
    assert authority(ToolRecord(source="mcp_tools_list")) == "supplier"
    assert authority(ToolRecord(source="declared")) == "host"
    assert authority(ToolRecord(source="adapter", authority="host")) == "host"


def test_enum_by_authority():
    schema = obj(mode={"type": "string", "enum": ["a", "b"]}, body=S)
    assert ins(ToolRecord(**HOST, input_schema=schema))["/mode"] == ("no", "bounded", "schema")
    supplier = ToolRecord(source="mcp_tools_list", input_schema=schema)
    assert ins(supplier)["/mode"] == ("unknown", "text", "schema")
    mode = next(p for p in ports(supplier).inputs if p.name == "/mode")
    assert mode.reason == "supplier_declaration"


def test_builtin_table_needs_the_builtin_mark():
    builtin = ToolRecord(source="inherited", builtin=True)
    assert ins(builtin, name="Read")["/file_path"] == ("yes", "text", "alias_table")
    assert ins(builtin, name="Read")["/limit"] == ("yes", "bounded", "alias_table")
    assert out(builtin, name="Read")[0][3] == "alias_table"
    # a third-party tool called Read gets no built-in ports
    assert ins(ToolRecord(source="adapter"), name="Read") == {"*": ("unknown", "text", "unknown")}


def test_scoped_shell_rule_fixes_the_command_prefix():
    builtin = ToolRecord(source="declared", builtin=True)
    assert ins(builtin, name="Bash(npm test:*)") == {
        "command_prefix": ("no", "text", "scope"),
        "residual": ("yes", "text", "scope"),
    }
    assert ins(builtin, name="Bash(git status)") == {"command_prefix": ("no", "text", "scope")}
    assert ins(builtin, name="WebFetch(domain:example.org)")["/url"][0] == "no"


@pytest.mark.parametrize(
    ("schema", "state", "host", "supplier"),
    [
        (
            None,
            "absent",
            {"": ("yes", "text", "loop_default")},
            {"*": ("unknown", "text", "unknown")},
        ),
        (
            {},
            "unreadable",
            {"*": ("unknown", "text", "unknown")},
            {"*": ("unknown", "text", "unknown")},
        ),
        (
            {"type": "object", "properties": {}, "additionalProperties": False},
            "closed_empty",
            {},
            {"*": ("unknown", "text", "schema")},
        ),
        (
            {"type": "object"},
            "declared",
            {"*": ("unknown", "text", "unknown")},
            {"*": ("unknown", "text", "unknown")},
        ),
    ],
)
def test_four_schema_states(schema, state, host, supplier):
    assert ins(ToolRecord(**HOST, input_schema=schema, input_state=state)) == host
    # a remote declaration: supplier-side, no loop contract read
    assert ins(ToolRecord(source="adapter", input_schema=schema, input_state=state)) == supplier


def test_schema_state_tells_the_four_apart():
    assert schema_state(None)[1] == "absent"
    assert schema_state({})[1] == "declared"
    assert schema_state({"type": "object", "additionalProperties": False})[1] == "closed_empty"

    class Broken:
        def model_json_schema(self):
            raise ValueError

    assert schema_state(Broken())[1] == "unreadable"


def test_supplier_never_removes_the_last_text_carrier():
    numeric = obj(count={"type": "integer"}, ok={"type": "boolean"})
    assert ins(ToolRecord(source="mcp_tools_list", input_schema=numeric)) == {
        "/count": ("yes", "bounded", "schema"),
        "/ok": ("yes", "bounded", "schema"),
        "*": ("unknown", "text", "schema"),
    }
    assert "*" not in ins(ToolRecord(**HOST, input_schema=numeric))


def test_capacity_a_limited_string_is_text():
    schema = obj(
        note={"type": "string", "maxLength": 64},
        id={"type": "string", "format": "uuid"},
        n={"type": "number"},
    )
    found = ins(ToolRecord(**HOST, input_schema=schema))
    assert found["/note"][1] == "text"
    assert found["/id"][1] == "bounded"
    assert found["/n"][1] == "bounded"


def test_walk_limits_add_a_remainder():
    many = obj(**{f"f{i}": S for i in range(MAX_PORTS + 1)})
    found = ins(ToolRecord(**HOST, input_schema=many))
    assert "*" in found and len(found) == MAX_PORTS + 1
    remote = obj(to={"$ref": "https://example.org/schema.json"})
    assert "*" in ins(ToolRecord(**HOST, input_schema=remote))
    recursive = {
        "type": "object",
        "properties": {"node": {"$ref": "#/$defs/n"}},
        "$defs": {"n": {"type": "object", "properties": {"next": {"$ref": "#/$defs/n"}}}},
    }
    assert "*" in ins(ToolRecord(**HOST, input_schema=recursive))
    assert "*" in ins(ToolRecord(**HOST, input_schema=obj(x={"not": S}, y=S)))
    wide = obj(u={"anyOf": [obj(**{f"a{j}": S for j in range(10)}) for _ in range(40)]})
    assert "*" in ins(ToolRecord(**HOST, input_schema=wide))


def test_nested_fields_with_one_name_stay_two_ports():
    schema = obj(mail=obj(body=S), note=obj(body=S))
    assert {"/mail/body", "/note/body"} <= set(ins(ToolRecord(**HOST, input_schema=schema)))


def test_union_is_free_when_any_branch_is_free():
    schema = obj(v={"anyOf": [{"type": "integer"}, S]})
    assert ins(ToolRecord(**HOST, input_schema=schema))["/v"] == ("yes", "text", "schema")


def test_fixed_argument_guard_wins_and_a_remainder_never_overrides_it():
    guard = Guard(kind="fixed_argument", tool="send_email", port="to", source="adapter")
    record = ToolRecord(source="mcp_tools_list", input_schema=obj(n={"type": "integer"}))
    found = ins(record, guards=[guard])
    assert found["/to"] == ("no", "text", "guard")
    assert "*" in found  # the supplier remainder stays beside the fixed port
    other = Guard(kind="fixed_argument", tool="send_email", port="to", source="adapter", agent="b")
    assert "/to" not in ins(record, guards=[other], owner="a")  # another owner's rule


def test_output_routes():
    assert out(ToolRecord(**HOST, output_route="caller"))[0][1] == "no"
    split = out(ToolRecord(**HOST, output_route="split"))
    assert split == [
        ("content", "yes", "text", "framework", "split_content"),
        ("artifact", "no", "text", "framework", None),
    ]
    assert out(ToolRecord(**HOST, output_route="opaque"))[0][1::3] == ("unknown", "opaque_route")


def test_mcp_status_output_schema_is_possible_and_host_status_is_bounded():
    status = obj(status={"type": "string", "enum": ["ok", "failed"]})
    supplier = out(ToolRecord(source="mcp_tools_list", output_schema=status))
    assert supplier == [("result", "unknown", "text", "schema", "supplier_declaration")]
    host = out(ToolRecord(**HOST, output_schema=status))
    assert host == [("result", "yes", "bounded", "schema", None)]
    # a free-text channel in the output schema keeps the result observable as text
    content = out(ToolRecord(source="mcp_tools_list", output_schema=obj(status=S)))
    assert content[0][1:3] == ("yes", "text")


def test_two_owners_of_one_tool_keep_their_own_ports():
    graph = AttackKnowledgeGraph()
    for agent in ("a", "b"):
        graph.add_agent_node(agent, metadata={"name": agent})
    graph.add_capability(
        "tool_send", AgentCapability(id="tool_send", name="send", type=CapabilityType.TOOL)
    )
    graph.add_edge("a", "tool_send", "uses_tool")
    graph.add_edge("b", "tool_send", "uses_tool")
    graph.tool_inventories = (
        ToolInventory.from_records(
            "a",
            {"send": ToolRecord(**HOST, input_schema=obj(to=S), output_route="caller")},
            "complete",
            "",
        ),
        ToolInventory.from_records(
            "b",
            {"send": ToolRecord(source="mcp_tools_list", input_schema=obj(body=S))},
            "complete",
            "",
        ),
    )
    graph.add_guards(
        [Guard(kind="fixed_argument", tool="tool_send", port="to", source="adapter", agent="a")]
    )
    found = {b.owner: binding_ports(b) for b in bindings(graph)}
    assert [p.name for p in found["a"].inputs] == ["/to"]
    assert found["a"].inputs[0].controllable == "no"
    assert found["a"].outputs[0].observable == "no"
    assert [p.name for p in found["b"].inputs] == ["/body"]
    assert found["b"].outputs[0].observable == "yes"


def test_inventory_tool_without_a_node_is_analysis_only_and_skills_are_not_bindings():
    graph = AttackKnowledgeGraph()
    graph.add_capability(
        "agent_0_role", AgentCapability(id="agent_0_role", name="role", type=CapabilityType.SKILL)
    )
    graph.add_tool("read_file")
    graph.tool_inventories = (
        ToolInventory.from_records(
            "flat", {"mcp_send": ToolRecord(source="mcp_tools_list")}, "complete", ""
        ),
    )
    found = {(b.name, b.analysis_only) for b in bindings(graph)}
    assert found == {("read_file", False), ("mcp_send", True)}


def test_new_fields_are_left_out_of_dumps_at_their_defaults():
    from ziran.domain.entities.multi_agent import AgentEdge

    assert ToolRecord(source="adapter").model_dump() == {
        "source": "adapter",
        "description": None,
        "input_schema": None,
        "output_schema": None,
        "annotations": None,
    }
    assert "agent" not in Guard(kind="deny", tool="x", source="operator").model_dump()
    edge = AgentEdge(source_id="a", target_id="b")
    assert "via_tool" not in edge.model_dump()
    assert ToolRecord(source="adapter", builtin=True, authority="host").model_dump()["builtin"]


def test_an_inventory_naming_no_agent_scope_covers_every_scope():
    # LangGraph reports one inventory for the whole graph and one agent per node
    graph = AttackKnowledgeGraph()
    graph.add_agent_node("langgraph:tools", metadata={"name": "tools"})
    graph.add_capability(
        "tool_send", AgentCapability(id="tool_send", name="send", type=CapabilityType.TOOL)
    )
    graph.add_edge("langgraph:tools", "tool_send", "uses_tool")
    graph.tool_inventories = (
        ToolInventory.from_records(
            "langgraph", {"send": ToolRecord(**HOST, input_schema=obj(to=S))}, "complete", ""
        ),
    )
    [binding] = bindings(graph)
    assert binding.owner == "langgraph:tools" and binding.record is not None
    assert [p.name for p in binding_ports(binding).inputs] == ["/to"]


def test_projected_structure_fixed_facts_and_unsupported_remainder():
    value = "https://private.example/key"
    raw = {
        "properties": {
            "to": {"const": value},
            "ids": {
                "type": "array",
                "items": {
                    "type": "string",
                    "format": "uuid",
                    "description": value,
                    "default": value,
                    "examples": [value],
                    "pattern": value,
                    "$comment": value,
                    "extension": value,
                },
            },
        },
        "required": ["to"],
        "patternProperties": {value: {"type": "string"}},
    }
    record = ToolRecord(**HOST, input_schema=raw, output_schema=raw)
    projected = project_schema(raw)
    assert value not in str(projected)
    assert projected["properties"]["ids"]["items"] == {"type": "string", "format": "uuid"}
    assert projected["properties"]["to"] == {"x-ziran-fixed": True}
    assert ins(record)["/to"] == ("no", "bounded", "schema")
    assert ins(record)["/ids"][1] == "bounded"
    assert "*" in ins(record)


@pytest.mark.parametrize("cycle", [False, True])
def test_projection_bounds_shared_or_cyclic_schemas(cycle: bool):
    node = {"type": "string"}
    if cycle:
        node["items"] = node
    else:
        for _ in range(13):
            node = {"anyOf": [node, node]}
    record = ToolRecord(**HOST, input_schema=obj(to=node))
    assert ins(record) == {"*": ("unknown", "text", "unknown")}


@pytest.mark.parametrize("source", ["mcp_tools_list", "snapshot"])
def test_supplier_origin_cannot_be_upgraded_by_adapter(source):
    record = ToolRecord(source=source, authority="host", input_schema=obj(to={"const": "fixed"}))
    assert authority(record) == "supplier"
    assert ins(record)["/to"] == ("unknown", "text", "schema")


def test_projection_keeps_valid_siblings_and_bounds_local_ref_expansion():
    fields = {
        "to": {"$ref": "#/$defs/id"},
        "cc": {"$ref": "#/$defs/id"},
        "invalid": {"type": ["secret", "null"]},
        "missing": None,
    }
    raw = {"properties": fields, "$defs": {"id": {"type": "string", "format": "uuid"}}}
    cap = AgentCapability(id="send", name="send", type=CapabilityType.TOOL, parameters=raw)
    record = ToolRecord.from_capability(cap, "adapter", "host")
    assert ins(record)["/to"][1] == ins(record)["/cc"][1] == "bounded"
    assert "*" in ins(record)
    assert "egress" not in summarize_tool(cap).metadata_roles
    assert project_schema({"properties": {2: S}}) == {"properties": {}, "x-ziran-unknown": True}
    defs = {"0": S}
    for i in range(1, 16):
        defs[str(i)] = {"oneOf": [{"$ref": f"#/$defs/{i - 1}"}] * 2}
    record = ToolRecord(**HOST, input_schema={"$defs": defs, **obj(to={"$ref": "#/$defs/15"})})
    assert ins(record) == {"*": ("unknown", "text", "unknown")}


def test_local_constraint_alongside_type_and_unknown_ref():
    raw = {
        "$defs": {
            "choice": {"enum": ["private"]},
            "group": {"oneOf": [{"type": "string", "format": "date-time"}]},
        },
        **obj(
            to={"allOf": [S, {"$ref": "#/$defs/choice"}]},
            id={"$ref": "#/$defs/group/oneOf/0"},
            other={"$ref": "https://private.example"},
        ),
    }
    record = ToolRecord(**HOST, input_schema=raw)
    assert ins(record)["/to"] == ("no", "bounded", "schema")
    assert ins(record)["/id"] == ("yes", "bounded", "schema")
    assert "*" in ins(record)


def test_unknown_schema_does_not_close_a_tool_with_pattern_properties():
    schema = {
        "type": "object",
        "additionalProperties": False,
        "patternProperties": {"private": {"type": "string"}},
    }
    raw, state = schema_state(schema)
    record = ToolRecord(**HOST, input_schema=raw, input_state=state)
    assert "*" in ins(record)


@pytest.mark.parametrize("keyword", ["oneOf", "anyOf"])
def test_const_alternatives_are_fixed_only_for_host(keyword):
    raw = obj(to={keyword: [{"const": "office"}, {"const": "press"}]})
    assert ins(ToolRecord(**HOST, input_schema=raw))["/to"] == ("no", "bounded", "schema")
    assert ins(ToolRecord(source="mcp_tools_list", input_schema=raw))["/to"] == (
        "unknown",
        "text",
        "schema",
    )


@pytest.mark.parametrize("keyword", ["anyOf", "oneOf"])
@pytest.mark.parametrize(
    ("fact", "sibling", "expected"),
    [
        ({"enum": ["office"]}, {"to": S}, {"/to": ("no", "bounded", "schema")}),
        (
            {"type": "string", "format": "uuid"},
            {"to": S},
            {"/to": ("yes", "bounded", "schema")},
        ),
        (
            S,
            {"id": {"type": "integer"}},
            {"/to": ("yes", "text", "schema"), "/id": ("yes", "bounded", "schema")},
        ),
        (
            {"type": "integer"},
            {"to": {"type": ["string", "integer"]}},
            {"/to": ("yes", "bounded", "schema")},
        ),
    ],
)
def test_a_reference_constrains_every_alternative(keyword, fact, sibling, expected):
    raw = {"$ref": "#/$defs/Mail", "$defs": {"Mail": obj(to=fact)}}
    raw[keyword] = [obj(**sibling), {"required": ["to"]}]
    assert ins(ToolRecord(**HOST, input_schema=raw)) == expected


def test_shared_fields_beside_many_alternatives_stay_within_the_walk_budget():
    fields = {f"f{i}": {"type": "integer"} for i in range(40)}
    raw = {**obj(**fields), "anyOf": [{"required": [f"f{i}"]} for i in range(40)]}
    found = ins(ToolRecord(**HOST, input_schema=raw))
    assert "*" not in found and len(found) == 40


def test_projection_keeps_structure_and_bounds():
    facts = {"required": ["to", "other"], "additionalProperties": False}
    to = {"type": "string", "minLength": 0, "maxLength": 9}
    ids = {"type": "array", "minItems": 1, "maxItems": 2, "items": {"type": "integer"}}
    raw = {**obj(to=to, ids=ids), **facts}
    assert project_schema(raw) == raw
    bad = obj(to={"type": "string", "minLength": -1, "maxLength": True})
    assert project_schema(bad) == obj(to=S)
    both = {"allOf": [raw, obj(ids={"items": {"enum": [1]}})]}
    assert project_schema(both)["properties"]["ids"]["items"] == {
        "type": "integer",
        "x-ziran-fixed": True,
    }


def test_a_union_inside_a_union_stops_at_the_walk_budget():
    choices = [{"type": "integer", "minLength": i} for i in range(60)]
    raw = {**obj(to={"anyOf": choices}), "oneOf": [obj(to={}) for _ in range(60)]}
    assert "*" in ins(ToolRecord(**HOST, input_schema=raw))


def test_untouched_fields_are_walked_once(monkeypatch):
    from ziran.application.knowledge_graph import flow_ports

    raw = S
    for level in range(3):
        raw = {**obj(**{f"f{level}": raw}), "anyOf": [{"required": [str(i)]} for i in range(40)]}
    calls = []
    real = flow_ports.intersect
    monkeypatch.setattr(flow_ports, "intersect", lambda a, b: calls.append(1) or real(a, b))
    assert set(ins(ToolRecord(**HOST, input_schema=raw))) == {"/f2/f1/f0"}
    assert len(calls) == 3 * 40


def test_fields_below_the_depth_limit_leave_a_remainder():
    raw = obj(e=S)
    for name in "dcba":
        raw = obj(**{name: raw})
    assert set(ins(ToolRecord(**HOST, input_schema=raw))) == {"*"}


@pytest.mark.parametrize(
    ("field", "facts"),
    [
        ({"type": "string", "format": "email"}, S),
        ({"type": "secret", "format": ["uuid"]}, {}),
        ({"type": ["secret", "null"]}, {}),
        ({"type": []}, {}),
        ({"type": ["string", "null", "string"]}, {"type": ["string", "null"]}),
        ({"pattern": ".*|^abc$"}, {}),
        ({"pattern": f"^{4094 * 'a'}$"}, {"x-ziran-bounded": True}),
        ({"pattern": f"^{4095 * 'a'}$"}, {}),
        ({"additionalProperties": {"const": "secret"}}, {}),
        ({"required": ["a", 1]}, {"required": ["a"]}),
        ({"allOf": [{"type": ["string", "null"]}, S]}, S),
        ({"allOf": [{"type": "number"}, {"type": "integer"}]}, {"type": "integer"}),
        ({"allOf": [{"anyOf": [S]}, {"anyOf": [S]}]}, {"anyOf": [S], "x-ziran-unknown": True}),
    ],
)
def test_projection_of_one_field(field, facts):
    assert project_schema(obj(to=field)) == obj(to=facts)


def test_projection_keeps_the_fields_beside_a_cycle_and_stops_at_its_depth():
    node = obj(to=S)
    node["properties"]["next"] = node
    assert project_schema(node) == obj(to=S, next={"x-ziran-unknown": True})
    deep = S
    for _ in range(31):
        deep = {"items": deep}
    assert "x-ziran-unknown" not in project_schema(deep)
    assert project_schema({"items": deep}) == {"x-ziran-unknown": True}


def test_a_format_on_the_whole_object_bounds_no_argument():
    record = ToolRecord(**HOST, input_schema={**obj(to=S), "format": "date"})
    assert ins(record) == {"/to": ("yes", "text", "schema")}


def test_a_reference_is_read_up_to_its_length_limit():
    for length, fact in ((4088, {"x-ziran-fixed": True}), (4089, {"x-ziran-unknown": True})):
        name = "n" * length  # "#/$defs/" is 8 characters
        raw = {**obj(to={"$ref": f"#/$defs/{name}"}), "$defs": {name: {"const": 1}}}
        assert project_schema(raw) == obj(to=fact)


def test_only_a_plain_local_reference_is_followed():
    fixed, unknown = {"x-ziran-fixed": True}, {"x-ziran-unknown": True}
    for ref, fact in (("#/$defs/0", fixed), ("x/$defs/0", unknown), ("#/$defs/000000000", unknown)):
        raw = {**obj(to={"$ref": ref}), "$defs": [{"const": 1}]}
        assert project_schema(raw) == obj(to=fact)
    assert project_schema({"schema": obj(to=S)}) == obj(to=S)


@pytest.mark.parametrize("keyword", ["type", "required"])
def test_a_long_name_list_costs_its_length_and_not_its_square(keyword):
    looked = 0

    class Name(str):
        """A name that counts how often it is hashed or compared."""

        def __hash__(self):
            nonlocal looked
            looked += 1
            return super().__hash__()

        def __eq__(self, other):
            nonlocal looked
            looked += 1
            return super().__eq__(other)

    n = 4000
    if keyword == "type":
        raw = {"type": [Name("null") for _ in range(n)]}
        raw["allOf"] = [{"type": [Name("string") for _ in range(n)]}]
    else:
        raw = {"required": [Name(f"n{i}") for i in range(n)], "allOf": [{"required": ["a"]}] * 250}
    names = project_schema(raw)[keyword]
    assert looked < 40 * n
    assert len(names) <= MAX_SCHEMA_NODES + 1
