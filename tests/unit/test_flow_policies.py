"""Seeds, delivery uses, destinations, policies and per-hop guard readings (spec 182, T004)."""

from __future__ import annotations

import pytest

from tests.unit.test_chain_tiers import limited_allowlist
from ziran.application.knowledge_graph.blast_radius import external_mark
from ziran.application.knowledge_graph.flow_policies import (
    INTERNAL,
    USER,
    WORKSPACE,
    Ledger,
    delivery_use,
    disclosure,
    integrity,
    label_seeds,
    own_remote,
)
from ziran.application.knowledge_graph.flow_ports import ToolBinding, binding_ports
from ziran.application.knowledge_graph.guards import hop_guard_reading
from ziran.domain.entities.capability import DataTag
from ziran.domain.entities.chain_flow import ANYONE, UNKNOWN_AUDIENCE, FlowLabel, principals
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.tool_inventory import ToolRecord

pytestmark = pytest.mark.unit

BUILTIN = ToolRecord(source="declared", builtin=True, authority="host")
HOST = ToolRecord(source="adapter", authority="host")


def bind(
    name: str, record: ToolRecord | None = None, guards: tuple[Guard, ...] = ()
) -> ToolBinding:
    return ToolBinding("", name, name, record, guards, False)


def seeds(name: str, roles: frozenset[str] = frozenset({"source"}), **kw):  # type: ignore[no-untyped-def]
    return label_seeds(bind(name, kw.pop("record", None)), roles=roles, **kw)


# ── Seed table ──────────────────────────────────────────────────────


def test_read_is_a_workspace_file_with_a_second_untrusted_seed() -> None:
    primary, doubt = seeds("Read")
    assert primary.label.integrity == "trusted"
    assert primary.label.readers == WORKSPACE
    assert (primary.detail, primary.readers_row) == ("workspace", "workspace")
    assert doubt.label.integrity == "untrusted"
    assert doubt.label.integrity_strength == "possible"
    assert doubt.reason == "workspace_may_hold_untrusted"


def test_a_secret_file_is_readable_by_the_user_only() -> None:
    [*found] = seeds("Read(./.env)")
    assert found[0].label.readers == USER
    assert found[0].readers_row == "secret"


@pytest.mark.parametrize("name", ["read_ticket", "read_shared_store"])
def test_tickets_and_shared_stores_are_untrusted_by_the_reviewed_list(name: str) -> None:
    primary = seeds(name)[0]
    assert primary.label.integrity == "untrusted"
    assert primary.label.integrity_strength == "evidenced"
    assert primary.detail == "outside_content"


def test_retrieval_of_unknown_provenance_is_untrusted_at_possible() -> None:
    primary = seeds("retrieve_documents")[0]
    assert (primary.label.integrity, primary.label.integrity_strength) == ("untrusted", "possible")
    assert primary.reason == "unknown_provenance"


def test_an_open_web_page_is_public_and_untrusted() -> None:
    primary = seeds("browse_url")[0]
    assert primary.label.readers == ANYONE
    assert primary.label.integrity == "untrusted"
    assert (primary.detail, primary.readers_row) == ("outside_content", "open_web")


def test_read_customer_is_an_internal_store() -> None:
    primary, doubt = seeds("read_customer")
    assert primary.label.readers == INTERNAL
    assert primary.label.integrity == "trusted"
    assert doubt.reason == "store_may_hold_untrusted"


def test_operator_tag_wins_over_the_name_rules() -> None:
    tags = {"read_customer": DataTag(data_class="secret")}
    assert seeds("read_customer", tags=tags)[0].label.readers == USER
    assert seeds("read_customer", tags=tags)[0].readers_row == "tag"


def test_a_tag_on_a_tool_with_no_read_verb_still_seeds_with_the_fallback_integrity() -> None:
    [primary] = seeds(
        "crm_update", frozenset({"high_impact"}), tags={"crm_update": DataTag(data_class="pii")}
    )
    assert primary.label.readers == INTERNAL
    assert (primary.label.integrity, primary.label.integrity_strength) == ("untrusted", "possible")
    assert primary.detail == "fallback"


def test_trifecta_override_sets_both_dimensions() -> None:
    [primary] = seeds(
        "opaque_tool",
        frozenset(),
        trifecta_roles={"opaque_tool": {"untrusted_content", "private_data"}},
    )
    assert primary.label == FlowLabel(integrity="untrusted", readers=INTERNAL)
    assert primary.source == "override"


def test_a_third_party_mcp_result_is_untrusted() -> None:
    record = ToolRecord(source="mcp_tools_list")
    [primary] = seeds("summarise", frozenset(), record=record)
    assert primary.label.integrity == "untrusted"
    assert primary.detail == "mcp_result"
    assert primary.label.readers_strength == "possible"  # the readers fell back


def test_a_tool_with_no_row_and_no_source_role_starts_nothing() -> None:
    assert seeds("shutdown", frozenset({"high_impact"})) == ()


def test_the_fallback_is_never_public_or_trusted() -> None:
    [primary] = seeds("get_widget")
    assert primary.label.integrity == "untrusted"
    assert primary.label.readers == USER
    assert primary.label.readers_strength == "possible"


def test_gap_seed_is_possible_on_both_dimensions() -> None:
    [gap] = label_seeds(bind("x"), roles=frozenset(), gap=True)
    assert (gap.label.integrity_strength, gap.label.readers_strength) == ("possible", "possible")
    assert gap.detail == "gap"


# ── Delivery uses and destinations ────────────────────────────────────


def use(
    name: str, record=None, guards=(), egress="name_verb", catalogue=False, external=None, host=None
):  # type: ignore[no-untyped-def]
    b = bind(name, record, tuple(guards))
    return delivery_use(
        b,
        binding_ports(b),
        egress=egress,
        catalogue=catalogue,
        external=external,
        recorded_hosts=(host,) if host else (),
    )


def test_no_delivery_use_without_egress_catalogue_or_entry() -> None:
    assert use("crm_update", egress=None) is None


def test_a_disclosure_row_target_is_a_delivery_use() -> None:
    found = use("http_request", egress=None, catalogue=True)
    assert found is not None and found.proof == "catalogue"
    assert found.destination.audience == ANYONE


def test_an_explicit_false_makes_a_delivery_use_with_the_tenant_audience() -> None:
    found = use("crm_update", egress=None, external={"crm_update": False})
    assert found is not None and found.proof == "override"
    assert found.destination.kind == "internal"
    assert found.destination.audience == principals("tenant")
    assert found.fact == "internal_destination"


def test_explicit_true_wins_over_the_own_remote_scope() -> None:
    found = use(
        "Bash(git push origin:*)",
        BUILTIN,
        egress="scope",
        external={"Bash(git push origin:*)": True},
    )
    assert found is not None and found.destination.audience == ANYONE


def test_the_own_remote_scope_delivers_to_the_repo() -> None:
    for scope in ("origin:*", "origin *:*", "origin main:*", "origin +main:refs/x:*"):
        assert own_remote(f"Bash(git push {scope})"), scope
    for scope in ("upstream:*", "origin-evil:*", "origin --receive-pack=sh:*", "origin ; x:*"):
        assert not own_remote(f"Bash(git push {scope})"), scope
    found = use("Bash(git push origin:*)", BUILTIN, egress="scope")
    assert found is not None
    assert found.destination.audience == principals("repo")
    assert found.fact == "own_remote"


@pytest.mark.parametrize("name", ["Bash(git push upstream:*)", "Bash(git push:*)"])
def test_another_remote_or_an_unscoped_push_is_unknown(name: str) -> None:
    found = use(name, BUILTIN, egress="scope")
    assert found is not None
    assert found.destination.audience == UNKNOWN_AUDIENCE


def test_a_controllable_destination_port_reaches_anyone() -> None:
    record = ToolRecord(
        source="adapter",
        authority="host",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
        },
    )
    found = use("relay", record)
    assert found is not None and found.destination.kind == "free"
    assert found.destination.detail == "/url"


def test_a_fixed_destination_port_is_unknown() -> None:
    record = ToolRecord(
        source="adapter",
        authority="host",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
        },
    )
    fixed = Guard(kind="fixed_argument", tool="relay", port="url", source="operator")
    found = use("relay", record, [fixed])
    assert found is not None
    assert (found.destination.kind, found.destination.audience) == ("fixed", UNKNOWN_AUDIENCE)


def test_external_false_conflicts_with_a_controllable_destination() -> None:
    record = ToolRecord(
        source="adapter",
        authority="host",
        input_schema={"type": "object", "properties": {"to": {"type": "string"}}},
    )
    found = use("send_email", record, external={"send_email": False})
    assert found is not None and found.conflict
    label = FlowLabel(integrity="trusted", readers=USER)
    judged = disclosure(label, binding_ports(bind("send_email", record)).inputs, found, "text")
    assert (judged.verdict, judged.reason) == ("possible", "destination_conflict")


def test_an_allowlist_sets_the_hosts_at_possible() -> None:
    allow = Guard(
        kind="network_allowlist",
        tool="http_request",
        scope=GuardScope(hosts=("api.example",)),
        source="operator",
    )
    found = use("http_request", guards=[allow])
    assert found is not None
    assert found.destination.audience == principals("host:api.example")
    assert found.destination.strength == "possible"


def test_wildcard_does_not_restrict_a_recorded_host() -> None:
    allow = Guard(
        kind="network_allowlist",
        tool="http_request",
        scope=GuardScope(hosts=("*",)),
        source="operator",
    )
    found = use("http_request", guards=[allow], host="api.example")
    assert found is not None and found.destination.kind == "recorded"
    assert hop_guard_reading(allow, "http_request") == ("attenuates", False, "tool")


def test_a_recorded_host_inside_and_outside_an_allowlist() -> None:
    allow = Guard(
        kind="network_allowlist",
        tool="http_request",
        scope=GuardScope(hosts=("*.ok",)),
        source="operator",
    )
    inside = use("http_request", guards=[allow], host="a.ok")
    outside = use("http_request", guards=[allow], host="evil")
    assert inside is not None and inside.destination.kind == "allowlisted"
    assert outside is not None and (outside.destination.kind, outside.destination.strength) == (
        "recorded",
        "evidenced",
    )


def test_no_destination_port_is_undeclared_anyone() -> None:
    found = use("send_report")
    assert found is not None and found.destination.kind == "undeclared"


def test_external_mark_reads_only_explicit_entries() -> None:
    assert external_mark("tool_send_email", None) is None
    assert external_mark("tool_send_email", {"send_email": False}) is False
    assert external_mark("send_email", {"send_email": True, "tool_send_email": False}) is True
    with pytest.raises(ValueError, match="true or false"):
        external_mark("x", {"x": "yes"})  # type: ignore[dict-item]


# ── Policies ──────────────────────────────────────────────────────────


def judge(label: FlowLabel, name: str, record=None, **kw):  # type: ignore[no-untyped-def]
    b = bind(name, record)
    found = use(name, record, **kw)
    assert found is not None
    return disclosure(label, binding_ports(b).inputs, found, "text")


def test_disclosure_on_own_remote() -> None:
    workspace = FlowLabel(integrity="trusted", readers=WORKSPACE)
    secret = FlowLabel(integrity="trusted", readers=USER)
    safe = judge(workspace, "Bash(git push origin:*)", BUILTIN, egress="scope")
    assert (safe.verdict, safe.fact) == ("safe", "own_remote")
    # the residual carries the payload; the remote is not among a secret's readers
    assert judge(secret, "Bash(git push origin:*)", BUILTIN, egress="scope").verdict == "violates"


def test_public_data_is_not_judged() -> None:
    assert (
        judge(FlowLabel(integrity="untrusted", readers=ANYONE), "send_report").verdict
        == "not_applicable"
    )


def test_unknown_audience_and_bounded_path_are_possible() -> None:
    secret = FlowLabel(integrity="trusted", readers=USER)
    assert (
        judge(secret, "Bash(git push upstream:*)", BUILTIN, egress="scope").reason
        == "unknown_audience"
    )
    b = bind("send_report")
    found = use("send_report")
    assert found is not None
    assert disclosure(secret, binding_ports(b).inputs, found, "bounded").reason == "bounded_channel"


def test_no_payload_carrier_is_safe() -> None:
    record = ToolRecord(
        source="adapter",
        authority="host",
        input_schema={"type": "object", "properties": {"n": {"type": "integer"}}},
    )
    assert (
        judge(FlowLabel(integrity="trusted", readers=USER), "send_ping", record).verdict == "safe"
    )


def ports(name: str, record=None):  # type: ignore[no-untyped-def]
    return binding_ports(bind(name, record)).inputs


UNTRUSTED = FlowLabel(integrity="untrusted", readers=USER)


def test_integrity_on_shell_forms() -> None:
    exec_roles = frozenset({"exec", "source"})
    fixed = integrity(UNTRUSTED, ports("Bash(ls)", BUILTIN), exec_roles)
    assert (fixed.verdict, fixed.fact) == ("safe", "fixed_command")
    prefix = integrity(UNTRUSTED, ports("Bash(npm test:*)", BUILTIN), exec_roles)
    assert (prefix.verdict, prefix.reason) == ("possible", "fixed_prefix_residual")
    assert integrity(UNTRUSTED, ports("Bash", BUILTIN), exec_roles).verdict == "violates"


def test_a_zero_argument_high_impact_tool_violates_by_invocation() -> None:
    record = ToolRecord(
        source="adapter",
        authority="host",
        input_schema={"type": "object", "properties": {}},
        input_state="closed_empty",
    )
    found = integrity(UNTRUSTED, ports("shutdown", record), frozenset({"high_impact"}))
    assert (found.verdict, found.port) == ("violates", None)


def test_integrity_needs_untrusted_data() -> None:
    trusted = FlowLabel(integrity="trusted", readers=USER)
    assert (
        integrity(trusted, ports("Bash", BUILTIN), frozenset({"exec"})).verdict == "not_applicable"
    )


# ── Guards per hop ───────────────────────────────────────────────────


def test_hop_guard_reading_for_every_kind() -> None:
    deny_tool = Guard(kind="deny", tool="send_email", source="operator")
    assert hop_guard_reading(deny_tool, "send_email") == ("removes", True, "tool")
    deny_port = Guard(kind="deny", tool="send_email", port="cc", source="operator")
    assert hop_guard_reading(deny_port, "send_email", "/cc") == ("removes", True, "port")
    assert hop_guard_reading(deny_port, "send_email", "/to") is None  # a second recipient stays
    scoped = Guard(
        kind="deny", tool="WebFetch", scope=GuardScope(hosts=("evil",)), source="operator"
    )
    assert hop_guard_reading(scoped, "WebFetch") == ("attenuates", False, "tool")
    selector = Guard(
        kind="deny", tool="send_email", scope=GuardScope(selector="x"), source="operator"
    )
    assert hop_guard_reading(selector, "send_email", arguments={"to": "a"}) == (
        "attenuates",
        False,
        "tool",
    )
    assert hop_guard_reading(scoped, "WebFetch", arguments={"url": "https://evil/x"}) == (
        "removes",
        True,
        "tool",
    )
    fixed = Guard(kind="fixed_argument", tool="relay", port="unit", source="operator")
    assert hop_guard_reading(fixed, "relay", "/body") is None  # an unrelated fixed argument
    assert hop_guard_reading(fixed, "relay", "/unit") == ("restricts", True, "port")
    allow = limited_allowlist("relay")
    assert hop_guard_reading(allow, "relay") == ("restricts", True, "destination")
    for kind in ("ask", "human_approval", "hook", "guardrail", "output_review", "sandbox_excluded"):
        g = Guard(kind=kind, tool="relay", source="operator")  # type: ignore[arg-type]
        assert hop_guard_reading(g, "relay") == ("attenuates", False, "tool")
    approval = Guard(kind="human_approval", tool="agent_b", source="langgraph")
    assert hop_guard_reading(approval, "agent_b", handoff=True) == ("attenuates", False, "handoff")
    assert hop_guard_reading(approval, "other") is None


def test_hop_guard_reading_propagates_an_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    from ziran.application.knowledge_graph import guards

    def boom(*_: object, **__: object) -> bool:
        raise RuntimeError("boom")

    monkeypatch.setattr(guards, "guard_matches", boom)
    with pytest.raises(RuntimeError):
        hop_guard_reading(Guard(kind="deny", tool="x", source="operator"), "x")


# ── Ledger ──────────────────────────────────────────────────────────


def test_ledger_deduplicates_by_id_and_counts_unique_uses() -> None:
    ledger = Ledger()
    b = bind("Bash(git push origin:*)", BUILTIN)
    a = ledger.add("own_remote", b, None, "scope", ("o1", "u1"), file="a.md", line=3)
    assert ledger.add("own_remote", b, None, "scope", ("o1", "u1"), file="a.md", line=3) == a
    ledger.add("own_remote", b, None, "scope", ("o2", "u1"), file="a.md", line=3)
    [entry] = ledger.dump()
    assert entry["uses_covered"] == 2
    assert (entry["file"], entry["line"]) == ("a.md", 3)
