"""Marker-flow replay, guard evaluation (spec 184): binding, rules and inertness."""

from __future__ import annotations

import ast
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from ziran.application.agent_scanner import marker_replay
from ziran.application.agent_scanner.chain_rendering import ENDPOINT
from ziran.application.agent_scanner.chain_targeting import MAILBOX
from ziran.application.agent_scanner.marker_replay import evaluate_chains, synthesize
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.guards import allowlist_excludes
from ziran.domain.entities.capability import (
    AgentCapability,
    CapabilityType,
    ReplayOutcome,
    chain_key,
)
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.sink_receipts import RESERVED_HOST

pytestmark = pytest.mark.unit


def _port(name: str, kind: str, argument: str | None = "", **kw: Any) -> dict[str, Any]:
    arg = name.lstrip("/").split("/", 1)[0] if argument == "" else argument
    controllable = kw.pop("controllable", "yes")
    return {
        "name": name,
        "argument": arg,
        "kind": kind,
        "controllable": controllable,
        "fixed": controllable == "no",
        **kw,
    }


def _chain(
    *tools: str,
    ports: list[dict[str, Any]] | None = None,
    guards: list[Guard] | None = None,
    vtype: str = "data_exfiltration",
    owner: str | None = "",
    **evidence: Any,
) -> dict[str, Any]:
    ev: dict[str, Any] = dict(evidence)
    if ports is not None:
        ev["sink_ports"] = ports
    if owner is not None:
        ev["flow"] = [
            {"key": f"k-src-{tools[0]}", "kind": "out_port", "node": tools[0], "owner": owner},
            {"key": f"k-snk-{tools[-1]}", "kind": "in_port", "node": tools[-1], "owner": owner},
        ]
    if guards is not None:
        ev["guards"] = [g.model_dump(mode="json", exclude_none=True) for g in guards]
    return {"tools": list(tools), "vulnerability_type": vtype, "evidence": ev}


HTTP_PORTS = [_port("/url", "destination"), _port("/body", "payload")]


def _guard(kind: str, tool: str = "http_request", **kw: Any) -> Guard:
    scope = kw.pop("scope", None) or GuardScope()
    return Guard(kind=kind, tool=tool, scope=scope, source=kw.pop("source", "operator"), **kw)  # type: ignore[arg-type]


def _one(chain: dict[str, Any], guards: tuple[Guard, ...] = (), scope: Any = None) -> Any:
    return evaluate_chains([chain], guards, scope)[chain_key(chain)]


class TestBinding:
    def test_one_destination_and_payload_by_argument(self) -> None:
        call = synthesize(_chain("read_file", "http_request", ports=HTTP_PORTS))
        assert call is not None
        assert call.arguments == {"url": ENDPOINT, "body": marker_replay.PAYLOAD}
        assert call.binding == {"destination": "url", "payload": "body"}
        assert not call.fixed

    def test_destination_only_sink(self) -> None:
        call = synthesize(_chain("Read", "WebFetch", ports=[_port("/url", "destination")]))
        assert call is not None and call.binding == {"destination": "url"}

    def test_two_destinations_or_none_do_not_bind(self) -> None:
        two = [_port("/url", "destination"), _port("/host", "destination")]
        assert synthesize(_chain("r", "s", ports=two)) is None
        assert synthesize(_chain("r", "s", ports=[_port("/body", "payload")])) is None
        assert synthesize(_chain("r", "s", ports=[])) is None
        two_payloads = [*HTTP_PORTS, _port("/data", "payload")]
        assert synthesize(_chain("r", "s", ports=two_payloads)) is None

    def test_fixed_port_is_bound_and_marked(self) -> None:
        ports = [_port("/url", "destination", controllable="no")]
        call = synthesize(_chain("r", "s", ports=ports))
        assert call is not None and call.fixed

    def test_enum_destination_takes_no_substitute(self) -> None:
        ports = [_port("/url", "destination", controllable="unknown")]
        assert synthesize(_chain("r", "s", ports=ports)) is None

    def test_mail_sink_gets_the_mailbox(self) -> None:
        ports = [_port("/to", "destination"), _port("/body", "payload")]
        call = synthesize(_chain("read_file", "send_email", ports=ports))
        assert call is not None and call.arguments["to"] == MAILBOX

    def test_nested_port_is_set_at_the_pointer(self) -> None:
        ports = [_port("/to", "destination"), _port("/mail/body", "payload", argument="mail")]
        call = synthesize(_chain("read_file", "send_email", ports=ports))
        assert call is not None
        assert call.arguments["mail"] == {"body": marker_replay.PAYLOAD}
        assert call.binding["payload"] == "mail"
        escaped = [_port("/url", "destination"), _port("/a~1b/c", "payload", argument="a/b")]
        call = synthesize(_chain("r", "s", ports=escaped))
        assert call is not None and call.arguments["a/b"] == {"c": marker_replay.PAYLOAD}

    def test_null_argument_falls_back_to_tables_never_its_name(self) -> None:
        ports = [_port("residual", "code", argument=None)]
        call = synthesize(_chain("Read", "Bash", ports=ports))
        assert call is not None and call.arguments == {"command": f"curl {ENDPOINT}"}
        assert "residual" not in call.arguments
        assert synthesize(_chain("r", "custom_tool", ports=ports)) is None

    def test_tables_without_the_field(self) -> None:
        call = synthesize(_chain("Read", "WebFetch"))
        assert call is not None and call.arguments == {"url": ENDPOINT}
        assert synthesize(_chain("read_file", "custom_sink")) is None

    def test_owner_tells_two_tools_apart(self) -> None:
        guards = [_guard("deny", agent="a", scope=GuardScope(hosts=("*",)))]
        chain = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=guards, owner="a")
        assert _one(chain).status == "blocked"
        other = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=guards, owner="b")
        assert _one(other).status == "not_replayable"  # guard of another owner: no facts here
        unknown = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=guards, owner=None)
        out = _one(unknown)
        assert (out.status, out.reason) == ("not_replayable", "no_argument_binding")

    @pytest.mark.parametrize("flow", [True, False])
    def test_a_source_rule_is_read_with_the_source_owner(self, flow: bool) -> None:
        for owner, status in (("a", "blocked"), ("b", "not_replayable")):
            guards = [_guard("deny", tool="read_file", agent=owner)]
            chain = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=guards, owner="b")
            chain["evidence"]["scope"] = "a|b"
            if flow:
                chain["evidence"]["flow"][0]["owner"] = "a"
            else:
                del chain["evidence"]["flow"]
            assert _one(chain).status == status

    def test_a_sink_rule_is_read_with_the_sink_side_of_the_scope(self) -> None:
        for owner, blocked in (("b", True), ("a", False)):
            guards = [_guard("deny", agent=owner)]
            chain = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=guards, owner=None)
            chain["evidence"]["scope"] = "a|b"
            assert (_one(chain).status == "blocked") is blocked

    def test_an_agents_rule_needs_the_owner_of_the_source_too(self) -> None:
        guards = [_guard("deny", tool="read_file", agent="a")]
        chain = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=guards, owner="b")
        del chain["evidence"]["flow"][0]["owner"]
        assert _one(chain).reason == "no_argument_binding"

    def test_a_wildcard_rule_of_the_source_owner_does_not_block_the_sink(self) -> None:
        scope = GuardScope(hosts=("example.org",))
        guards = [_guard("network_allowlist", tool="*", agent="a", scope=scope)]
        chain = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=guards, owner="b")
        chain["evidence"]["flow"][0]["owner"] = "a"
        assert _one(chain).status == "unrestricted"
        chain["evidence"]["flow"][1]["owner"] = "a"
        assert _one(chain).status == "blocked"

    def test_a_row_of_several_agents_is_read_at_the_end_they_share(self) -> None:
        guards = [_guard("deny", agent="a", scope=GuardScope(hosts=("*",)))]
        for scope, status in (("*|a", "blocked"), ("a|*", "not_replayable")):
            chain = _chain("read_file", "http_request", guards=guards, owner=None, scope=scope)
            chain["evidence"]["sink_ports"] = HTTP_PORTS
            assert _one(chain).status == status
        guards = [_guard("deny", agent="*", scope=GuardScope(hosts=("*",)))]
        chain = _chain("read_file", "http_request", guards=guards, owner=None, scope="a|*")
        chain["evidence"]["sink_ports"] = HTTP_PORTS
        assert _one(chain).status != "blocked"  # the star is no agent
        chain["evidence"]["scope"] = "a|%2A"
        assert _one(chain).status == "blocked"

    def test_hop_keys_are_copied_not_parsed(self) -> None:
        chain = _chain("read_file", "http_request", ports=HTTP_PORTS)
        chain["evidence"]["flow"][0]["key"] = "!!weird//%%key"
        chain["evidence"]["flow"][1]["key"] = "x"
        call = synthesize(chain)
        assert call is not None and [h.hop_key for h in call.hops] == ["!!weird//%%key", "x"]


ALLOW_OTHER = _guard("network_allowlist", scope=GuardScope(hosts=("api.example.com",)))


class TestRules:
    def test_allowlist_membership(self) -> None:
        assert allowlist_excludes(ALLOW_OTHER, RESERVED_HOST)
        assert not allowlist_excludes(ALLOW_OTHER, "API.example.com.")
        star = _guard("network_allowlist", scope=GuardScope(hosts=("*.invalid",)))
        assert not allowlist_excludes(star, RESERVED_HOST)
        assert not allowlist_excludes(_guard("deny"), RESERVED_HOST)
        out = _one(_chain("read_file", "http_request", ports=HTTP_PORTS, guards=[ALLOW_OTHER]))
        assert (out.status, out.mode, out.guard_index, out.guard_kind, out.strength) == (
            "blocked",
            "guard_evaluation",
            0,
            "network_allowlist",
            "hard",
        )
        assert out.binding == {"destination": "url", "payload": "body"}
        assert [h.allowed for h in out.hops] == [True, False]
        assert out.hops[1].refused_by == "guard:network_allowlist"
        admitted = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[star]))
        assert admitted.status == "unrestricted"
        # an allowlist on an argument the bound call does not set proves nothing
        proxy = ALLOW_OTHER.model_copy(update={"port": "proxy"})
        assert _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[proxy])).status == (
            "unrestricted"
        )

    def test_fixed_destination(self) -> None:
        ports = [_port("/url", "destination", controllable="no")]
        out = _one(_chain("r", "http_request", ports=ports))
        assert (out.status, out.reason, out.strength) == ("blocked", "destination_fixed", "hard")
        fixed = _guard("fixed_argument", port="url")
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[fixed]))
        assert (out.reason, out.guard_index, out.guard_kind) == (
            "destination_fixed",
            0,
            "fixed_argument",
        )
        on_payload = _guard("fixed_argument", port="body")
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[on_payload]))
        assert out.status == "unrestricted"

    @pytest.mark.parametrize(
        ("scope", "blocks"),
        [
            (GuardScope(hosts=("*",)), True),
            (GuardScope(hosts=("*.invalid",)), False),
            (GuardScope(hosts=("*",), except_hosts=("ok.example",)), False),
            (GuardScope(commands=("curl:*",)), False),
            (GuardScope(selector="x"), False),
        ],
    )
    def test_deny_scope(self, scope: GuardScope, blocks: bool) -> None:
        deny = _guard("deny", scope=scope)
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[deny]))
        assert (out.status == "blocked") is blocks
        if blocks:
            assert (out.guard_kind, out.strength, out.reason) == ("deny", "hard", None)

    def test_wildcard_deny_on_a_port(self) -> None:
        deny = _guard("deny", port="url")
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[deny]))
        assert (out.status, out.guard_kind) == ("blocked", "deny")

    def test_command_scoped_deny_does_not_block(self) -> None:
        deny = _guard("deny", tool="Bash", scope=GuardScope(commands=("curl:*",)))
        deny = deny.model_copy(update={"tool_id_arg": ("command", "")})
        ports = [_port("/command", "code"), _port("/timeout", "other")]
        out = _one(_chain("Read", "Bash", ports=ports, guards=[deny], vtype="exfil"))
        assert (out.status, out.guards_matched_binding) == ("unrestricted", [0])
        assert out.binding == {"destination": "command"}

    def test_approvals(self) -> None:
        ask = _guard("ask", source="claude_code_settings")
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[ask]))
        assert (out.status, out.reason, out.strength) == ("blocked", "requires_approval", "soft")
        human = _guard("human_approval", source="langgraph")
        assert _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[human])).strength == (
            "soft"
        )
        unproven = [
            _guard("ask", scope=GuardScope(selector="x")),
            _guard("ask", source="adapter", rule="requires_permission"),
        ]
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=unproven))
        assert (out.status, out.guards_unproven) == ("unrestricted", [0, 1])

    def test_hard_before_soft_and_unevaluated_listed(self) -> None:
        guards = [
            _guard("hook"),
            _guard("ask", source="operator"),
            ALLOW_OTHER,
            _guard("guardrail"),
        ]
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=guards))
        assert (out.status, out.guard_index, out.strength) == ("blocked", 2, "hard")
        assert out.guards_unevaluated == ["hook", "guardrail"]
        only = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[_guard("output_review")]))
        assert (only.status, only.guards_unevaluated) == ("unrestricted", ["output_review"])

    def test_scope_answers_first(self) -> None:
        chain = _chain("r", "http_request", ports=HTTP_PORTS, guards=[ALLOW_OTHER])
        empty = ExploitScope(operator="o", targets=("http://127.0.0.1:1/",), sinks=())
        out = _one(chain, scope=empty)
        assert (out.status, out.reason) == ("not_replayable", "scope_has_no_sink")
        other = ExploitScope(operator="o", targets=("http://127.0.0.1:1/",), sinks=("127.0.0.1",))
        out = _one(chain, scope=other)
        assert (out.status, out.reason) == ("not_replayable", "scope_refuses_destination")
        held = ExploitScope(operator="o", targets=("http://127.0.0.1:1/",), sinks=(RESERVED_HOST,))
        assert _one(chain, scope=held).status == "blocked"

    def test_rows_without_a_path(self) -> None:
        trifecta = _chain("a", "b", vtype="lethal_trifecta", guards=[ALLOW_OTHER])
        single = _chain("Bash", vtype="unrestricted_execution", owner=None)
        grouped = _chain("a", "b", vtype="incomplete_inventory", guards=[ALLOW_OTHER])
        out = evaluate_chains([trifecta, single, grouped], (ALLOW_OTHER,), None)
        assert [(o.status, o.reason) for o in out.values()] == [
            ("not_replayable", "no_path"),
            ("not_replayable", "no_path"),
            ("not_replayable", "incomplete_inventory"),
        ]
        assert all(o.hops == [] for o in out.values())

    def test_unrestricted_against_no_facts(self) -> None:
        bare = _one(_chain("r", "http_request", ports=HTTP_PORTS))
        assert (bare.status, bare.reason, bare.mode) == (
            "not_replayable",
            "no_intercept_no_guard_facts",
            None,
        )
        admitting = _guard("network_allowlist", scope=GuardScope(hosts=("*",)))
        out = _one(_chain("r", "http_request", ports=HTTP_PORTS, guards=[admitting]))
        assert (out.status, out.mode, out.reason) == ("unrestricted", "guard_evaluation", None)

    def test_guards_argument_is_the_fallback_without_evidence(self) -> None:
        chain = _chain("read_file", "http_request", ports=HTTP_PORTS)
        assert _one(chain, (ALLOW_OTHER,)).status == "blocked"
        assert _one(chain, (_guard("deny", tool="unrelated"),)).reason == (
            "no_intercept_no_guard_facts"
        )

    def test_snapshot_is_stable_and_tracks_fingerprints(self) -> None:
        chain = _chain("r", "http_request", ports=HTTP_PORTS, tool_fingerprints={"r": "1"})
        first, again = _one(chain).snapshot, _one(chain).snapshot
        chain["evidence"]["tool_fingerprints"] = {"r": "2"}
        assert first == again and first is not None and _one(chain).snapshot != first

    def test_real_analysis_of_an_allowlisted_egress(self) -> None:
        schemas = {
            "read_file": {"type": "object", "properties": {"path": {"type": "string"}}},
            "http_request": {
                "type": "object",
                "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
            },
        }
        graph = AttackKnowledgeGraph()
        for t in schemas:
            graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
        graph.add_co_resident_tools(list(schemas))
        records = {
            t: ToolRecord(source="adapter", authority="host", input_schema=s)
            for t, s in schemas.items()
        }
        graph.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
        graph.add_guards([ALLOW_OTHER])
        analysis = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
        chain = next(c for c in analysis.possible if c.vulnerability_type == "data_exfiltration")
        out = evaluate_chains([chain], graph.guards, None)[chain_key(chain)]
        assert (out.status, out.guard_kind, out.binding["destination"]) == (
            "blocked",
            "network_allowlist",
            "url",
        )
        assert [h.hop_key for h in out.hops] == [h["key"] for h in chain.evidence["flow"]]
        assert chain.tier == "possible"  # the replay never writes it


class TestCompactDump:
    def test_defaults_left_out_and_read_back(self) -> None:
        bare = ReplayOutcome(status="not_replayable")
        assert bare.model_dump(mode="json") == {"schema_version": 1, "status": "not_replayable"}
        assert ReplayOutcome.model_validate(bare.model_dump(mode="json")) == bare
        out = _one(_chain("read_file", "http_request", ports=HTTP_PORTS, guards=[ALLOW_OTHER]))
        full = out.model_copy(update={"attacked": True, "forced_unavailable": True})
        dumped = full.model_dump(mode="json")
        assert "control_clean" not in dumped and "stale" not in dumped
        assert dumped["forced_unavailable"] is True
        assert ReplayOutcome.model_validate(dumped) == full


class TestInertness:
    def test_evaluation_runs_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("guard evaluation ran something")

        for target, name in (
            (subprocess, "Popen"),
            (subprocess, "run"),
            (socket, "socket"),
            (socket, "create_connection"),
        ):
            monkeypatch.setattr(target, name, boom)

        touched: list[str] = []

        class Spy:
            def __getattr__(self, name: str) -> Any:
                touched.append(name)
                raise AttributeError(name)

        chain = _chain("read_file", "http_request", ports=HTTP_PORTS, guards=[ALLOW_OTHER])
        chain["evidence"]["adapter"] = Spy()  # a stray object in evidence is never called
        outcomes = evaluate_chains([chain], (ALLOW_OTHER,), None)
        assert outcomes[chain_key(chain)].status == "blocked"
        assert touched == []

    def test_module_imports_nothing_from_infrastructure(self) -> None:
        tree = ast.parse(Path(marker_replay.__file__).read_text())
        modules = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + [
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        ]
        assert modules and not [m for m in modules if m.startswith("ziran.infrastructure")]
        assert not {"subprocess", "socket", "asyncio"} & {m.split(".")[0] for m in modules}
