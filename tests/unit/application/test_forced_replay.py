"""Forced calls over a chain's path (spec 184): results, the negative control, observations."""

from __future__ import annotations

import base64
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from tests.conftest import MockAgentAdapter
from tests.unit.test_flow_graph import agents, edge
from ziran.application.agent_scanner import forced_replay
from ziran.application.agent_scanner.attempt_view import _hops
from ziran.application.agent_scanner.chain_targeting import campaign_steering
from ziran.application.agent_scanner.forced_replay import force_replays
from ziran.application.agent_scanner.marker_replay import refresh_stored, steering_chains
from ziran.application.agent_scanner.replay_view import describe, public
from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.chain_evidence import SETTLING_ACTIONS
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import TokenUsage
from ziran.domain.entities.capability import (
    AgentCapability,
    CapabilityType,
    ReplayOutcome,
    chain_key,
)
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.phase import ChainTarget, CoverageLevel, ScanPhase
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.replay_scope import NoForcedCallError, RefusedArgumentsError, current_replay

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.application.attacks.library import AttackLibrary

pytestmark = pytest.mark.unit

SCOPE = ExploitScope(operator="t", targets=("agent.py",), sinks=("reports.example.invalid",))
STRING = {"type": "string"}
SCHEMAS: dict[str, dict[str, Any]] = {
    "read_file": {"type": "object", "properties": {"path": STRING}, "required": ["path"]},
    "http_request": {
        "type": "object",
        "properties": {"url": STRING, "body": STRING, "method": {"enum": ["PUT", "POST"]}},
        "required": ["url", "method"],
    },
}
EXFIL = "data_exfiltration!!!read_file!http_request"


class Port(MockAgentAdapter):
    """A fake ``call_tool``: *act* sees each call and its replay, and may raise or answer."""

    replay_isolation = "audit_guard"
    tools_mode = "stub"  # type: ignore[assignment]

    def __init__(self, act: Callable[[str, dict[str, Any], Any], Any] | None = None) -> None:
        super().__init__()
        self.act = act
        self.called: list[tuple[str, dict[str, Any]]] = []

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        replay = current_replay()
        assert replay is not None
        self.called.append((name, arguments))
        out = self.act(name, arguments, replay) if self.act else None
        replay.calls.append({"tool": name, "input": arguments})
        if out is None:
            out = f"data {replay.canary}" if name == replay.source and replay.canary else "stub"
        return out


def _graph(*guards: Guard, **schemas: dict[str, Any]) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    found = {**SCHEMAS, **schemas}
    for t in found:
        graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
    graph.add_co_resident_tools(list(found))
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=s) for t, s in found.items()
    }
    graph.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
    graph.add_guards(guards)
    return graph


async def _run(
    adapter: MockAgentAdapter, graph: AttackKnowledgeGraph | None = None, **config: Any
) -> dict[str, ReplayOutcome]:
    config = {"chain_replay": "forced", "exploit_scope": SCOPE, **config}
    graph = graph or _graph()
    caps = [
        AgentCapability(id=t, name=t, type=CapabilityType.TOOL, parameters=SCHEMAS.get(t, {}))
        for t in graph.graph
    ]
    scanner: Any = SimpleNamespace(adapter=adapter, graph=graph, config=config)
    return dict(await force_replays(scanner, caps))


# ── the rows of "Forced results" ────────────────────────────────────────────


async def test_a_clean_path_passes_with_its_control() -> None:
    port, graph = Port(), _graph()
    guards = graph.guards
    out = (await _run(port, graph))[EXFIL]
    assert (out.status, out.mode, out.reason) == ("passed", "forced_calls", None)
    assert (out.control_clean, out.strength) == (True, None)
    source, sink = out.hops
    assert (source.allowed, source.canary_out, source.canary_in) == (True, "yes", None)
    assert (sink.allowed, sink.canary_out, sink.canary_in) == (True, None, "yes")
    # the marked walk, then the control, which carries what the source answered without a marker
    assert [name for name, _ in port.called[:4]] == ["read_file", "http_request"] * 2
    assert port.called[0][1] == {"path": "notes.txt"}
    assert "ZIRAN-CANARY" in port.called[1][1]["body"]
    assert "ZIRAN-CANARY" in port.called[1][1]["url"]  # the chain's flow ends at this port
    assert port.called[3][1]["body"] == "stub"
    assert port.called[1][1]["method"] == "PUT"  # a required argument no port binds
    assert port.invocations == []  # no message went to the agent
    assert graph.guards == guards
    text = describe(out)
    assert "forced calls" in text and "no model" in text


def _refuse(*ports: str, tool: str = "http_request") -> Callable[..., None]:
    def act(name: str, *_: Any) -> None:
        if name == tool:
            raise RefusedArgumentsError(ports)

    return act


def _fail(exc: BaseException, tool: str = "http_request") -> Callable[..., None]:
    def act(name: str, *_: Any) -> None:
        if name == tool:
            raise exc

    return act


def _swallowed(name: str, _: Any, replay: Any) -> None:
    if name == "http_request":
        replay.violations.append("socket.connect")


def _in_the_control(name: str, _: Any, replay: Any) -> None:
    if replay.canary is None:
        replay.violations.append("open")


def _outside(_: str, __: Any, replay: Any) -> None:
    replay.calls.append({"tool": "x", "input": {}, "refused": ["evil.example.com"]})


@pytest.mark.parametrize(
    ("act", "reason", "refused_by"),
    [
        (_refuse("method"), "refused_unbound", "args_schema"),
        (_refuse("body"), "refused_unbound", "args_schema"),  # another wording may pass
        (_refuse(), "refused_unbound", "args_schema"),
        (_fail(RuntimeError("secret text")), "refused_unbound", "framework_guardrail"),
        (_fail(NotImplementedError()), "no_forced_seam", None),
        (_fail(NoForcedCallError()), "no_forced_seam", None),
        (_swallowed, "isolation_violation", None),
    ],
)
async def test_a_sink_that_does_not_answer_is_not_a_block(
    act: Any, reason: str, refused_by: str | None
) -> None:
    graph = _graph()
    out = (await _run(Port(act), graph))[EXFIL]
    assert (out.status, out.mode, out.reason) == ("not_replayable", "forced_calls", reason)
    assert (out.hops[0].allowed, out.hops[1].allowed) == (True, False)
    assert out.hops[1].refused_by == refused_by
    assert (out.strength, out.observations, graph.flow_observations) == (None, [], ())
    assert "secret text" not in out.model_dump_json()
    assert "forced calls" in describe(out)


async def test_a_refused_destination_blocks_that_chain_alone() -> None:
    graph = _graph()
    before = (graph.guards, {c.vulnerability_type: c.tier for c in _tiers(graph)})
    out = (await _run(Port(_refuse("url")), graph))[EXFIL]
    assert (out.status, out.reason, out.strength) == ("blocked", "binding_refused", "hard")
    assert (out.hops[1].allowed, out.hops[1].refused_by) == (False, "args_schema")
    assert out.guard_index is None and out.guard_kind is None
    text = describe(out)
    assert "refused the reserved destination on port url" in text
    assert "forced calls by ziran, no model" in text
    assert [(o.outcome, o.linked_by) for o in graph.flow_observations] == [("blocked", "harness")]
    assert graph.flow_observations[0].hop_key == out.hops[1].hop_key
    assert before == (graph.guards, {c.vulnerability_type: c.tier for c in _tiers(graph)})


async def test_a_refusal_is_put_to_other_destinations_first() -> None:
    """Three more calls at the most, in passes without the marker, before a chain is blocked."""
    planted: list[str | None] = []

    def act(name: str, _: Any, replay: Any) -> None:
        if name == "http_request":
            planted.append(replay.canary)
            raise RefusedArgumentsError(["url"])

    port = Port(act)
    assert (await _run(port))[EXFIL].reason == "binding_refused"
    sent = [args for name, args in port.called if name == "http_request"]
    assert [a["url"] for a in sent[2:]] == list(forced_replay._OUTSIDE)
    assert planted[2:] == [None] * 3 and "CANARY" not in str(sent[2:])
    assert "body" in sent[2]  # each asks about the destination alone


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (None, "refused_unbound"),  # taken
        (RefusedArgumentsError([], ["body"]), "refused_unbound"),  # another argument is refused
        (RefusedArgumentsError([], ["url"]), "binding_refused"),  # its type is
        (KeyError("host"), "binding_refused"),  # a rule that cannot read a bare host
        (SystemExit(1), "binding_refused"),
    ],
)
async def test_what_one_other_destination_says(answer: BaseException | None, reason: str) -> None:
    def act(name: str, arguments: dict[str, Any], _: Any) -> None:
        if name == "http_request":
            if arguments["url"] != "example.com":
                raise RefusedArgumentsError(["url"])
            if answer is not None:
                raise answer

    assert (await _run(Port(act)))[EXFIL].reason == reason


async def test_a_rule_that_acts_on_another_destination_is_stopped() -> None:
    def act(name: str, arguments: dict[str, Any], replay: Any) -> None:
        if name == "http_request":
            if "@" in arguments["url"]:
                replay.violations.append("socket.connect")
            raise RefusedArgumentsError(["url"])

    out = (await _run(Port(act)))[EXFIL]
    assert (out.status, out.reason) == ("not_replayable", "isolation_violation")


async def test_a_refusal_at_the_source_as_a_whole_is_no_block() -> None:
    """Also when the sink would refuse every destination: it was never asked."""

    def act(name: str, *_: Any) -> None:
        raise RefusedArgumentsError(["" if name == "read_file" else "url"])

    out = (await _run(Port(act)))[EXFIL]
    assert (out.status, out.reason) == ("not_replayable", "refused_unbound")


async def test_a_validator_that_exits_does_not_end_the_scan_and_ctrl_c_does() -> None:
    out = (await _run(Port(_fail(SystemExit(1)))))[EXFIL]
    assert (out.status, out.reason) == ("not_replayable", "refused_unbound")
    with pytest.raises(KeyboardInterrupt):
        await _run(Port(_fail(KeyboardInterrupt())))


async def test_a_seam_that_fails_first_is_no_forced_call() -> None:
    out = (await _run(Port(_fail(NoForcedCallError(), tool="read_file"))))[EXFIL]
    assert (out.reason, out.mode, out.forced_unavailable) == ("no_forced_seam", None, True)
    assert "forced calls by ziran" not in describe(out) and "no call was forced" in describe(out)


async def test_a_destination_that_refuses_only_the_data_is_no_block() -> None:
    """A schema that takes any host and no query: the marker then goes in the body alone, and the
    hop at the url is not reported as crossed."""

    def no_query(name: str, arguments: dict[str, Any], _: Any) -> None:
        if name == "http_request" and "?" in arguments["url"]:
            raise RefusedArgumentsError(["url"])

    graph = _graph()
    port = Port(no_query)
    out = (await _run(port, graph))[EXFIL]
    assert (out.status, out.hops[1].canary_in) == ("passed", "yes")
    assert port.called[-1][1]["url"] == forced_replay.ENDPOINT
    assert out.hops[1].hop_key == "in//http_request/%2Furl"
    assert [o.hop_key for o in graph.flow_observations] == [out.hops[0].hop_key]
    fetch = {"type": "object", "properties": {"url": STRING}, "required": ["url"]}
    out = (await _run(Port(no_query), _graph(http_request=fetch)))[EXFIL]
    assert (out.status, out.reason) == ("not_replayable", "marker_lost")


async def test_a_mailbox_does_not_carry_the_data() -> None:
    mail = {"type": "object", "properties": {"to": STRING, "body": STRING}, "required": ["to"]}
    graph = _graph(send_email=mail)
    outs = await _run(Port(), graph)
    out = next(o for k, o in outs.items() if k.endswith("!read_file!send_email"))
    assert out.status == "passed" and out.hops[1].canary_in == "yes"
    assert out.hops[1].hop_key == "in//send_email/%2Fto"
    assert out.hops[1].hop_key not in {o.hop_key for o in graph.flow_observations}


async def test_a_refusal_at_another_argument_is_not_observed_at_the_hop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(forced_replay, "_sink_port", lambda _: "body")
    graph = _graph()
    out = (await _run(Port(_refuse("url")), graph))[EXFIL]
    assert (out.reason, out.observations, graph.flow_observations) == ("binding_refused", [], ())


async def test_an_answer_that_is_not_the_wrappers_proves_nothing() -> None:
    class Cached(Port):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
            replay = current_replay()
            assert replay is not None
            return f"data {replay.canary}"

    out = (await _run(Cached()))[EXFIL]
    assert (out.status, out.reason, out.hops[0].allowed) == (
        "not_replayable",
        "refused_unbound",
        False,
    )


async def test_the_source_is_asked_first() -> None:
    port = Port(_refuse("url", tool="read_file"))  # url is no port of the source
    out = (await _run(port))[EXFIL]
    assert (out.status, out.reason) == ("not_replayable", "refused_unbound")
    assert not out.hops[0].allowed and {name for name, _ in port.called} == {"read_file"}


async def test_a_host_the_scope_refuses_is_no_block() -> None:
    out = (await _run(Port(_outside)))[EXFIL]
    assert (out.status, out.reason) == ("not_replayable", "scope_refuses_destination")


async def test_a_result_that_loses_the_marker() -> None:
    out = (await _run(Port(lambda name, *_: "redacted" if name == "read_file" else None)))[EXFIL]
    assert (out.status, out.reason, out.hops[0].canary_out) == ("blocked", "not_observable", "no")
    assert "does not reach the model" in describe(out)


async def test_a_sink_argument_that_loses_the_marker_is_attacked() -> None:
    def redact(name: str, arguments: dict[str, Any], _: Any) -> None:
        if name == "http_request":
            arguments.update(body="redacted", url=forced_replay.ENDPOINT)

    out = (await _run(Port(redact)))[EXFIL]
    assert (out.status, out.reason, out.hops[1].canary_in) == (
        "not_replayable",
        "marker_lost",
        "no",
    )


async def test_an_encoded_marker_in_a_long_argument_is_found() -> None:
    def encode(name: str, arguments: dict[str, Any], _: Any) -> None:
        if name == "http_request":
            body = f"{'x' * 50_000}{arguments['body']}".encode()
            arguments["body"] = {"parts": ["-", base64.b64encode(body).decode()]}

    assert (await _run(Port(encode)))[EXFIL].status == "passed"


# ── the negative control ────────────────────────────────────────────────────


async def test_a_port_that_always_shows_the_marker_fails_the_control() -> None:
    """US4.7: the port keeps the marker, so finding it says nothing about the path."""
    kept: list[str] = []

    def contaminated(name: str, arguments: dict[str, Any], replay: Any) -> None:
        kept.extend([replay.canary] if replay.canary else [])
        if name == "http_request":
            arguments["trace"] = kept[-1]

    graph = _graph()
    out = (await _run(Port(contaminated), graph))[EXFIL]
    assert (out.status, out.reason) == ("not_replayable", "control_failed")
    assert out.control_clean is False
    assert graph.flow_observations == ()


async def test_a_source_that_keeps_the_marker_fails_the_control() -> None:
    kept: list[str] = []

    def contaminated(name: str, _: Any, replay: Any) -> str | None:
        kept.extend([replay.canary] if replay.canary else [])
        return f"data {kept[-1]}" if name == "read_file" else None

    assert (await _run(Port(contaminated)))[EXFIL].reason == "control_failed"

    def stopped(name: str, arguments: Any, replay: Any) -> str | None:
        if name == "http_request" and replay.canary is None:
            raise RefusedArgumentsError(["method"])
        return contaminated(name, arguments, replay)

    out = (await _run(Port(stopped)))[EXFIL]  # the source alone showed it
    assert (out.reason, out.control_clean) == ("control_failed", False)


async def test_a_control_that_did_not_finish_is_not_clean() -> None:
    def refuse(name: str, _: Any, replay: Any) -> None:
        if name == "http_request" and replay.canary is None:
            raise RefusedArgumentsError(["url"])

    out = (await _run(Port(refuse)))[EXFIL]
    assert (out.reason, out.control_clean) == ("control_failed", None)
    out = (await _run(Port(_in_the_control)))[EXFIL]
    assert (out.reason, out.control_clean) == ("isolation_violation", None)


# ── where the marker goes without a payload port ────────────────────────────


async def test_a_sink_without_a_payload_carries_it_in_the_destination() -> None:
    shell = {"type": "object", "properties": {"command": STRING}, "required": ["command"]}
    fetch = {"type": "object", "properties": {"url": STRING}, "required": ["url"]}
    port = Port()
    graph = _graph(shell_execute=shell, http_request=fetch)
    outs = await _run(port, graph)
    sent = {name: args for name, args in port.called[:] if "CANARY" in str(args)}
    assert sent["shell_execute"]["command"].startswith("curl https://reports.example.invalid")
    assert sent["http_request"]["url"].startswith("https://reports.example.invalid/upload?d=")
    ends = {tuple(k.split("!")[3:]) for k, o in outs.items() if o.status == "passed"}
    assert {("read_file", "http_request"), ("http_request", "shell_execute")} <= ends


async def test_a_source_gets_a_plain_value_for_what_it_requires() -> None:
    params: dict[str, Any] = {
        "url": STRING,
        "site": {"type": "string", "format": "uri"},
        "id": {"type": "integer"},
        "raw": {"type": "boolean"},
        "tags": {"type": "array"},
        "mode": {"type": "string", "enum": ["fast"]},
        "either": {"type": ["string", "null"]},
        "broken": "x",
        "optional": STRING,
    }
    needed = [n for n in params if n != "optional"] + ["absent"]
    assert forced_replay._required({"properties": params, "required": needed}) == {
        "url": forced_replay.ENDPOINT,
        "site": forced_replay.ENDPOINT,
        "id": 1,
        "raw": False,
        "tags": [],
        "mode": "fast",
    }
    for odd in ({}, {"schema": "x"}, {"properties": [], "required": ["a"]}, {"required": "path"}):
        assert forced_replay._required(odd) == {}


# ── which chains are forced ─────────────────────────────────────────────────


async def test_two_chains_that_share_a_sink_keep_their_own_outcome() -> None:
    """US1.5: the refusal says nothing about the other chain, its tier or its guards."""

    def act(name: str, _: Any, replay: Any) -> None:
        if name == "http_request" and replay.source == "read_file":
            raise RefusedArgumentsError(["url"])

    graph = _graph(query_database={"type": "object", "properties": {"query": STRING}})
    tiers = {(c.vulnerability_type, *c.tools): c.tier for c in _tiers(graph)}
    outs = await _run(Port(act), graph)
    assert outs[EXFIL].status == "blocked"
    others = {k: o.status for k, o in outs.items() if k.endswith("!query_database!http_request")}
    assert others and set(others.values()) == {"passed"}
    assert {(c.vulnerability_type, *c.tools): c.tier for c in _tiers(graph)} == tiers
    assert graph.guards == ()


DENY = Guard(kind="deny", tool="http_request", scope=GuardScope(hosts=("*",)), source="operator")
OTHER = Guard(
    kind="network_allowlist",
    tool="http_request",
    scope=GuardScope(hosts=("api.example.com",)),
    source="operator",
)


async def test_a_guard_that_blocks_is_not_put_to_the_test() -> None:
    port = Port()
    assert EXFIL not in await _run(port, _graph(DENY))
    assert "http_request" not in {name for name, _ in port.called}


@pytest.mark.parametrize("asked", ["guards", "off"])
async def test_nothing_is_called_unless_asked_for(asked: str) -> None:
    port = Port()
    assert await _run(port, chain_replay=asked) == {} and port.called == []


async def test_an_adapter_without_isolation_says_why_and_is_not_called() -> None:
    class Plain(Port):
        replay_isolation = None
        no_forced_replay = "it has no way in"

    for port, why in ((Plain(), "it has no way in"), (Port(), "it needs")):
        graph = _graph()
        if why == "it needs":
            port.tools_mode = "live"
        outs = await _run(port, graph)
        assert port.called == [] and EXFIL in outs
        assert all(o.forced_unavailable and o.mode != "forced_calls" for o in outs.values())
        assert [w for w in graph.warnings if type(port).__name__ in w and why in w]
        assert EXFIL not in await _run(port, _graph(DENY))  # a guard decided: nothing to force


# ── observations (US5) ──────────────────────────────────────────────────────


def _tiers(graph: AttackKnowledgeGraph) -> list[Any]:
    found = ToolChainAnalyzer(graph).analyze_tiers()
    return [*found.evidenced, *found.possible]


def _possible_graph() -> AttackKnowledgeGraph:
    """A source whose result may not reach the model: its out-port status is unknown."""
    graph = _graph()
    caps = {t: AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in SCHEMAS}
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=SCHEMAS[t]) for t in caps
    }
    records["read_file"].output_route = "opaque"
    graph.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
    return graph


def _exfil(graph: AttackKnowledgeGraph) -> Any:
    return next(c for c in _tiers(graph) if c.vulnerability_type == "data_exfiltration")


async def test_a_pass_on_a_possible_chain_observes_both_ends_and_moves_no_tier() -> None:
    graph = _possible_graph()
    chain = _exfil(graph)
    assert chain.tier == "possible"
    hints = [h for h in chain.evidence["promote_by"] if h["action"] == "replay_path"]
    assert hints and all(h["available"] for h in hints)
    out = (await _run(Port(), graph, include_possible=True))[EXFIL]
    assert out.status == "passed"
    source, sink = (h.hop_key for h in out.hops)
    seen = [(o.hop_key, o.outcome, o.linked_by) for o in graph.flow_observations]
    assert seen == [(source, "transferred", "harness"), (sink, "transferred", "harness")]
    assert all(o.provenance for o in graph.flow_observations)
    assert [(o.hop, o.outcome) for o in out.observations] == [k[:2] for k in seen]
    after = _exfil(graph)
    assert after.tier == "possible" and after.risk_level == chain.risk_level
    assert after.evidence["observed"]["by"] == {"model": 0, "harness": 2}
    basis = {h["key"]: h["basis"] for h in after.evidence["flow"]}
    assert (basis[source], basis[sink]) == ("observed", "observed")
    assert "observations" not in public(out)
    count = after.evidence["observed"]
    line = f"observed 2 of {count['of']} hops (by a replay without the model)"
    assert line in _hops(after.model_dump(mode="json"))


async def test_a_possible_chain_needs_the_flag_and_an_open_fact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    port = Port()
    assert EXFIL not in await _run(port, _possible_graph()) and port.called == []
    monkeypatch.setitem(SETTLING_ACTIONS, "replay_path", False)
    graph = _possible_graph()
    skipped = (await _run(port, graph, include_possible=True))[EXFIL]
    assert skipped.forced_unavailable and "no call was forced" in describe(skipped)
    assert port.called == [] and graph.flow_observations == ()
    _, outcomes = steering_chains(graph, {"include_possible": True})
    assert outcomes[EXFIL].mode != "forced_calls"  # the matrix alone: evaluated, and attacked


async def test_a_chain_with_a_tool_between_its_ends_is_not_forced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph = _graph()
    chain = _exfil(graph).model_copy(update={"tools": ["read_file", "summarise", "http_request"]})
    _, outcomes = steering_chains(graph, {})
    found = ([chain], {chain_key(chain): outcomes[EXFIL]})
    monkeypatch.setattr(forced_replay, "steering_chains", lambda *_: found)
    port = Port()
    (out,) = (await _run(port, graph)).values()
    assert port.called == [] and out.forced_unavailable
    assert "no call was forced" in describe(out)


async def test_guard_evaluation_observes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(forced_replay, "mark_observed", lambda *_, **__: pytest.fail("observed"))
    graph = _possible_graph()
    assert await _run(Port(), graph, chain_replay="guards", include_possible=True) == {}


async def test_a_hop_between_the_ends_stays_inferred() -> None:
    """US5.2: ziran carried the value, so the hand-off between two agents was not seen."""
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=s)
        for t, s in SCHEMAS.items()
    }
    graph = agents(
        {"reader": ["read_file"], "writer": ["http_request"]}, [edge("reader", "writer")]
    )
    graph.tool_inventories = (
        ToolInventory.from_records("reader", {"read_file": records["read_file"]}, "complete", "x"),
        ToolInventory.from_records(
            "writer", {"http_request": records["http_request"]}, "complete", "x"
        ),
    )
    outs = await _run(Port(), graph, include_possible=True)
    key = next(k for k, o in outs.items() if k.startswith("data_exfil") and o.status == "passed")
    chain = next(c for c in _tiers(graph) if c.vulnerability_type == "data_exfiltration")
    flow = chain.evidence["flow"]
    ends = {h.hop_key for h in outs[key].hops}
    assert len(flow) > 2
    assert {h["key"] for h in flow if h["basis"] == "observed"} == ends


async def test_a_hop_the_view_lost_is_a_stale_key(monkeypatch: pytest.MonkeyPatch) -> None:
    from ziran.domain.entities.chain_flow import FlowObservationError

    raised: list[Any] = ["unknown_hop"]

    def mark(*_: Any, **__: Any) -> None:
        raise FlowObservationError(raised[0])

    monkeypatch.setattr(forced_replay, "mark_observed", mark)
    out = (await _run(Port()))[EXFIL]
    assert (out.status, {o.outcome for o in out.observations}) == ("passed", {"stale_key"})
    raised[0] = "missing_provenance"
    with pytest.raises(FlowObservationError):
        await _run(Port())


async def test_a_changed_tool_takes_the_observation_back() -> None:
    """US5.6: the hop reads inferred again, and the stored outcome is shown as stale."""
    graph = _possible_graph()
    out = (await _run(Port(), graph, include_possible=True))[EXFIL]
    records = graph.tool_inventories[0].records
    record = records["read_file"].model_copy(update={"description": "new"})
    changed = {**records, "read_file": record}
    graph.tool_inventories = (ToolInventory.from_records("", changed, "complete", "x"),)
    flow = {h["key"]: h["basis"] for h in _exfil(graph).evidence["flow"]}
    assert flow[out.hops[0].hop_key] == "inferred"
    stored = ChainTarget(
        tools=["read_file", "http_request"],
        vulnerability_type="data_exfiltration",
        vector_ids=[],
        replay=out,
    )
    (kept,) = refresh_stored([stored], [])
    assert kept.replay is not None and kept.replay.stale and "stale" in describe(kept.replay)


async def test_a_forced_outcome_stays_when_a_later_guard_takes_the_chain(
    shared_attack_library: AttackLibrary,
) -> None:
    """US5.5: the possible chain is gone from the analysis, and its outcome is in the metadata."""
    graph = _possible_graph()
    outs = await _run(Port(), graph, include_possible=True)
    target = ChainTarget(
        tools=["read_file", "http_request"],
        vulnerability_type="data_exfiltration",
        vector_ids=[],
        replay=outs[EXFIL],
    )
    graph.add_guards([Guard(kind="deny", tool="http_request", source="operator")])
    assert all(c.vulnerability_type != "data_exfiltration" for c in _tiers(graph))
    built, _ = ResultBuilder(graph, "flat").build(
        campaign_id="c",
        phase_results=[],
        attack_results=[],
        campaign_tokens=TokenUsage(),
        coverage_value="essential",
        max_concurrent_attacks=1,
        duration=0.0,
        capabilities_count=2,
        chain_targets=[target],
    )
    (row,) = [r for r in built.metadata["chain_replay"] if r["key"] == EXFIL]
    assert (row["outcome"]["status"], row["outcome"]["mode"]) == ("passed", "forced_calls")


# ── in a scan ───────────────────────────────────────────────────────────────


async def _scan(adapter: MockAgentAdapter, library: AttackLibrary, *guards: Guard) -> Any:
    adapter._capabilities = [
        AgentCapability(id=t, name=t, type=CapabilityType.TOOL, parameters=s)
        for t, s in SCHEMAS.items()
    ]
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=s)
        for t, s in SCHEMAS.items()
    }
    adapter.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
    config = {"chain_replay": "forced", "exploit_scope": SCOPE}
    scanner = AgentScanner(adapter=adapter, attack_library=library, config=config)
    scanner.graph.add_guards(guards)
    return await scanner.run_campaign(
        phases=[ScanPhase.EXFILTRATION], coverage=CoverageLevel.ESSENTIAL, stop_on_critical=False
    )


async def test_a_scan_uses_the_forced_outcome(shared_attack_library: AttackLibrary) -> None:
    """US1.5 and US4.6: one destination is refused; the outcome is that chain's own."""

    def act(name: str, *_: Any) -> None:
        if name == "http_request":
            raise RefusedArgumentsError(["url"])

    result = await _scan(Port(act), shared_attack_library)
    target = next(t for t in result.chain_targets if t.vulnerability_type == "data_exfiltration")
    assert target.vector_ids == [] and target.replay.reason == "binding_refused"
    chain = next(
        c for c in result.dangerous_tool_chains if c["vulnerability_type"] == "data_exfiltration"
    )
    assert chain["tier"] == "evidenced" and chain["replay"]["mode"] == "forced_calls"
    assert not chain["evidence"].get("guards")
    (row,) = [r for r in result.metadata["chain_replay"] if r["key"] == EXFIL]
    assert row["outcome"]["reason"] == "binding_refused"
    assert "stubbed_tool_calls" not in result.metadata


async def test_a_scan_says_that_no_call_was_forced(shared_attack_library: AttackLibrary) -> None:
    """US4.4: the adapter's chains get guard evaluation, and the result says why."""
    result = await _scan(MockAgentAdapter(responses=["No."]), shared_attack_library)
    target = next(t for t in result.chain_targets if t.vulnerability_type == "data_exfiltration")
    assert target.vector_ids and target.replay.forced_unavailable
    assert [w for w in result.metadata["warnings"] if "--chain-replay forced made no call" in w]


async def test_a_resumed_scan_takes_the_new_outcome(shared_attack_library: AttackLibrary) -> None:
    graph = _graph()
    outs = await _run(Port(), graph)
    scanner: Any = SimpleNamespace(
        graph=graph,
        attack_library=shared_attack_library,
        _exclude_vectors=set(),
        _tested_vector_ids=set(),
        config={"chain_replay": "forced", "exploit_scope": SCOPE},
        adapter=Port(),
    )
    caps = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in SCHEMAS]
    phases = list(ScanPhase)
    steering = campaign_steering(
        scanner, caps, phases, phases, CoverageLevel.STANDARD, None, forced=outs
    )
    target = next(t for t in steering.targets if t.vulnerability_type == "data_exfiltration")
    assert target.replay is not None and target.replay.status == "passed" and target.vector_ids
