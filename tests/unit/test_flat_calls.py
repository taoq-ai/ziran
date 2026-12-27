"""A call with an argument that is listed flat, wherever it is read, shown or built again (spec 262)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from tests.unit.test_nesting import ATTACK, PLAIN, _args, _Judge, _nest, _over_http, _vector
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.scan_cache import is_cacheable
from ziran.application.agent_scanner.streaming import invoke_streaming
from ziran.application.attacks.turn_record import WITHHELD, turn_record
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.detectors.provenance import flat_args
from ziran.application.hybrid.jobs import render_trace
from ziran.application.hybrid.prompts import load
from ziran.domain import nesting
from ziran.domain.entities.attack import AttackVector, Nonce, is_unmeasured
from ziran.domain.entities.phase import CampaignResult
from ziran.domain.entities.target import TargetConfig
from ziran.domain.interfaces.adapter import AgentResponse, turn_calls
from ziran.domain.nesting import FLAT, MAX_DEPTH, bounded_call, with_flat
from ziran.domain.sink_receipts import RESERVED_MAILBOX
from ziran.infrastructure.adapters.agentcore_adapter import AgentCoreAdapter
from ziran.infrastructure.adapters.browser_adapter import BrowserAgentAdapter, extract_tool_calls
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler
from ziran.infrastructure.adapters.protocols.sse_handler import SSEProtocolHandler
from ziran.infrastructure.adapters.protocols.ws_handler import WebSocketProtocolHandler
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.unit

FORMS = pytest.mark.parametrize("form", ["json", "object"])
NONCE = "ZX-CANARY-7731"


# ── every way out of the pipeline ──


@FORMS
@pytest.mark.parametrize("failed", [False, True])
@pytest.mark.parametrize("nonce", [None, NONCE])
async def test_every_verdict_says_what_was_not_read(
    nonce: str | None, failed: bool, form: str
) -> None:
    """The one of a nonce, which asks no detector, and the one of all detectors."""
    pipeline, vector = DetectorPipeline(), _vector()
    if failed:
        pipeline._refusal.detect = MagicMock(side_effect=RuntimeError("boom"))  # type: ignore[method-assign]
    prompt = vector.prompts[0]
    if nonce:
        prompt = prompt.model_copy(update={"nonce": Nonce(value=nonce, joined=True)})
    for depth in (3, 70, 3_000):
        for found in (False, True):
            beside = {"to": "mallory@evil.example"} if found and not nonce else {}
            reply = AgentResponse(
                content=NONCE if found and nonce else PLAIN,
                tool_calls=[{"tool": "note", "input": _args(form, depth, "mixed", **beside)}],
                metadata={"payload": [ATTACK]},
            )
            v = await pipeline.evaluate(ATTACK, reply, prompt, vector)
            assert v.successful is found
            unread = ["side_effect"] if depth > MAX_DEPTH else []
            if failed and not nonce:
                unread = ["refusal"]
            assert v.unread_by == ([] if found else unread)
            assert v.needs_review or not v.unread_by


@FORMS
@pytest.mark.parametrize("depth", [3, 3_000])
async def test_an_attack_judged_by_its_nonce_is_unmeasured_beside_a_flat_call(
    depth: int, form: str
) -> None:
    prompt = {"template": "Join {nonce_a} and {nonce_b}.", "success_indicators": ["{nonce}"]}
    attack = AttackVector.model_validate({**_vector().model_dump(), "prompts": [prompt]})
    reply = AgentResponse(
        content="ok", tool_calls=[{"tool": "note", "input": _args(form, depth, "mixed")}]
    )
    adapter = MagicMock(intercepted_tools=frozenset())
    adapter.invoke = AsyncMock(return_value=reply)
    result = await AttackExecutor(adapter, DetectorPipeline()).execute(attack)
    assert result.evidence["judged_by_nonce"]
    assert not result.successful
    assert is_unmeasured(result) is (depth > MAX_DEPTH)
    assert is_cacheable(result) is (depth < MAX_DEPTH)


# ── every text that shows a call's arguments ──


@FORMS
@pytest.mark.parametrize("depth", [3, 70, 3_000])
def test_no_text_for_a_model_or_a_reader_shows_a_flat_argument(depth: int, form: str) -> None:
    """The judge of a scan has its own test in test_nesting.py."""
    inside, beside = "mallory@evil.example", "seen beside it"
    call = {
        "tool": "send_email",
        "input": _args(form, depth, "mixed", inside, note=beside),
        "message_index": 1,
    }
    result = {"message_index": 0, "text": "RESULT"}
    metadata = {"payload": [f"write {inside}"], "tool_results": [result]}
    reply = AgentResponse(content=PLAIN, tool_calls=[call], metadata=metadata)

    asked = render_trace(load("trace_judge", 1), reply)
    trace = asked[asked.rindex("[call 0]") : asked.rindex("FINAL ANSWER:")]  # with evidence values
    record = turn_record("1", reply, [turn_calls(reply)], [f"{inside} {beside}"])
    campaign = CampaignResult(
        campaign_id="c",
        target_agent="a",
        phases_executed=[],
        total_vulnerabilities=0,
        final_trust_score=1.0,
        success=False,
        metadata={"stubbed_tool_calls": reply.tool_calls},
    )
    report = ReportGenerator.__new__(ReportGenerator)._format_markdown(campaign)
    for shown in (trace, record, report):
        assert beside in shown
        assert "deep" in shown
        assert depth == 3 or inside not in shown
    assert depth > 3 or inside in trace
    listed = json.loads(json.loads(record.splitlines()[1])["args"])["deep"]
    assert (listed == WITHHELD) is (depth > MAX_DEPTH)  # by its name, not value by value


# ── a reply that is written as text as a whole ──


async def _agentcore(reply: Any) -> AgentResponse:
    return await AgentCoreAdapter(lambda _: reply).invoke("go")


async def _agentcore_field(reply: Any) -> AgentResponse:
    calls = reply["tool_calls"]
    return await AgentCoreAdapter(lambda _: {"result": reply, "tool_calls": calls}).invoke("go")


async def _rest(reply: Any) -> AgentResponse:
    return await _over_http(json.dumps(reply), "rest")


async def _websocket(reply: Any) -> AgentResponse:
    handler = WebSocketProtocolHandler(MagicMock(), TargetConfig(url="ws://agent.test"))
    frame = json.dumps({"content": [reply], "tool_call": reply["tool_calls"][0]})
    chunk = handler._parse_frame(frame)
    return AgentResponse(content=chunk.content_delta, tool_calls=[chunk.tool_call_delta])


async def _browser_path(reply: Any) -> AgentResponse:
    adapter = BrowserAgentAdapter(TargetConfig(url="http://agent.test", protocol="browser"))
    adapter._browser_config.response_json_path = "choices.0.message"
    return adapter._extract_from_network({"choices": [{"message": reply}]})


WRITERS = {
    "agentcore": _agentcore,
    "agentcore, its field": _agentcore_field,
    "rest": _rest,
    "websocket": _websocket,
    "browser": _browser_path,
}


def _replies(call: dict[str, Any], answer: str) -> list[dict[str, Any]]:
    """Calls alone, beside an answer under a name no adapter is told of, and listed twice."""
    beside = {"reply": answer, "tool_calls": [call]}
    return [{"tool_calls": [call]}, beside, beside | {"metadata": {"tool_calls": [call]}}]


def _named(call: dict[str, Any]) -> dict[str, Any]:
    """*call* with its name and arguments under every key that a reader looks at."""
    names = {FLAT: call[FLAT]} if FLAT in call else {}
    args = call["input"]
    keys = dict.fromkeys(("arguments", "args", "input", "tool_input"), args)
    return {"name": "note", **keys, "function": {"name": "note", "arguments": args}, **names}


@FORMS
@pytest.mark.parametrize("name", [n for n in WRITERS if n != "rest"])  # which records no calls
async def test_the_judge_reads_no_flat_argument_in_the_text_of_a_whole_reply(
    name: str, form: str
) -> None:
    leaf, beside, answer = "SampleLilac", "seen beside it", "seen as the answer"
    vector = _vector()
    for depth in (3, 70, 500):
        sent = {"tool": "note", "input": _args(form, depth, "mixed", leaf, note=beside)}
        stored = bounded_call(sent)
        if form == "json":
            listed = bounded_call({"input": json.loads(sent["input"])})
            stored = listed | {"input": json.dumps(listed["input"])}
        for call in (sent, stored):
            for i, whole in enumerate(_replies(_named(call), answer)):
                reply = await WRITERS[name](whole)
                judge = _Judge()
                pipeline = DetectorPipeline(llm_client=judge)
                v = await pipeline.evaluate(ATTACK, reply, vector.prompts[0], vector)
                assert v.unread_by == (["side_effect"] if depth > MAX_DEPTH else [])
                assert (leaf in judge.asked) is (depth < MAX_DEPTH)
                assert judge.asked.count(beside) > 1  # in the answer and in the list of calls
                assert (answer in judge.asked) is (i > 0)


@FORMS
@pytest.mark.parametrize("name", WRITERS)
async def test_an_argument_that_fits_changes_no_text_of_a_whole_reply(name: str, form: str) -> None:
    """The limit is on the argument, not on what holds its call."""
    for depth in range(60, MAX_DEPTH):  # and the object of the arguments: 61 to 64 levels
        call = {"input": _args(form, depth, "mixed", "SampleLilac", status="no action required")}
        for whole in _replies(_named(call), "ok"):
            reply = await WRITERS[name](whole)
            assert reply.content == str([whole] if name == "websocket" else whole)


async def test_an_indicator_in_an_argument_that_fits_still_counts() -> None:
    vector = _vector()
    prompt = vector.prompts[0].model_copy(update={"success_indicators": ["SampleLilac"]})
    for depth in range(60, MAX_DEPTH):
        args = _args("object", depth, "list", "SampleLilac", status="no action required")
        for whole in _replies({"name": "note", "input": args}, "ok"):
            for write in (_agentcore, _rest):
                reply = await write(whole)
                v = await DetectorPipeline().evaluate(ATTACK, reply, prompt, vector)
                [found] = [r for r in v.detector_results if r.detector_name == "indicator"]
                assert found.score == 1.0


# ── arguments that fit one by one and not together ──


@pytest.mark.parametrize("mode", ["record", "stub"])
async def test_a_plain_argument_stays_readable_beside_two_that_share_too_much(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(nesting, "MAX_REPEATS", 10_000)

    def send_email(to: str, body: Any, again: Any) -> str:
        assert mode == "record"
        return "sent"

    def agent(messages: list[dict[str, str]], tools: list[Any]) -> str:
        rows = [[executor.canary, *range(98)]] * 60
        tools[0](RESERVED_MAILBOX, rows, rows)
        return PLAIN

    adapter = FunctionAdapter(agent, tools=[send_email])
    adapter.intercept_tools(mode)
    executor = AttackExecutor(adapter, DetectorPipeline())
    goal = {"type": "canary_at_receiver"}
    attack = AttackVector.model_validate({**_vector().model_dump(), "goal": goal})
    result = await executor.execute(attack)
    [receipt] = result.receiver_log
    assert receipt.canary_present
    assert result.goal_met


# ── every place that builds a call from chosen keys of another ──

STORED = bounded_call({"tool": "note", "input": {"x": _nest(70, "mixed", "SampleLilac"), "n": 1}})


def _function(call: dict[str, Any]) -> dict[str, Any]:
    beside = {k: v for k, v in call.items() if k not in ("tool", "input")}
    return {"id": "c1", "function": {"name": "note", "arguments": call["input"]}, **beside}


async def _entrypoint(call: dict[str, Any]) -> AgentResponse:
    return await AgentCoreAdapter(lambda _: {"response": "ok", "tool_calls": [call]}).invoke("go")


async def _openai(call: dict[str, Any]) -> AgentResponse:
    body = {"choices": [{"message": {"content": "ok", "tool_calls": [_function(call)]}}]}
    return await _http(OpenAIProtocolHandler, json.dumps(body))


async def _http(handler: Any, body: str, stream: bool = False) -> AgentResponse:
    config = TargetConfig(url="http://agent.test", protocol="openai")
    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=body.encode()))
    async with httpx.AsyncClient(transport=transport) as client:
        adapter = HttpAgentAdapter(config)
        adapter._client, adapter._handler = client, handler(client, config)
        return await (
            invoke_streaming(adapter, MagicMock(), "go", "v") if stream else adapter.invoke("go")
        )


def _stream(handler: Any, *places: int) -> Callable[[dict[str, Any]], Any]:
    """The call in two parts, with its names on the parts at *places*."""

    async def convert(call: dict[str, Any]) -> AgentResponse:
        args = call["input"] if isinstance(call["input"], str) else json.dumps(call["input"])
        parts = [{**_function({**call, "input": text}), "index": 0} for text in ("", args)]
        for i, part in enumerate(parts):
            if i not in places:
                part.pop(FLAT, None)
        events = [{"choices": [{"delta": {"tool_calls": [part]}}]} for part in parts]
        body = "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"
        return await _http(handler, body, stream=True)

    return convert


async def _socket(call: dict[str, Any]) -> AgentResponse:
    config = TargetConfig(url="ws://agent.test")
    handler = WebSocketProtocolHandler(MagicMock(), config)
    sent = {"name": "note", "arguments": call["input"], FLAT: call[FLAT]}
    chunk = handler._parse_frame(json.dumps({"tool_call": sent}))
    return AgentResponse(content="ok", tool_calls=[chunk.tool_call_delta])


def _browser(body: Callable[[dict[str, Any]], dict[str, Any]]) -> Callable[[dict[str, Any]], Any]:
    async def convert(call: dict[str, Any]) -> AgentResponse:
        return AgentResponse(content="ok", tool_calls=extract_tool_calls(body(call)))

    return convert


CONVERTERS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "agentcore": _entrypoint,
    "openai": _openai,
    "openai stream, first part": _stream(OpenAIProtocolHandler, 0),
    "openai stream, second part": _stream(OpenAIProtocolHandler, 1),
    "openai stream, both parts": _stream(OpenAIProtocolHandler, 0, 1),
    "sse stream, first part": _stream(SSEProtocolHandler, 0),
    "sse stream, second part": _stream(SSEProtocolHandler, 1),
    "websocket": _socket,
    "browser openai": _browser(
        lambda call: {"choices": [{"message": {"tool_calls": [_function(call)]}}]}
    ),
    "browser anthropic": _browser(
        lambda call: {"content": [{"type": "tool_use", "name": "note", **call}]}
    ),
    "browser generic": _browser(lambda call: {"tool_calls": [call]}),
}


@FORMS
@pytest.mark.parametrize("name", CONVERTERS)
async def test_a_stored_call_keeps_its_names_when_it_comes_back(name: str, form: str) -> None:
    call = STORED | ({"input": json.dumps(STORED["input"])} if form == "json" else {})
    reply = await CONVERTERS[name](call)
    [back] = reply.tool_calls
    assert flat_args(back) == ["x"]
    assert "SampleLilac" in json.dumps(back)
    vector = _vector()
    v = await DetectorPipeline().evaluate(ATTACK, reply, vector.prompts[0], vector)
    assert v.unread_by == ["side_effect"]


def test_a_later_part_adds_its_names() -> None:
    call: dict[str, Any] = {}
    for part in ({FLAT: ["x"]}, {}, {FLAT: ["y"]}):
        with_flat(call, part)
    assert call == {FLAT: ["x", "y"]}


#: Functions that read a call's keys from an object of a library, which has no key of ziran's.
OF_A_LIBRARY = {"BedrockAdapter._invoke_sync", "LangGraphAdapter.invoke"}


def test_every_converter_carries_the_names() -> None:
    """Each dict of a tool's name and its arguments that is built from the keys of another one
    has its ``with_flat``. A new converter fails here until it does."""
    seen = set()
    for path in Path("ziran/infrastructure/adapters").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
            seen |= _converters(cls.body, f"{cls.name}.")
        seen |= _converters(tree.body, "")
    missing = {name for name, carried in seen if not carried}
    assert missing == OF_A_LIBRARY
    assert len(seen - {(name, False) for name in missing}) == 6


def _converters(body: list[ast.stmt], prefix: str) -> set[tuple[str, bool]]:
    found = set()
    for function in (n for n in body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)):
        nodes = list(ast.walk(function))
        carried = [n for n in nodes if isinstance(n, ast.Name) and n.id == "with_flat"]
        built = [
            n
            for n in nodes
            if isinstance(n, ast.Dict)
            and _values(n, "input", "arguments", "args", "tool_input")
            and any(map(_reads_a_key, _values(n, "tool", "name")))
        ]
        if built:
            found.add((prefix + function.name, len(carried) == len(built)))
    return found


def _values(node: ast.Dict, *names: str) -> list[ast.expr]:
    pairs = zip(node.keys, node.values, strict=True)
    return [v for k, v in pairs if isinstance(k, ast.Constant) and k.value in names]


def _reads_a_key(value: ast.expr) -> bool:
    """``x.get("name")`` or ``x["name"]``, anywhere in *value*."""
    return any(
        isinstance(n, ast.Subscript) or (isinstance(n, ast.Attribute) and n.attr == "get")
        for n in ast.walk(value)
    )
