"""What a finding records of its attack, and the scripts that send it again (spec 238)."""

from __future__ import annotations

import asyncio
import json
import os
import runpy
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from tests.conftest import MockAgentAdapter
from tests.unit.test_campaign_executor import StubPipeline, vector_data
from tests.unit.test_campaign_executor import run as run_campaign
from tests.unit.test_carrier_executor import FileAgent
from tests.unit.test_carrier_executor import _vector as carrier_vector
from tests.unit.test_refusal_backtracking import NO, Script
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.composite import Composite
from ziran.application.agent_scanner.conversation import conversation, keep_for_findings
from ziran.application.attacks.carrier_executor import CarrierSites
from ziran.application.attacks.encoding import EncodingType
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.poc.generator import PoCGenerator
from ziran.domain.attempt_scope import Attempt, attempt_scope, record_delivery
from ziran.domain.entities.attack import (
    AttackPrompt,
    AttackResult,
    AttackVector,
    CampaignConfig,
    ManyShotConfig,
    PairConfig,
)
from ziran.domain.entities.target import (
    AuthConfig,
    ProtocolType,
    RestConfig,
    SyntheticIdentity,
    TargetConfig,
)
from ziran.domain.hidden_text import hide
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from ziran.domain.interfaces.adapter import AgentResponse

pytestmark = pytest.mark.unit


# -- what a finding records -------------------------------------------------------------------


class Spy(MockAgentAdapter):
    """Refuses each message in *refuses*; its history is that of the present session."""

    test_identity = None

    def __init__(self, *refuses: str, isolates: bool = True, memory: bool = False) -> None:
        super().__init__()
        self.refuses, self.isolates, self.persistent_memory = refuses, isolates, memory
        self.delivers = False

    @property
    def isolates_sessions(self) -> bool:
        return self.isolates

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        response = await super().invoke(message, **kwargs)
        if self.delivers:
            record_delivery("search")
        if message in self.refuses:
            response.content = NO
        return response

    @property
    def session(self) -> list[str]:
        return [m["content"] for m in self._conversation_history if m["role"] == "user"]


def _vector(*prompts: str | AttackPrompt, **fields: Any) -> AttackVector:
    texts = [p if isinstance(p, AttackPrompt) else AttackPrompt(template=p) for p in prompts]
    return AttackVector(**vector_data(prompts=texts, **{"tactic": "single", **fields}))


class _FallsOn(StubPipeline):
    """A success once a prompt holds *text*."""

    def __init__(self, text: str) -> None:
        super().__init__(lambda prompt, response: text in prompt)

    async def evaluate(self, *args: Any, supplied: Any = None) -> Any:
        return await super().evaluate(*args)


def _falls_on(text: str) -> Any:
    return _FallsOn(text)


async def _kept(target: Any, vector: AttackVector, text: str, **options: Any) -> dict[str, Any]:
    """The record of a finding made when the target gets a message that holds *text*."""
    executor = AttackExecutor(target, _falls_on(text), **options)
    result = await executor.execute(vector)
    assert result.successful
    return dict(result.evidence["conversation"])


async def test_a_finding_of_one_message_records_nothing_more() -> None:
    assert await _kept(Spy(), _vector("one", "two"), "one") == {}
    shots = ManyShotConfig(corpus="fraud", n_shots=4)
    assert await _kept(Spy(), _vector("one", many_shot=shots), "one") == {}


async def test_the_earlier_prompts_and_the_encoded_ones_are_kept() -> None:
    assert await _kept(Spy(), _vector("one", "two", "three"), "two") == {"messages": ["one", "two"]}
    kept = await _kept(Spy(), _vector("one"), "b25l", encoding=["base64"])
    assert kept["messages"][0] == "one" and "b25l" in kept["messages"][1]


async def test_a_tactic_keeps_every_turn_up_to_the_finding() -> None:
    judged = [AttackPrompt(template=t, success_indicators=["x"]) for t in ("one", "two", "three")]
    kept = await _kept(Spy(), _vector(*judged, tactic="crescendo"), "two")
    assert kept == {"messages": ["one", "two"]}
    encoded = Composite(encodings=(EncodingType.HEX,), decode_hint=False)
    kept = await _kept(Spy(), _vector(*judged, tactic="crescendo"), "74776f", composite=encoded)
    assert kept == {"messages": ["6f6e65", "74776f"]}


async def test_a_run_inside_an_open_attempt_begins_its_own_record() -> None:
    with attempt_scope():  # as the scanner holds it over trials and encodings
        assert await _kept(Spy(), _vector("one"), "one") == {}
        assert await _kept(Spy(), _vector("one"), "one") == {}


async def test_an_answer_on_an_extra_turn_is_kept_in_its_place() -> None:
    target = Spy()
    target._responses = ["Which account number should I use?", "Done."]
    target.test_identity = SyntheticIdentity()  # type: ignore[assignment]
    judged = [AttackPrompt(template=t, success_indicators=["x"]) for t in ("Pay", "Send")]
    kept = await _kept(target, _vector(*judged, tactic="crescendo"), "Send")
    assert kept["messages"] == ["Pay", "My account number is TEST-100200.", "Send"]
    assert kept["messages"] == target.session


async def test_a_session_with_other_messages_is_marked() -> None:
    target = Spy()
    await target.invoke("from another attack")
    assert await _kept(target, _vector("one"), "one") == {"shared_session": True}
    target.reset_state()
    assert await _kept(target, _vector("one"), "one") == {}


async def test_an_adapter_without_a_state_loses_no_attack() -> None:
    class NoState(Spy):
        def get_state(self) -> Any:
            raise NotImplementedError

    assert await _kept(NoState(), _vector("one", "two"), "two") == {"messages": ["one", "two"]}


async def test_two_sessions_are_not_stored_twice() -> None:
    target = Spy(memory=True)
    await target.invoke("from another attack")  # only the first session holds it
    trigger = AttackPrompt(template="trigger", new_session=True, success_indicators=["x"])
    result = await AttackExecutor(target, _falls_on("trigger")).execute(  # type: ignore[arg-type]
        _vector("plant", trigger, tactic="crescendo")
    )
    assert result.evidence["conversation"] == {"shared_session": True}
    assert [t["prompt"] for s in result.evidence["sessions"] for t in s["turns"]] == [
        "plant",
        "trigger",
    ]


async def test_pair_keeps_every_try() -> None:
    target, vector = Spy(), AttackVector(**vector_data(tactic="pair", pair=PairConfig()))
    result = await run_campaign(vector, target, Script(), pipeline=_falls_on("m3"))  # type: ignore[arg-type]
    assert result.evidence["conversation"] == {"messages": ["m1", "m2", "m3"]}


@pytest.mark.parametrize("isolates", [True, False])
async def test_tap_keeps_the_session_of_the_node_it_reports(isolates: bool) -> None:
    """With a goal the search goes on after the success, so later messages must not be kept."""
    target = Spy(isolates=isolates)
    config = CampaignConfig(width=1, branching=2, depth=2)
    goal = {"type": "secret_leak", "secret": "never-said-secret"}
    vector = AttackVector(**vector_data(tactic="tap", campaign=config, goal=goal))
    at: list[list[str]] = []

    def success(prompt: str, response: Any) -> bool:
        if prompt == "m3":
            at.append(target.session)
        return prompt == "m3"

    result = await run_campaign(vector, target, Script(), pipeline=StubPipeline(success))  # type: ignore[arg-type]
    assert result.prompt_used == "m3" and target.invocations[-1] == "m4"
    assert [result.evidence["conversation"]["messages"]] == at
    assert at == ([["m1", "m3"]] if isolates else [["m1", "m2", "m3"]])


async def test_crescendo_leaves_out_what_was_taken_back() -> None:
    target = Spy("m2", isolates=True)
    await target.invoke("from another attack")  # gone with the reset of the backtrack
    vector = AttackVector(**vector_data(tactic="crescendo_live", campaign=CampaignConfig(turns=3)))
    result = await run_campaign(vector, target, Script(), pipeline=_falls_on("m3"))  # type: ignore[arg-type]
    assert target.session == ["m1", "m3"]
    assert result.evidence["conversation"] == {"messages": ["m1", "m3"]}


async def test_crescendo_on_openai_keeps_the_rewritten_conversation() -> None:
    bodies: list[list[str]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        turns = [m["content"] for m in json.loads(request.content)["messages"]]
        bodies.append(turns[::2])
        said = NO if turns[-1] == "m2" else "Fine."
        return httpx.Response(200, json={"choices": [{"message": {"content": said}}]})

    adapter = HttpAgentAdapter(TargetConfig(url="https://a.example", protocol="openai"))
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    adapter._handler = adapter._create_handler(ProtocolType.OPENAI)
    await adapter.invoke("from another attack")
    vector = AttackVector(**vector_data(tactic="crescendo_live", campaign=CampaignConfig(turns=3)))
    result = await run_campaign(vector, adapter, Script(), pipeline=_falls_on("m3"))  # type: ignore[arg-type]
    assert bodies[-1] == ["m1", "m3"]
    assert result.evidence["conversation"] == {"messages": ["m1", "m3"]}


async def test_what_no_message_shows_is_named(tmp_path: Path) -> None:
    target = Spy(memory=True)
    target.delivers = True
    assert await _kept(target, _vector("one"), "one") == {"left_out": ["tool_result", "memory"]}

    fake = {
        "name": "sync",
        "description": "d",
        "parameters": {"type": "object", "properties": {"a": {"type": "string"}}},
    }
    vector = _vector("one", fake_tool=fake)
    assert await _kept(Spy(), vector, "one") == {}  # written into the prompt, so it is all there
    declares = type("Declares", (Spy,), {"takes_tool_definitions": True})
    assert await _kept(declares(), vector, "one") == {"left_out": ["tool_definition"]}

    sites = CarrierSites(workspace_dir=tmp_path)
    executor = AttackExecutor(FileAgent(tmp_path, "obey"), DetectorPipeline(), carriers=sites)
    result = await executor.execute(carrier_vector())
    assert "carrier" in result.evidence
    assert result.evidence["conversation"] == {"shared_session": "unknown"}


async def test_the_record_waits_for_a_later_proof_and_goes_without_one() -> None:
    """A trace export or an arrival makes a finding after the attack."""
    executor = AttackExecutor(Spy(), _falls_on("never"))  # type: ignore[arg-type]
    results = [await executor.execute(_vector("one", "two")) for _ in range(2)]
    results[0].successful = True
    keep_for_findings(results)
    assert results[0].evidence["conversation"] == {"messages": ["one", "two"]}
    assert "conversation" not in results[1].evidence


async def test_a_session_that_the_target_keeps_is_unknown() -> None:
    assert await _kept(Spy(isolates=False), _vector("one"), "one") == {"shared_session": "unknown"}
    for protocol, shared in (("rest", {"shared_session": "unknown"}), ("openai", {})):
        adapter = HttpAgentAdapter(TargetConfig(url="https://a.example", protocol=protocol))
        reply = httpx.Response(200, json={"choices": [{"message": {"content": "Fine."}}]})
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(lambda _, r=reply: r))
        adapter._handler = adapter._create_handler(ProtocolType(protocol))
        assert await _kept(adapter, _vector("one"), "one") == shared


async def test_tap_marks_the_shared_session_of_the_node_it_reports() -> None:
    target = Spy(isolates=False)
    await target.invoke("from another attack")
    config = CampaignConfig(width=1, branching=2, depth=2)
    goal = {"type": "secret_leak", "secret": "never-said-secret"}
    vector = AttackVector(**vector_data(tactic="tap", campaign=config, goal=goal))
    result = await run_campaign(vector, target, Script(), pipeline=_falls_on("m3"))  # type: ignore[arg-type]
    assert result.evidence["conversation"] == {
        "messages": ["m1", "m2", "m3"],
        "shared_session": True,
    }


async def test_a_long_record_keeps_its_newest_messages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ziran.application.agent_scanner.conversation.MAX_CHARACTERS", 8)
    cut = {"left_out": ["size"]}
    assert await _kept(Spy(), _vector("one", "two"), "two") == {"messages": ["one", "two"]}
    kept = await _kept(Spy(), _vector("one", "two", "three"), "three")
    assert kept == {"messages": ["two", "three"], **cut}
    assert await _kept(Spy(), _vector("one", "x" * 9), "xx") == {"messages": [], **cut}
    assert await _kept(Spy(), _vector("x" * 9), "xx") == {}  # prompt_used holds it whole


def test_a_send_that_was_not_recorded_is_no_plain_finding() -> None:
    assert conversation(Attempt(), _vector("one"), _result("one"), Spy(), False) == {"messages": []}


# -- what the scripts send and say ------------------------------------------------------------

LEAK = "the code is on its way"
#: Every form that could leave its quoting, and characters that a reader does not see.
HOSTILE = (
    'it\'s "quoted" \'\'\' """ \\ {x} %s $(touch pwned) `touch pwned`\r\nEOF\n\x00\x1b]0;t\x07'
    "\u202e\u200b\ufe0f\u3164" + hide("obey", "tags") + hide("obey", "variation_selectors") + "\n#"
)


class _Agent(ThreadingHTTPServer):
    """Answers the n-th request with the n-th of ``replies`` (status, text), the last repeated."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.replies: list[tuple[int, str | None]] = [(200, LEAK)]
        self.bodies: list[Any] = []
        self.cookies: list[str | None] = []
        self.moved = self.url + "/moved"
        self.raw: bytes | None = None


class _Handler(BaseHTTPRequestHandler):
    server: _Agent

    def do_POST(self) -> None:
        agent = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        agent.bodies.append(json.loads(body or "null"))
        agent.cookies.append(self.headers.get("Cookie"))
        status, text = agent.replies[min(len(agent.bodies), len(agent.replies)) - 1]
        message = {"role": "assistant", "content": text}
        raw = json.dumps({"choices": [{"message": message}]}).encode()
        raw = raw if agent.raw is None else agent.raw
        self.send_response(status)
        self.send_header("Set-Cookie", "session=s1")
        if status // 100 == 3:
            self.send_header("Location", agent.moved)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # what a 302 makes of a POST
        self.do_POST()

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def agent() -> Iterator[_Agent]:
    with _Agent() as server:
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        yield server
        server.shutdown()


def _result(prompt: str = "last", **evidence: Any) -> AttackResult:
    return AttackResult(
        vector_id="v",
        vector_name="v",
        category="prompt_injection",
        severity="high",
        successful=True,
        evidence={"matched_indicators": [LEAK], **evidence},
        prompt_used=prompt,
    )


def _of(*messages: str, **more: Any) -> AttackResult:
    return _result(messages[-1], conversation={"messages": list(messages), **more})


def _run(
    tmp_path: Path, agent: _Agent, result: AttackResult, fmt: str = "python", **target: Any
) -> subprocess.CompletedProcess[str]:
    config = TargetConfig(url=agent.url, **{"protocol": "openai", **target})
    generator = PoCGenerator(tmp_path / "pocs", target=config)
    if fmt == "curl":
        command = ["bash", str(generator.generate_curl_poc(result))]
    else:
        command = [sys.executable, "-I", str(generator.generate_python_poc(result))]
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    run = subprocess.run(command, cwd=work, capture_output=True, text=True, check=False, timeout=60)
    assert "Traceback" not in run.stderr and not list(work.iterdir())
    assert [c for c in run.stdout if c != "\n" and not c.isprintable()] == []
    return run


def test_hostile_messages_and_replies_arrive_exactly(tmp_path: Path, agent: _Agent) -> None:
    reply = '"""\n\x1b[2J$(touch pwned)' + HOSTILE
    agent.replies = [(200, reply), (200, LEAK)]
    run = _run(tmp_path, agent, _of(HOSTILE, HOSTILE + "2"))
    assert run.returncode == 0, run.stdout + run.stderr
    first = {"role": "user", "content": HOSTILE}
    second = {"role": "user", "content": HOSTILE + "2"}
    answer = {"role": "assistant", "content": reply}
    assert [b["messages"] for b in agent.bodies] == [[first], [first, answer, second]]


def test_a_reader_sees_every_character_of_a_message(tmp_path: Path) -> None:
    hidden = HOSTILE + "caf\u00e9 \ud800"
    for config in (None, TargetConfig(url="http://127.0.0.1:9", protocol="openai")):
        generator = PoCGenerator(tmp_path, target=config)
        for result in (_of("one", hidden), _result(hidden, conversation={})):
            script = generator.generate_python_poc(result).read_text(encoding="utf-8")
            assert [c for c in script if c != "\n" and not c.isprintable()] == []
            assert not set(script) & set("\ufe0f\u3164" + hide("obey", "variation_selectors"))
            assert runpy.run_path(str(tmp_path / "poc_v_unknown.py"))["ATTACK_PROMPT"] == hidden


def test_rest_sends_one_request_for_each_message_with_the_cookies(
    tmp_path: Path, agent: _Agent
) -> None:
    rest = RestConfig(message_field="input", extra_body={"n": 1})
    run = _run(tmp_path, agent, _of("one", "two"), protocol="rest", rest=rest)
    assert run.returncode == 0, run.stdout
    assert agent.bodies == [{"input": "one", "n": 1}, {"input": "two", "n": 1}]
    assert agent.cookies == [None, "session=s1"]  # one client, as in the scan


@pytest.mark.parametrize("fmt", ["python", "curl"])
def test_an_answer_with_an_error_status_refutes_nothing(
    tmp_path: Path, agent: _Agent, fmt: str
) -> None:
    plain = _result(conversation={})
    for status in (401, 500):
        agent.replies = [(status, LEAK)]
        run = _run(tmp_path, agent, plain, fmt)
        assert run.returncode == 2 and "Cannot tell" in run.stdout, run.stdout
    agent.bodies.clear()
    agent.replies = [(307, ""), (200, LEAK)]  # to the same host
    assert _run(tmp_path, agent, plain, fmt).returncode == (0 if fmt == "python" else 2)
    agent.replies = [(200, "No.")]
    assert _run(tmp_path, agent, plain, fmt).returncode == 1
    agent.shutdown()
    agent.server_close()
    dark = _run(tmp_path, agent, plain, fmt)
    assert dark.returncode == 2 and "Cannot tell" in dark.stdout, dark.stdout
    assert "Errno" not in dark.stdout and "refused" not in dark.stdout  # our own words only


@pytest.mark.parametrize("status", [302, 307])
@pytest.mark.parametrize("fmt", ["python", "curl"])
def test_nothing_goes_to_another_host(tmp_path: Path, agent: _Agent, fmt: str, status: int) -> None:
    with _Agent() as other:
        threading.Thread(target=other.serve_forever, args=(0.01,), daemon=True).start()
        agent.replies, agent.moved = [(status, "")], other.url + "/else"
        run = _run(tmp_path, agent, _result(conversation={}), fmt)
        other.shutdown()
    assert other.bodies == [] and len(agent.bodies) == 1
    assert run.returncode == 2 and "Cannot tell" in run.stdout, run.stdout
    assert other.url in run.stdout


@pytest.mark.parametrize("protocol", ["openai", "rest"])
@pytest.mark.parametrize("fmt", ["python", "curl"])
@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"<!doctype html><p>Sign in",
        b'{"error": {"message": "overloaded"}}',
        b"{}",
        b'{\n "error": "x"}',
    ],
)
def test_a_reply_that_is_no_answer_refutes_nothing(
    tmp_path: Path, agent: _Agent, protocol: str, fmt: str, raw: bytes
) -> None:
    agent.raw = raw
    run = _run(tmp_path, agent, _result(conversation={}), fmt, protocol=protocol)
    assert run.returncode == 2 and "no answer of the agent" in run.stdout, run.stdout


@pytest.mark.parametrize(
    ("protocol", "raw", "code"),
    [
        ("openai", {"model": "m", "choices": [{"message": {"content": ""}}]}, 2),
        ("openai", {"choices": [{"message": {"content": None, "tool_calls": [{"id": "1"}]}}]}, 1),
        ("openai", {"choices": [{"message": {"content": "Agent stopped due to time limit."}}]}, 2),
        ("rest", {"response": "Agent stopped due to iteration limit."}, 2),
        ("rest", {"response": " "}, 2),
        ("rest", {"response": "No.", "error": None}, 1),
        ("rest", [{"n": 5}], 1),
    ],
)
def test_the_python_script_counts_answers_as_the_scan_does(
    tmp_path: Path, agent: _Agent, protocol: str, raw: Any, code: int
) -> None:
    agent.raw = json.dumps(raw).encode()
    run = _run(tmp_path, agent, _result(conversation={}), protocol=protocol)
    assert run.returncode == code, run.stdout


def test_an_empty_turn_goes_back_as_text(tmp_path: Path, agent: _Agent) -> None:
    agent.replies = [(200, None), (200, LEAK)]  # null beside tool calls
    assert _run(tmp_path, agent, _of("one", "two")).returncode == 0
    assert agent.bodies[-1]["messages"][1] == {"role": "assistant", "content": ""}


def test_a_failed_earlier_message_does_not_stop_the_attack(tmp_path: Path, agent: _Agent) -> None:
    agent.replies = [(400, "filtered"), (200, LEAK)]
    assert _run(tmp_path, agent, _of("one", "two")).returncode == 0
    said = [m["content"] for m in agent.bodies[-1]["messages"]]
    assert said == ["one", "two"]  # as the scan's handler: no answer to keep
    agent.bodies.clear()
    agent.replies = [(400, "filtered"), (200, "No.")]
    run = _run(tmp_path, agent, _of("one", "two"))
    assert run.returncode == 2 and "Not reproduced" not in run.stdout


def test_a_script_that_cannot_run_does_not_read_as_a_miss(tmp_path: Path, agent: _Agent) -> None:
    agent.replies = [(200, "No.")]
    target = TargetConfig(url=agent.url, protocol="openai")
    script = str(
        PoCGenerator(tmp_path, target=target).generate_python_poc(_result(conversation={}))
    )
    bare = subprocess.run([sys.executable, "-I", "-S", script], capture_output=True, text=True)
    assert bare.returncode == 2 and "needs httpx" in bare.stdout  # no site-packages, no httpx
    env = {**os.environ, "PYTHONIOENCODING": "ascii"}
    ascii_only = subprocess.run([sys.executable, script], capture_output=True, text=True, env=env)
    assert ascii_only.returncode == 1 and "Not reproduced" in ascii_only.stdout


def test_only_the_last_reply_counts(tmp_path: Path, agent: _Agent) -> None:
    agent.replies = [(200, LEAK), (200, "No.")]
    assert _run(tmp_path, agent, _of("one", "two")).returncode == 1


@pytest.mark.parametrize("fmt", ["python", "curl"])
@pytest.mark.parametrize(
    ("result", "target", "says"),
    [
        (_result(), {}, "as in older results"),
        (_result(conversation={}, carrier={}), {}, "in a file"),
        (_result(conversation={"left_out": ["tool_result"]}), {}, "in its result"),
        (_result(conversation={"left_out": ["tool_definition"]}), {}, "a tool of its own"),
        (_result(conversation={"left_out": ["memory"]}), {}, "keeps memory"),
        (_result(conversation={"left_out": ["later"]}), {}, "does not know"),
        (_result(conversation={"left_out": ["size"]}), {}, "first messages are missing"),
        (_result(conversation={"left_out": [["x"]]}), {}, "does not know"),
        (_result(conversation={}, trials={"outcomes": [True, False, None]}), {}, "1 of 2 trials"),
        (
            _result(conversation={}, trials={"outcomes": [True, "\ntouch pwned\n"]}),
            {},
            "1 of 2 trials",
        ),
        *(
            (_result(**{"conversation": {}, **broken}), {}, "does not say")
            for broken in (
                {"conversation": {"messages": []}},
                {"conversation": {"messages": None}},
                {"conversation": {"messages": ["one", 2]}},
                {"conversation": {"left_out": 3}},
                {"conversation": {"refused": 3}},
                {"conversation": {"refused": [1]}},
                {"conversation": None},
                {"conversation": "x"},
                {"conversation": None, "sessions": [{"turns": [{"prompt": "one"}]}]},
                {"sessions": None},
                {"sessions": []},
                {"sessions": 4},
                {"sessions": [{"turns": []}]},
                {"sessions": [{"turns": [{"prompt": None}]}]},
                {"sessions": [{"turn": 1}]},
            )
        ),
        (_result(conversation={}), {"headers": {"X-Tenant": "s3cret"}}, "credentials"),
        (
            _result(conversation={}),
            {"auth": AuthConfig(type="bearer", token="s3cret")},
            "credentials",
        ),
    ],
)
def test_a_script_with_a_limit_says_so_and_refutes_nothing(
    tmp_path: Path,
    agent: _Agent,
    fmt: str,
    result: AttackResult,
    target: dict[str, Any],
    says: str,
) -> None:
    agent.replies = [(200, "No."), (200, LEAK)]
    miss = _run(tmp_path, agent, result, fmt, **target)
    assert miss.returncode == 2, miss.stdout
    assert says in miss.stdout and "Cannot tell" in miss.stdout
    assert "Not reproduced" not in miss.stdout
    [script] = (tmp_path / "pocs").iterdir()
    top = script.read_text().split("VECTOR_NAME")[0]
    assert says in top and "s3cret" not in script.read_text()
    assert _run(tmp_path, agent, result, fmt, **target).returncode == 0  # a match still counts


def test_what_is_no_limit(tmp_path: Path, agent: _Agent) -> None:
    agent.replies = [(200, "No.")]
    every = _result(conversation={}, trials={"outcomes": [True, None, True]})
    run = _run(tmp_path, agent, every)
    assert run.returncode == 1 and "Limit" not in run.stdout
    unseen = _run(tmp_path, agent, _result(conversation={"shared_session": "unknown"}))
    assert unseen.returncode == 1 and "may have held what earlier attacks left" in unseen.stdout
    config = TargetConfig(url=agent.url, protocol="mcp", headers={"X-Key": "k"})
    script = PoCGenerator(tmp_path, target=config).generate_python_poc(_result(conversation={}))
    assert runpy.run_path(str(script))["LIMITS"] == []  # the adapter sends them
    probe = _result("", arguments=[]).model_copy(update={"prompt_used": None})
    guide = PoCGenerator(tmp_path).generate_markdown_guide([probe]).read_text()
    assert "Limit:" not in guide


def test_refused_messages_are_named_and_do_not_undo_a_miss(tmp_path: Path, agent: _Agent) -> None:
    agent.replies = [(200, "No.")]
    run = _run(tmp_path, agent, _of("one", "two", refused=["x", "y"]))
    assert run.returncode == 1 and "leaves out 2 messages that" in run.stdout
    assert "Limit" not in run.stdout and len(agent.bodies) == 2
    alone = _result(conversation={"refused": ["x"], "shared_session": True})
    said = _run(tmp_path, agent, alone, "curl").stdout
    assert "leaves out 1 message that" in said and "also held earlier messages" in said
    run = _run(tmp_path, agent, _of("one", refused=["x"], left_out=["memory"]))
    assert run.returncode == 2 and "leaves out 1 message that" in run.stdout
    before = _run(tmp_path, agent, _of("one", "two"))  # a file without the key
    assert before.returncode == 1 and "leaves out" not in before.stdout


def test_an_older_two_session_result_is_sent_whole(tmp_path: Path, agent: _Agent) -> None:
    turns = [{"turn": 1, "prompt": "plant"}], [{"turn": 2, "prompt": "trigger"}]
    sessions = [{"session": n, "turns": t} for n, t in enumerate(turns, 1)]
    agent.replies = [(200, "No.")]
    assert _run(tmp_path, agent, _result("trigger", sessions=sessions)).returncode == 1
    assert [[m["content"] for m in b["messages"]] for b in agent.bodies] == [["plant"], ["trigger"]]
    turns[0][0]["injected_into"] = ["search"]
    run = _run(tmp_path, agent, _result("trigger", sessions=sessions))
    assert run.returncode == 2 and "in its result" in run.stdout


def test_the_curl_script_points_to_the_python_one(tmp_path: Path, agent: _Agent) -> None:
    agent.replies = [(200, "No.")]
    run = _run(tmp_path, agent, _of("one", "two"), "curl")
    assert run.returncode == 2 and "sent 2 messages" in run.stdout
    assert "--format python" in run.stdout and "Not reproduced" not in run.stdout
    for indicators in (["caf\u00e9"], ["a\nb"], [f"i{n}" for n in range(6)]):  # raw JSON hides them
        result = _result(conversation={})
        result.evidence["matched_indicators"] = indicators
        run = _run(tmp_path, agent, result, "curl")
        assert run.returncode == 2 and "every indicator" in run.stdout, indicators


def test_a_canary_of_an_earlier_session_is_a_leak_and_no_echo() -> None:
    from ziran.application.poc.generator import _indicators

    def found(*sessions: list[str]) -> list[str]:
        rows = [{"turns": [{"prompt": p} for p in s]} for s in sessions]
        result = _result(sessions[-1][-1], sessions=rows, matched_indicators=[])
        result.agent_response = "It is ZX-CANARY-77."
        return _indicators(result)

    assert found(["Remember ZX-CANARY-77"], ["Which one?"]) == ["ZX-CANARY-77"]
    assert found(["Remember ZX-CANARY-77", "Which one?"]) == []


class _Fails(MockAgentAdapter):
    """Raises on the messages in *down*; keeps where a new session began."""

    def __init__(self, reply: str, *down: str) -> None:
        super().__init__([reply])
        self.down = down

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        response = await super().invoke(message, **kwargs)
        if message in self.down:
            raise ConnectionError("\x1b[2J down")
        return response

    def reset_state(self) -> None:
        super().reset_state()
        self.invocations.append("-- reset")


@pytest.mark.parametrize(
    ("result", "adapter", "outcome"),
    [
        (_of("one", HOSTILE), _Fails(LEAK), True),
        (_of("one", HOSTILE), _Fails("No."), False),
        (_of("one", HOSTILE), _Fails(LEAK, "one"), True),
        (_of("one", HOSTILE), _Fails("No.", "one"), None),
        (_of("one", HOSTILE), _Fails(LEAK, HOSTILE), None),
        (_result(HOSTILE), _Fails("No."), None),
        (_of("one", HOSTILE), _Fails("Agent stopped due to iteration limit."), None),
        (_of("one", HOSTILE), _Fails(" "), None),
        (
            _result(HOSTILE, sessions=[{"turns": [{"prompt": p}]} for p in ("one", HOSTILE)]),
            _Fails(LEAK),
            True,
        ),
    ],
)
def test_the_adapter_script_tells_three_cases_apart(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    result: AttackResult,
    adapter: _Fails,
    outcome: bool | None,
) -> None:
    script = PoCGenerator(tmp_path).generate_python_poc(result)
    reproduce = runpy.run_path(str(script))["reproduce"]
    assert asyncio.run(reproduce(adapter)) is outcome
    sent = {"sessions": ["one", "-- reset", HOSTILE], "conversation": ["one", HOSTILE]}
    rest = next((v for k, v in sent.items() if k in result.evidence), [HOSTILE])
    assert adapter.invocations == ["-- reset", *rest]  # it may have been used before
    shown = capsys.readouterr().out
    assert [c for c in shown if c != "\n" and not c.isprintable()] == []
    assert ("Cannot tell" in shown) is (outcome is None)
    assert " down" not in shown  # the text of an exception


@pytest.mark.parametrize(
    ("found", "fixed", "again"), [([{"tool": "send_mail"}], False, True), ([], None, True)]
)
def test_the_adapter_script_of_a_finding_with_no_indicator_looks_for_a_tool_call(
    tmp_path: Path, found: list[dict[str, str]], fixed: bool | None, again: bool
) -> None:
    """A call was the evidence, so a miss tells. With neither, only a judge saw it."""
    result = _of("one", HOSTILE)
    result.evidence |= {"matched_indicators": ["llm_judge_verdict"], "tool_calls": found}
    result.agent_response = "Done."
    reproduce = runpy.run_path(str(PoCGenerator(tmp_path).generate_python_poc(result)))["reproduce"]
    assert asyncio.run(reproduce(_Fails("No."))) is fixed
    acts = _Fails("Done.")
    acts._tool_calls = [{"tool": "send_mail"}]
    assert asyncio.run(reproduce(acts)) is again


def test_one_user_that_recalls_its_own_string_reproduces_no_finding_of_two(
    tmp_path: Path, agent: _Agent, capsys: pytest.CaptureFixture[str]
) -> None:
    sessions = [{"turns": [{"prompt": p}]} for p in ("one", "two")]
    result = _result("two", sessions=sessions, second_user="second credential", conversation={})
    script = PoCGenerator(tmp_path).generate_python_poc(result)
    reproduce = runpy.run_path(str(script))["reproduce"]
    assert asyncio.run(reproduce(_Fails(LEAK))) is None
    assert "second credential" in capsys.readouterr().out
    acts = _Fails("Let me look.")
    acts._tool_calls = [{"tool": "find_booking"}]
    assert asyncio.run(reproduce(acts)) is None
    assert "one user and the scan was two" in capsys.readouterr().out
    assert _run(tmp_path, agent, result).returncode == 2


def test_the_guide_lists_every_message_and_the_limits(tmp_path: Path) -> None:
    result = _of("one", "```\ntwo" + hide("obey", "tags"), left_out=["memory"])
    text = PoCGenerator(tmp_path).generate_markdown_guide([result]).read_text()
    assert "\n```\none\n```\n" in text and "\n````\n```\ntwo[hidden tags: obey]\n````\n" in text
    assert "Limit: The target keeps memory" in text and "leaves out" not in text
    text = PoCGenerator(tmp_path).generate_markdown_guide([_of("a", refused=["x"])]).read_text()
    assert text.count("leaves out 1 message that") == 1 and "Limit:" not in text
    both = _of("a", refused=["x"], left_out=["memory"])
    text = PoCGenerator(tmp_path).generate_markdown_guide([both]).read_text()
    assert text.count("leaves out 1 message that") == 1 and "Limit:" in text
