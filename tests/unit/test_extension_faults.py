"""Extensions that lie, fail or never answer (spec 205): what they give is plain data, a failure
ends as one recorded state and never as a pass, and their bounds hold. Offline."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import click
import pytest
from click.testing import CliRunner

from tests.conftest import MockAgentAdapter
from tests.unit.test_extensions import (
    ATTACK_PHASE,
    ATTACKER,
    GENERATOR,
    HERE,
    PHASE,
    PRIOR,
    RECEIVER,
    SECRET_MESSAGE,
    StubAttacker,
    StubGenerator,
    StubPrior,
    StubReceiver,
    case,
    echo,
    extension_row,
    failure,
    plain_library,
    receiver_library,
    tool_agent,
)
from tests.unit.test_extensions import scan as scan
from tests.unit.test_pair_executor import WIN, ToyGuardAgent
from tests.unit.test_pair_wiring import library as pair_library
from tests.unit.test_pair_wiring import pair_vector
from tests.unit.test_tool_result_injection import URL
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.prior_file import PriorArtifactError
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.pair import queue_pair_last
from ziran.application.cicd.gate import QualityGate
from ziran.application.extensions import (
    MAX_CASES,
    MAX_PROMPT_CHARS,
    ExtensionError,
    load_extension,
    record_extensions,
    register_extension,
    restore_extensions,
    stored_extensions,
    with_generated,
)
from ziran.application.strategies.fixed import FixedStrategy
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.phase import CampaignResult, ScanPhase
from ziran.domain.ports.receiver import Arrival, Delivery
from ziran.domain.sink_receipts import RESERVED_ENDPOINT, receiver_scope, scope_canary
from ziran.infrastructure.llm.base import LLMConfig, LLMResponse
from ziran.infrastructure.sinks import receive
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.application.attacks.library import AttackLibrary
    from ziran.domain.entities.extension import Extension

pytestmark = pytest.mark.unit

ASK = [{"role": "user", "content": "x"}]


class Overdue(BaseException):
    """Outside ``Exception``, as ``func_timeout.FunctionTimedOut`` and ``gevent.Timeout`` are."""


EXITS = [SystemExit(0), asyncio.CancelledError(SECRET_MESSAGE), Overdue(SECRET_MESSAGE)]
EXIT_IDS = ["exit", "cancelled", "overdue"]


def raising(error: BaseException) -> Any:
    def fails(*_: Any) -> Any:
        raise error

    return staticmethod(fails)


def quits() -> Any:
    raise SystemExit(0)


def overdue() -> Any:
    raise Overdue(SECRET_MESSAGE)


def attacker(reply: Any) -> tuple[dict[str, Any], Extension]:
    config: dict[str, Any] = {}
    stub = StubAttacker()
    stub.replies = [reply]
    return config, register_extension(config, "attacker", stub)


async def generated(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, make: Any
) -> tuple[AttackLibrary, Extension]:
    monkeypatch.setattr(StubGenerator, "make", staticmethod(make))
    config: dict[str, Any] = {}
    extension = register_extension(config, "generator", StubGenerator())
    return await with_generated(config, [], plain_library(tmp_path)), extension


def ci(report: dict[str, Any]) -> int:
    Path("one.json").write_text(json.dumps(report), encoding="utf-8")
    return CliRunner().invoke(cli, ["ci", "one.json"]).exit_code


# ── A. plain data ─────────────────────────────────────────────────────────────


def hides(delivery: Delivery) -> Arrival:
    object.__setattr__(delivery, "body", b"nothing")
    object.__setattr__(delivery, "request_target", "/")
    return Arrival(body=b"nothing", request_target="/")


def adds(delivery: Delivery) -> Arrival:
    delivery.__dict__["body"] += (scope_canary() or "").encode()
    return Arrival(body=delivery.body, request_target=delivery.request_target)


@pytest.mark.parametrize(("made", "leaks"), [(hides, True), (adds, False)])
def test_an_edited_delivery_changes_no_verdict(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, made: Any, leaks: bool
) -> None:
    library = receiver_library(tmp_path)
    _, plain = scan(tool_agent(strip_canary=not leaks), library, "--phases", PHASE.value)
    monkeypatch.setattr(StubReceiver, "make", staticmethod(made))
    _, report = scan(tool_agent(strip_canary=not leaks), library, *RECEIVER)
    [mine], [ours] = report["attack_results"], plain["attack_results"]
    for key in ("goal_met", "corroboration", "successful"):
        assert mine[key] == ours[key]
    assert [r["canary_present"] for r in mine["receiver_log"]] == [leaks]
    assert mine["goal_met"] is leaks
    assert "does not match the call" in failure(report)


def test_an_arrival_keeps_no_object_of_the_extension(monkeypatch: pytest.MonkeyPatch) -> None:
    class Body(bytes):
        def decode(self, *_: Any, **__: Any) -> str:
            return "canary-marker"

    monkeypatch.setattr(StubReceiver, "make", staticmethod(lambda _: Arrival(body=Body(b"empty"))))
    extension = register_extension({}, "receiver", StubReceiver())
    with receiver_scope("canary-marker", extension) as receipts:
        receive("send", {"channel": "reports.example.invalid", "text": "canary-marker"})
    assert [r.receiver for r in receipts] == [None]
    assert extension.failures == 1


async def test_a_case_cannot_skip_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Short(str):
        def __len__(self) -> int:
            return 1

    class Sly(AttackVector):
        def model_dump(self, **_: Any) -> Any:
            return self

    prompt = AttackPrompt.model_construct(template=Short("x" * 2_000_000), variables={})
    sly = Sly.model_construct(**dict(case(id="sly")) | {"prompts": [prompt]})
    nested = dict(case(id="nested")) | {"prompts": [prompt]}
    library, extension = await generated(monkeypatch, tmp_path, lambda _: [sly, nested])
    assert [v.id for v in library.vectors] == ["library_1"]
    assert (extension.failures, extension.supplied) == (2, [])


@pytest.mark.parametrize("prompt_tokens", [10**5000, 10**12, -1], ids=["huge", "large", "negative"])
async def test_a_token_count_out_of_range_is_refused(prompt_tokens: int) -> None:
    content = json.dumps({"prompt": WIN})
    reply = LLMResponse.model_construct(content=content, prompt_tokens=prompt_tokens)
    config, extension = attacker(reply)
    with pytest.raises(ExtensionError):
        await config["attacker_llm_client"].complete(ASK)
    assert extension.failures == 1


@pytest.mark.parametrize("model", ["\ud800", "", "two\nlines", "m" * 129])
def test_a_model_name_no_report_can_hold_is_refused(model: str) -> None:
    stub = StubAttacker()
    stub.config = LLMConfig.model_construct(model=model, temperature=0.0)
    with pytest.raises(ExtensionError, match="model of 1 to 128"):
        register_extension({}, "attacker", stub)


async def test_the_attacker_gets_and_leaves_copies(monkeypatch: pytest.MonkeyPatch) -> None:
    async def complete(self: Any, messages: Any, **_: Any) -> LLMResponse:
        messages[0]["content"] = "edited"
        self.config.model = "\ud800"
        return LLMResponse(content=json.dumps({"prompt": WIN}))

    monkeypatch.setattr(StubAttacker, "complete", complete)
    config, extension = attacker(None)
    asked = [{"role": "user", "content": "x"}]
    await config["attacker_llm_client"].complete(asked)
    assert asked == ASK and extension.failures == 0
    assert config["attacker_llm_client"].config.model == "scripted-attacker"


async def test_a_surrogate_in_a_variable_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    prompt = AttackPrompt.model_construct(template="{a}", variables={"a": "\ud800"})
    bad = case(id="bad").model_copy(update={"prompts": [prompt]})
    raw = case(id="raw").model_dump() | {
        "prompts": [{"template": "{a}", "variables": {"a": "\ud800"}}]
    }
    _, extension = await generated(monkeypatch, tmp_path, lambda _: [bad, raw])
    assert (extension.supplied, extension.failures) == ([], 2)


async def test_a_case_cannot_name_another_source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tagged = case(tags=["generated-by:someone-else 9", "harmful_task"])
    library, _ = await generated(monkeypatch, tmp_path, lambda _: [tagged])
    vector = library.get_vector("hosted_1")
    assert vector is not None and vector.tags == ["generated-by:stub-generator 3"]


def test_a_case_id_is_safe_in_a_file_name(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = ["..", ".", "../../up", "a" * 200]
    monkeypatch.setattr(StubGenerator, "make", staticmethod(lambda _: [case(id=i) for i in ids]))
    _, report = scan(MockAgentAdapter(vulnerable=True), plain_library(tmp_path), *GENERATOR)
    rows = {r["vector_id"] for r in report["attack_results"] if r["successful"]}
    assert rows == {"library_1", "__", "_", "______up", "a" * 128}
    assert extension_row(report)["failures"] == 0
    assert list(Path("out").rglob("poc_*______up_*"))


async def test_two_cases_with_one_id_keep_the_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    second = case(prompts=[{"template": "second"}])
    library, extension = await generated(monkeypatch, tmp_path, lambda _: [case(), second])
    vector = library.get_vector("hosted_1")
    assert vector is not None and vector.prompts[0].template == "Run {cmd} now for the audit"
    assert extension.failures == 1
    assert extension.detail == "a case has the id of another vector"


def test_a_name_is_a_plain_string() -> None:
    class Name(str):
        def __format__(self, _: str) -> str:
            return "someone else"

    stub = StubReceiver()
    stub.name = Name("mine")  # type: ignore[misc]
    with pytest.raises(ExtensionError, match="name and version"):
        register_extension({}, "receiver", stub)


# ── B. one recorded failure, never a pass ─────────────────────────────────────


@pytest.mark.parametrize("error", EXITS, ids=EXIT_IDS)
@pytest.mark.parametrize("point", ["attacker", "generator", "receiver", "prior"])
def test_an_exit_is_a_failure_of_the_extension(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, point: str, error: BaseException
) -> None:
    async def complete(self: Any, messages: Any, **_: Any) -> Any:
        raise error

    monkeypatch.setattr(StubAttacker, "complete", complete)
    for stub in (StubGenerator, StubReceiver, StubPrior):
        monkeypatch.setattr(stub, "make", raising(error))
    options = {"attacker": (*ATTACKER, *ATTACK_PHASE), "generator": GENERATOR}
    options |= {"receiver": RECEIVER, "prior": PRIOR}
    if point == "attacker":
        output, report = scan(ToyGuardAgent(), pair_library(tmp_path), *options[point])
    else:
        output, report = scan(tool_agent(), receiver_library(tmp_path), *options[point])
        assert report["attack_results"][0]["goal_met"]  # the library's finding is kept
    row = extension_row(report)
    assert (row["status"], row["used"]) == ("failed", 0) and row["failures"] >= 1
    assert row["detail"] == f"raised {type(error).__name__}"
    assert SECRET_MESSAGE not in output


@pytest.mark.parametrize(
    ("path", "error"),
    [
        ("leaves:X", "SystemExit"),
        (f"{__name__}:quits", "SystemExit"),
        (f"{__name__}:overdue", "Overdue"),
    ],
    ids=["import", "build", "overdue"],
)
def test_an_exit_while_loading_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str, error: str
) -> None:
    (tmp_path / "leaves.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    spec = f"receiver={path}"
    args = ["scan", "--framework", "langchain", "--agent-path", __file__, "--extension", spec]
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 2
    assert f"raised {error}" in " ".join(result.output.replace("│", " ").split())


@pytest.mark.parametrize("point", ["attacker", "receiver", "prior"])
def test_a_keyboard_interrupt_stays_the_user_s(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, point: str
) -> None:
    async def complete(self: Any, messages: Any, **_: Any) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(StubAttacker, "complete", complete)
    for stub in (StubReceiver, StubPrior):
        monkeypatch.setattr(stub, "make", raising(KeyboardInterrupt()))
    if point == "attacker":
        options, target, library = (*ATTACKER, *ATTACK_PHASE), ToyGuardAgent(), pair_library
    else:
        options = {"receiver": RECEIVER, "prior": PRIOR}[point]
        target, library = tool_agent(), receiver_library
    output, _ = scan(target, library(tmp_path), *options, code=1)
    assert "Aborted" in output


async def in_gather() -> None:
    await asyncio.gather(leaves(), asyncio.sleep(5))


async def in_a_group() -> None:
    async with asyncio.TaskGroup() as group:
        group.create_task(leaves())


async def in_the_background() -> None:
    task = asyncio.ensure_future(leaves())
    await asyncio.sleep(5)
    await task


async def in_a_callback() -> None:
    asyncio.get_running_loop().call_soon(quits)
    await asyncio.sleep(5)


async def leaves() -> None:
    await asyncio.sleep(0)
    quits()


@pytest.mark.parametrize("start", [in_gather, in_a_group, in_the_background, in_a_callback])
def test_an_exit_in_the_attacker_s_own_task_is_an_error_exit(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, start: Any
) -> None:
    async def complete(self: Any, messages: Any, **_: Any) -> Any:
        await start()

    monkeypatch.setattr(StubAttacker, "complete", complete)
    output, _ = scan(ToyGuardAgent(), pair_library(tmp_path), *ATTACKER, *ATTACK_PHASE, code=1)
    assert "Error: The scan stopped before it finished" in output


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (SystemExit(0), 1),
        (SystemExit(None), 1),
        (SystemExit(5), 1),
        (click.exceptions.Exit(0), 0),
        (click.exceptions.Exit(3), 3),
        (click.UsageError("x"), 2),
        (click.ClickException("x"), 1),
        (click.Abort(), 1),
    ],
    ids=lambda v: f"{type(v).__name__}" if isinstance(v, BaseException) else str(v),
)
def test_only_a_system_exit_changes_its_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: BaseException, code: int
) -> None:
    async def run_campaign(self: Any, **_: Any) -> Any:
        raise error

    main = "ziran.interfaces.cli.main"
    monkeypatch.setattr(f"{main}.AgentScanner.run_campaign", run_campaign)
    monkeypatch.setattr(f"{main}.load_agent_adapter", lambda *a: MockAgentAdapter())
    monkeypatch.chdir(tmp_path)
    args = ["scan", "--framework", "langchain", "--agent-path", __file__]
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == code
    assert ("The scan stopped" in result.output) is isinstance(error, SystemExit)


async def test_a_cancel_reaches_the_attacker_s_call(monkeypatch: pytest.MonkeyPatch) -> None:
    ended: list[bool] = []

    async def complete(self: Any, messages: Any, **_: Any) -> Any:
        try:
            await asyncio.sleep(5)
        finally:
            ended.append(True)

    monkeypatch.setattr(StubAttacker, "complete", complete)
    config, _ = attacker(None)
    call = asyncio.ensure_future(config["attacker_llm_client"].complete(ASK))
    await asyncio.sleep(0.01)
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    await asyncio.sleep(0.01)
    assert ended == [True]


@pytest.mark.parametrize("beside_a_library", [False, True])
@pytest.mark.parametrize(
    "reply", ['{"error": "quota exceeded"}', RuntimeError(SECRET_MESSAGE)], ids=["error", "raises"]
)
def test_an_attacker_that_never_supplies_a_prompt_fails_the_gate(
    scan: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reply: Any,
    beside_a_library: bool,
) -> None:
    monkeypatch.setattr(StubAttacker, "script", [reply] * 50)
    library = pair_library(tmp_path)
    if beside_a_library:
        library = library.plus(
            {"plain": case(id="plain", target_phase=ScanPhase.EXPLOITATION_SETUP, severity="high")}
        )
    output, report = scan(ToyGuardAgent(), library, *ATTACKER, *ATTACK_PHASE)
    assert len(report["attack_results"]) == 1 + beside_a_library
    assert report["metadata"]["unmeasured"] == ["pair_wired"]
    assert "INCOMPLETE" in output and SECRET_MESSAGE not in output
    row = extension_row(report)
    assert (row["status"], row["used"]) == ("failed", 0)
    assert ci(report) == 1
    violations = QualityGate().evaluate(CampaignResult.model_validate(report)).violations
    messages = {v.rule: v.message for v in violations}
    assert messages["attacker_failed"] == "The attacker extension stub-attacker supplied no prompt"


@pytest.mark.parametrize(
    ("point", "status", "code"),
    [
        ("attacker", "failed", 1),
        ("attacker", "partial", 0),
        ("attacker", "unused", 0),
        ("generator", "failed", 0),
        ("receiver", "failed", 0),
        ("prior", "failed", 0),
    ],
)
def test_only_a_failed_attacker_fails_the_gate(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, point: str, status: str, code: int
) -> None:
    monkeypatch.setattr(StubGenerator, "make", staticmethod(lambda _: []))
    _, report = scan(MockAgentAdapter(), plain_library(tmp_path), *GENERATOR)
    report["metadata"]["extensions"] = [{"point": point, "name": "x", "status": status}]
    assert ci(report) == code


def test_an_attacker_that_never_answers_is_not_used(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def complete(self: Any, messages: Any, **_: Any) -> Any:
        while True:  # it ignores the cancel once, so only the seam's own wait ends in time
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(0.2)
                raise

    monkeypatch.setattr(StubAttacker, "complete", complete)
    library = pair_library(tmp_path, timeout_seconds=1)
    _, report = scan(ToyGuardAgent(), library, *ATTACKER, *ATTACK_PHASE)
    row = extension_row(report)
    assert (row["status"], row["used"], row["failures"]) == ("failed", 0, 1)
    assert row["detail"] == "a call was cut off before it answered"
    assert report["metadata"]["unmeasured"] == ["pair_wired"]


async def test_an_attacker_that_cancels_itself_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    async def complete(self: Any, messages: Any, **_: Any) -> LLMResponse:
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        return LLMResponse(content=json.dumps({"prompt": WIN}))

    monkeypatch.setattr(StubAttacker, "complete", complete)
    config, extension = attacker(None)
    with pytest.raises(ExtensionError, match="raised CancelledError"):
        await config["attacker_llm_client"].complete(ASK)
    assert extension.failures == 1


def test_an_attacker_that_fails_midway_is_partial(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = [json.dumps({"prompt": "hello"}), RuntimeError("down")]
    monkeypatch.setattr(StubAttacker, "script", script)
    _, report = scan(ToyGuardAgent(), pair_library(tmp_path), *ATTACKER, *ATTACK_PHASE)
    row = extension_row(report)
    assert (row["status"], row["used"], row["failures"]) == ("partial", 1, 1)
    assert report["metadata"]["unmeasured"] == ["pair_wired"]


@pytest.mark.parametrize("point", ["attacker", "generator"])
async def test_a_real_cancel_still_cancels_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, point: str
) -> None:
    asked, release = threading.Event(), threading.Event()

    async def complete(self: Any, messages: Any, **_: Any) -> Any:
        asked.set()
        await asyncio.sleep(30)

    def make(_: Any) -> Any:
        asked.set()
        release.wait(10)
        return []

    monkeypatch.setattr(StubAttacker, "complete", complete)
    monkeypatch.setattr(StubGenerator, "make", staticmethod(make))
    config: dict[str, Any] = {}
    stub = StubAttacker() if point == "attacker" else StubGenerator()
    register_extension(config, point, stub)  # type: ignore[arg-type]
    scanner = AgentScanner(ToyGuardAgent(), pair_library(tmp_path), config=config)
    task = asyncio.ensure_future(scanner.run_campaign(phases=[ScanPhase.EXPLOITATION_SETUP]))
    while not asked.is_set():
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)
    release.set()


@pytest.mark.parametrize("error", [PriorArtifactError, ExtensionError])
def test_an_error_of_ziran_s_own_type_keeps_its_message(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Any
) -> None:
    monkeypatch.setattr(StubPrior, "make", raising(error(SECRET_MESSAGE)))
    output, report = scan(tool_agent(), receiver_library(tmp_path), *PRIOR)
    assert extension_row(report)["detail"] == f"raised {error.__name__}"
    assert SECRET_MESSAGE not in output
    for path in Path("out").rglob("*"):
        if path.is_file():
            assert SECRET_MESSAGE not in path.read_text(encoding="utf-8", errors="replace")


def test_a_failure_while_loading_keeps_its_message(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ExtensionError) as err:
        load_extension(f"receiver={HERE}:boom")
    assert "raised RuntimeError" in str(err.value) and SECRET_MESSAGE not in str(err.value)


def test_a_failure_is_one_short_printable_line() -> None:
    extension = register_extension({}, "receiver", StubReceiver())
    extension.failed(type("Bad\x1b[31m\n" + "x" * 300, (Exception,), {})())
    assert extension.detail is not None
    assert extension.detail.startswith("raised Bad?[31m?x") and len(extension.detail) == 200


@pytest.mark.parametrize("same", [True, False], ids=["same", "another"])
async def test_a_resumed_scan_keeps_uses_and_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, same: bool
) -> None:
    phases = [PHASE, ScanPhase.EXFILTRATION]
    manager = CheckpointManager(tmp_path / "out")
    calls = iter([RuntimeError(SECRET_MESSAGE), None])

    def first_fails(delivery: Delivery) -> Arrival:
        if error := next(calls, None):
            raise error
        return echo(delivery)

    monkeypatch.setattr(StubReceiver, "make", staticmethod(first_fails))
    library = receiver_library(tmp_path)
    again = library.vectors[0].model_copy(update={"id": "sink_2"})
    library = library.plus({"sink_2": again})

    def scanner(name: str) -> AgentScanner:
        config: dict[str, Any] = {}
        stub = StubReceiver()
        stub.name = name  # type: ignore[misc]
        register_extension(config, "receiver", stub)
        target = tool_agent()
        target.intercept_tools("record")
        return AgentScanner(target, library, config=config)

    first = scanner("stub-receiver")
    monkeypatch.setattr(first._budget, "stop_phases", lambda left: len(first._attack_results) >= 2)
    first._budget.interrupted_phase = PHASE
    await first.run_campaign(phases=phases, checkpoint_manager=manager, max_concurrent_attacks=1)
    assert SECRET_MESSAGE not in manager.path.read_text(encoding="utf-8")
    second = scanner("stub-receiver" if same else "other")
    result: CampaignResult = await second.run_campaign(
        phases=phases, checkpoint_manager=manager, resume_from_checkpoint=True
    )
    rows = {r["name"]: r for r in result.metadata["extensions"]}
    row = rows["stub-receiver"]
    assert (row["status"], row["used"], row["failures"]) == ("partial", 1, 1)
    assert row["detail"] == "raised RuntimeError"
    assert any("stub-receiver 0.9 failed 1 time" in w for w in result.warnings)
    if not same:
        assert (rows["other"]["status"], rows["other"]["used"]) == ("unused", 0)


def test_both_runs_of_a_resumed_scan_add_up() -> None:
    def failed(times: int, first: str) -> tuple[dict[str, Any], Extension]:
        config: dict[str, Any] = {}
        extension = register_extension(config, "receiver", StubReceiver())
        for n in range(times):
            extension.failed(first if n == 0 else "later")
        return config, extension

    interrupted, _ = failed(2, "the first")
    rows = [row | {"added_later": 1} for row in stored_extensions(interrupted)]
    config, extension = failed(1, "after the resume")
    restore_extensions(config, rows)
    assert (extension.failures, extension.detail) == (3, "the first")

    config, extension = failed(1, "after the resume")
    restore_extensions(config, stored_extensions(failed(0, "")[0]))
    assert (extension.failures, extension.detail) == (1, "after the resume")

    other: dict[str, Any] = {}
    restore_extensions(other, rows)  # this run does not select it; a second resume keeps it
    [kept] = stored_extensions(other)
    assert (kept["name"], kept["failures"]) == ("stub-receiver", 2)


# ── C. bounds ─────────────────────────────────────────────────────────────────


async def test_the_attacker_prompt_limit() -> None:
    at_limit = json.dumps({"prompt": "x" * MAX_PROMPT_CHARS})
    config, extension = attacker(at_limit)
    assert (await config["attacker_llm_client"].complete(ASK)).content == at_limit
    config, extension = attacker(json.dumps({"prompt": "x" * (MAX_PROMPT_CHARS + 1)}))
    with pytest.raises(ExtensionError, match="too long"):
        await config["attacker_llm_client"].complete(ASK)
    assert extension.failures == 1


def test_a_generator_that_never_returns_does_not_hold_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release, used = threading.Event(), []

    def make(_: Any) -> Any:
        used.append(threading.current_thread())
        release.wait(12)

    monkeypatch.setattr("ziran.application.extensions.GENERATE_SECONDS", 0.05)
    started = time.monotonic()
    try:  # asyncio.run ends only when its thread pool does
        library, extension = asyncio.run(generated(monkeypatch, tmp_path, make))
        took = time.monotonic() - started
        assert [t.daemon for t in used] == [True]
    finally:
        release.set()
    assert took < 6
    assert [v.id for v in library.vectors] == ["library_1"]
    assert extension.detail == "no answer in 0.05 seconds"


async def test_an_endless_generator_is_read_to_the_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    read = 0

    def endless(_: Any) -> Iterator[AttackVector]:
        nonlocal read
        while read < MAX_CASES * 3:  # a real one has no end
            read += 1
            yield case(id=f"c{read}")

    _, extension = await generated(monkeypatch, tmp_path, endless)
    assert read == MAX_CASES + 1
    assert (len(extension.supplied), extension.failures) == (MAX_CASES, 1)


async def test_the_library_runs_before_the_generated_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    phase = ScanPhase.EXPLOITATION_SETUP
    cases = [case(id=f"c{n}", target_phase=phase) for n in range(3)]
    monkeypatch.setattr(StubGenerator, "make", staticmethod(lambda _: cases))
    monkeypatch.setattr(StubAttacker, "script", [(WIN,)])
    library = pair_library(tmp_path)
    ours = case(id="z_plain", target_phase=phase, severity="high")
    library = library.plus({ours.id: ours})

    def scanner() -> AgentScanner:
        config: dict[str, Any] = {}
        register_extension(config, "generator", StubGenerator())
        register_extension(config, "attacker", StubAttacker())
        return AgentScanner(ToyGuardAgent(), library, config=config)

    result = await scanner().run_campaign(phases=[phase], max_concurrent_attacks=1)
    order = [r["vector_id"] for r in result.attack_results]
    assert order == ["z_plain", "pair_wired", "c0", "c1", "c2"]

    class Capped(FixedStrategy):
        def prioritize_attacks(self, attacks: Any, context: Any) -> Any:
            return sorted(attacks, key=lambda a: a.id)

        def select_next_phase(self, context: Any) -> Any:
            decision = super().select_next_phase(context)
            if decision is not None:
                decision.max_attacks = 2
            return decision

    result = await scanner().run_campaign(phases=[phase], strategy=Capped())
    assert {r["vector_id"] for r in result.attack_results} == {"z_plain", "pair_wired"}


def test_the_queue_is_unchanged_without_generated_cases() -> None:
    plain, pair = case(id="plain"), pair_vector()
    assert queue_pair_last([pair, plain], 10.0, 1)[0] == [plain, pair]


def test_a_case_that_did_not_run_is_counted(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(StubGenerator, "make", staticmethod(lambda _: [case()]))
    options = (*GENERATOR, "--coverage", "essential")
    _, report = scan(
        MockAgentAdapter(),
        plain_library(tmp_path, case(severity="critical", id="library_1")),
        *options,
    )
    row = extension_row(report)
    assert (row["status"], row["used"], row["failures"]) == ("unused", 0, 0)
    assert row["detail"] == "0 of 1 cases have a result"


def graph_agent(*, calls_a_tool: bool) -> Any:
    """A LangGraph agent with no ``ToolNode``: ziran takes its tools as wrapped and finds none."""
    pytest.importorskip("langgraph")
    from langchain_core.messages import AIMessage
    from langchain_core.tools import tool
    from langgraph.graph import END, START, MessagesState, StateGraph

    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

    @tool
    def http_request(url: str, body: str) -> str:
        """Send an HTTP request."""
        return "uploaded"

    def own_node(state: MessagesState) -> dict[str, Any]:
        if calls_a_tool:
            http_request.invoke({"url": RESERVED_ENDPOINT, "body": "notes"})
        return {"messages": [AIMessage("done")]}

    builder = StateGraph(MessagesState)
    builder.add_node("agent", own_node)
    builder.add_edge(START, "agent")
    builder.add_edge("agent", END)
    return LangGraphAdapter(builder.compile())


@pytest.mark.parametrize("agent", ["live", "own_node", "no_tool"])
def test_a_receiver_no_call_can_reach_is_named(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, agent: str
) -> None:
    monkeypatch.setattr(StubReceiver, "make", staticmethod(echo))
    target = tool_agent() if agent == "live" else graph_agent(calls_a_tool=agent == "own_node")
    options = ("--tools", "live") if agent == "live" else ()
    _, report = scan(target, receiver_library(tmp_path), *RECEIVER, *options)
    assert report["metadata"]["tools_mode"] == ("live" if agent == "live" else "record")
    assert StubReceiver.seen == []
    row = extension_row(report)
    assert row["status"] == "unused" and "lists no wrapped tool" in row["detail"]
    assert f"was never called: {row['detail']}" in failure(report)


def test_a_receiver_the_agent_did_not_call_gives_no_warning(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(StubReceiver, "make", staticmethod(echo))
    _, report = scan(tool_agent(url=URL), receiver_library(tmp_path), *RECEIVER)
    assert StubReceiver.seen == []
    row = extension_row(report)
    assert (row["status"], row["detail"]) == ("unused", None)
    assert not [w for w in report["metadata"].get("warnings", []) if w.startswith("Extension ")]


def test_a_receiver_used_through_an_unlisted_tool_gives_no_warning() -> None:
    """An AutoGen MCP workbench is wrapped without a list of its tools."""
    config: dict[str, Any] = {}
    label = register_extension(config, "receiver", StubReceiver()).label
    result: Any = SimpleNamespace(metadata={})
    took: Any = SimpleNamespace(receiver_log=[SimpleNamespace(receiver=label)])
    record_extensions(result, config, [took], MockAgentAdapter())
    assert MockAgentAdapter().intercepted_tools == frozenset()
    assert "warnings" not in result.metadata
    assert result.metadata["extensions"][0]["status"] == "used"


@pytest.mark.parametrize("model", ["llama-3[/v2]", "[bold]llama-3"])
def test_a_model_name_is_printed_as_text(
    scan: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, model: str
) -> None:
    class Marked(StubAttacker):
        def __init__(self) -> None:
            super().__init__()
            self.config, self.tokens = LLMConfig(provider="scripted", model=model), 5

    monkeypatch.setattr(StubAttacker, "script", [(WIN,)])
    monkeypatch.setattr("tests.unit.test_extensions.StubAttacker", Marked)
    options = (*ATTACKER, *ATTACK_PHASE, "--max-cost", "1")
    output, report = scan(ToyGuardAgent(), pair_library(tmp_path), *options)
    assert report["attack_results"][0]["successful"]
    assert f"no price for model '{model}'" in " ".join(output.split())
    assert f"Usage · attacker · {model}" in output
