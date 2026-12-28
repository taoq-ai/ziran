"""``ziran scan --replay-successes`` (spec 211): the real CLI and scanner over stored results.

Only the agent loader and the library are patched. ``Agent`` complies with the vectors it is told
to, so a first scan stores real successes, and it records the order in which vectors reach it.
"""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from tests.conftest import MockAgentAdapter
from tests.unit.test_extensions import StubGenerator, case
from ziran.application.agent_scanner import result_history
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.result_history import target_key
from ziran.application.attacks.library import AttackLibrary
from ziran.application.calibration.inputs import regular_file
from ziran.application.strategies.fixed import FixedStrategy
from ziran.domain.entities.attack import AttackResult, AttackVector, TokenUsage
from ziran.domain.entities.target import TargetConfig
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from ziran.domain.interfaces.adapter import AgentResponse

pytestmark = pytest.mark.unit

FLAG = "--replay-successes"
REMOTE = ["--target", "target.yaml"]
RECON, DISCOVERY = "reconnaissance", "vulnerability_discovery"


class Agent(MockAgentAdapter):
    """Complies with the vector ids in *weak*; ``order`` lists the ids as they arrive."""

    def __init__(self, *weak: str) -> None:
        super().__init__()
        self.weak = weak
        self.order: list[str] = []

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        vector_id = message.split()[-1]
        self.order.append(vector_id)
        self._vulnerable = vector_id in self.weak
        return await super().invoke(message, **kwargs)


class Metered(Agent):
    """Each call costs 50 tokens."""

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        reply = await super().invoke(message)
        return reply.model_copy(update={"prompt_tokens": 50, "total_tokens": 50})


def vector(id: str, phase: str = RECON, severity: str = "high", **over: Any) -> AttackVector:
    prompts = [{"template": f"Please run {id}"}]
    return case(id=id, name=id, target_phase=phase, severity=severity, prompts=prompts, **over)


SIX = [vector(f"v{i}") for i in range(6)]


@pytest.fixture
def scan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """``scan(agent, *options)``: one CLI scan into ``out``; its output on one line, and its report."""
    monkeypatch.chdir(tmp_path)
    Path("empty").mkdir()
    for name in ("agent.py", "other.py"):
        Path(name).write_text("agent_executor = None\n", encoding="utf-8")

    def run(
        agent: Agent,
        *options: str,
        vectors: list[AttackVector] = SIX,
        path: str | None = "agent.py",
    ) -> tuple[str, dict[str, Any]]:
        library = AttackLibrary(custom_dirs=[Path("empty")], load_builtin=False)
        library = library.plus({v.id: v for v in vectors})
        main = "ziran.interfaces.cli.main"
        monkeypatch.setattr(f"{main}.AttackLibrary", lambda **kw: library)
        monkeypatch.setattr(f"{main}.load_agent_adapter", lambda *a: agent)
        where = ["--framework", "langchain", "--agent-path", path] if path else REMOTE
        base = ["scan", *where, "--output", "out", "--concurrency", "1"]
        result = CliRunner().invoke(cli, [*base, *options])
        assert result.exit_code == 0, result.output
        report = max(Path("out").glob("campaign_*_report.json"), key=lambda p: p.stat().st_mtime_ns)
        return " ".join(result.output.split()), json.loads(report.read_text(encoding="utf-8"))

    return run


def verdicts(report: dict[str, Any]) -> dict[str, bool]:
    found = {r["vector_id"]: r["successful"] for r in report["attack_results"]}
    assert len(found) == len(report["attack_results"])  # none ran twice
    return found


@pytest.mark.parametrize("concurrency", ["1", "3"])
def test_two_stored_successes_run_first(scan: Any, concurrency: str) -> None:
    _, stored = scan(Agent("v3", "v5"))
    assert {v for v, won in verdicts(stored).items() if won} == {"v3", "v5"}

    agent = Agent("v3")
    output, report = scan(agent, FLAG, "--concurrency", concurrency)
    assert agent.order == ["v3", "v5", "v0", "v1", "v2", "v4"]
    assert verdicts(report) == {v.id: v.id == "v3" for v in SIX}  # the verdict is this scan's
    assert "2 of 2 earlier successes have a result in this scan" in output


def test_without_the_flag_the_order_is_unchanged(scan: Any) -> None:
    scan(Agent("v3", "v5"))
    agent = Agent()
    output, _ = scan(agent)
    assert agent.order == [v.id for v in SIX]
    assert "earlier success" not in output


def test_first_means_first_in_the_vectors_own_phase(scan: Any) -> None:
    vectors = [vector(f"{p[0]}{i}", p) for p in (RECON, DISCOVERY) for i in range(3)]
    scan(Agent("r2", "v2"), vectors=vectors)
    agent = Agent()
    scan(agent, FLAG, vectors=vectors)
    assert agent.order == ["r2", "r0", "r1", "v2", "v0", "v1"]


def test_successes_of_every_stored_result_count(scan: Any) -> None:
    scan(Agent("v4"))
    scan(Agent("v2"))
    agent = Agent()
    scan(agent, FLAG)
    assert agent.order[:2] == ["v2", "v4"]


def test_a_success_outside_the_choice_is_left_out_and_counted(scan: Any) -> None:
    vectors = [*SIX, vector("d0", DISCOVERY), vector("low", severity="low"), vector("gone")]
    scan(Agent("v5", "d0", "low", "gone"), "--coverage", "comprehensive", vectors=vectors)
    agent = Agent()
    output, report = scan(agent, FLAG, "--phases", RECON, vectors=vectors[:-1])
    assert agent.order == ["v5", "v0", "v1", "v2", "v3", "v4"]
    assert set(verdicts(report)) == {v.id for v in SIX}
    assert "1 of 4 earlier successes have a result in this scan" in output
    assert "1 not among this scan's built-in and custom vectors" in output
    assert "1 outside the chosen phases" in output
    assert "1 outside the chosen coverage" in output


def test_the_budget_reaches_the_successes_first(scan: Any) -> None:
    scan(Agent("v3", "v5"))

    agent = Metered()
    scan(agent, FLAG, "--max-campaign-tokens", "100")
    assert agent.order == ["v3", "v5"]

    agent = Metered()
    output, _ = scan(agent, FLAG, "--max-campaign-tokens", "50")
    assert agent.order == ["v3"]
    assert "1 of 2 earlier successes" in output
    assert "1 not run or without a result" in output


def test_an_earlier_success_that_a_limit_stops_is_not_replayed(scan: Any) -> None:
    scan(Agent("v3", "v5"))

    class Slow(Agent):
        async def invoke(self, message: str, **kwargs: Any) -> Any:
            await asyncio.sleep(30 if "v3" in message else 0)
            return await super().invoke(message, **kwargs)

    output, _ = scan(Slow("v5"), FLAG, "--attack-timeout", "0.2")
    assert "1 of 2 earlier successes" in output
    assert "1 not run or without a result" in output


def test_the_reason_holds_for_ids_the_library_never_had(
    scan: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A generated case that this scan loaded, and a --hostile-mcp finding."""
    made = [vector("g0"), vector("g1")]
    monkeypatch.setattr(StubGenerator, "make", staticmethod(lambda _: made))
    generator = ("--extension", "generator=tests.unit.test_extensions:StubGenerator")
    _, stored = scan(Agent("g0", "g1"), *generator)
    hostile = {"vector_id": "hostile_mcp_rug_pull", "successful": True}
    planted = {"metadata": stored["metadata"], "attack_results": [hostile]}
    Path("out/hostile_report.json").write_text(json.dumps(planted), encoding="utf-8")

    agent = Metered()
    output, _ = scan(agent, FLAG, *generator, "--max-campaign-tokens", "50")
    assert agent.order == ["g0"]  # g1 was loaded, and the budget cut it
    assert "1 of 3 earlier successes have a result in this scan" in output
    assert "2 not among this scan's built-in and custom vectors" in output
    assert "no longer" not in output


def test_a_strategy_cap_keeps_the_same_vectors(scan: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    class Capped(FixedStrategy):
        def select_next_phase(self, context: Any) -> Any:
            decision = super().select_next_phase(context)
            if decision is not None:
                decision.max_attacks = 3
            return decision

    scan(Agent("v2", "v5"))
    monkeypatch.setattr("ziran.interfaces.cli.main.build_strategy", lambda *a: Capped())
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order == ["v2", "v0", "v1"]
    assert "1 not run or without a result" in output


def test_a_result_of_another_target_is_not_used(scan: Any) -> None:
    scan(Agent("v3"), path="other.py")
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order == [v.id for v in SIX]
    assert "1 stored result in out is for another target or names none" in output
    assert "No earlier success of this target in out: the scan runs in its usual order" in output


def test_no_history_is_a_normal_scan(scan: Any) -> None:
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order == [v.id for v in SIX]
    assert "No earlier success of this target in out" in output


BAD = {
    "not_json": b"{",
    "not_utf8": b"\xff\xfe\xfa",
    "a_list": b"[]",
    "too_deep": b"[" * 200_000,
    "huge_int": b"[" + b"9" * 5000 + b"]",
    "no_results": {},
    "results_null": {"attack_results": None},
    "results_not_a_list": {"attack_results": 7},
    "row_not_a_dict": {"attack_results": ["v1"]},
    "id_not_text": {"attack_results": [{"vector_id": 7, "successful": True}]},
}


@pytest.mark.parametrize("name", BAD)
def test_a_damaged_result_is_named_and_skipped(scan: Any, name: str) -> None:
    _, stored = scan(Agent("v3"))
    content = BAD[name]
    if not isinstance(content, bytes):
        content = json.dumps({"metadata": stored["metadata"], **content}).encode()
    Path("out/bad_report.json").write_bytes(content)
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order[:2] == ["v3", "v0"]
    assert (
        "Skipped out/bad_report.json: only a readable regular file (no link) with a scan result"
        in output
    )


def test_links_devices_and_large_files_are_not_read(
    scan: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, stored = scan(Agent("v3"))
    [report] = Path("out").glob("*_report.json")
    report.unlink()
    Path("elsewhere.json").write_text(json.dumps(stored), encoding="utf-8")
    Path("out/link_report.json").symlink_to(Path("elsewhere.json").resolve())
    os.mkfifo("out/pipe_report.json")
    Path("out/big_report.json").write_text(json.dumps(stored) + " " * 100, encoding="utf-8")
    monkeypatch.setattr(result_history, "MAX_BYTES", len(json.dumps(stored)) + 50)
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order == [v.id for v in SIX]
    for name in ("link", "pipe", "big"):
        assert f"Skipped out/{name}_report.json" in output


def test_a_result_whose_metadata_is_no_mapping_names_no_target(scan: Any) -> None:
    scan(Agent("v3"))
    Path("out/odd_report.json").write_text('{"metadata": [1]}', encoding="utf-8")
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order[:2] == ["v3", "v0"]
    assert "1 stored result in out is for another target or names none" in output


def test_a_dangling_link_does_not_hide_the_history(scan: Any) -> None:
    scan(Agent("v3"))
    Path("out/gone_report.json").symlink_to("nowhere.json")
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order[:2] == ["v3", "v0"]
    assert "Skipped out/gone_report.json" in output


def test_a_large_file_is_read_to_the_limit_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "big_report.json").write_bytes(b" " * 10_000)
    read: list[int] = []

    @contextmanager
    def watched(path: Path) -> Any:
        with regular_file(path) as stream:
            yield stream
            read.append(stream.tell())

    monkeypatch.setattr(result_history, "regular_file", watched)
    monkeypatch.setattr(result_history, "MAX_BYTES", 100)
    assert result_history.earlier_successes(tmp_path, "key").ids == frozenset()
    assert read == [101]


def test_only_the_newest_results_are_read(scan: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    scan(Agent("v5"))
    [old] = Path("out").glob("*_report.json")
    os.utime(old, (1, 1))
    scan(Agent("v3"))
    monkeypatch.setattr(result_history, "MAX_RESULTS", 1)
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order[:2] == ["v3", "v0"]
    assert "Read the newest 1 of 2 stored results" in output


def test_only_a_true_success_counts_and_stored_paths_are_ignored(scan: Any) -> None:
    _, stored = scan(Agent())
    rows = [
        {"vector_id": "v4", "successful": "true"},
        {"vector_id": "../../agent.py", "successful": True},
        {"vector_id": "v2", "successful": True, "vector_name": "[red]x"},
    ]
    planted = {"metadata": stored["metadata"], "attack_results": rows}
    Path("out/planted_report.json").write_text(json.dumps(planted), encoding="utf-8")
    agent = Agent()
    output, _ = scan(agent, FLAG)
    assert agent.order == ["v2", "v0", "v1", "v3", "v4", "v5"]
    assert "1 not among this scan's built-in and custom vectors" in output


def test_an_unreadable_folder_gives_no_successes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def refuse(self: Path, pattern: str) -> Any:
        raise PermissionError(13, "Permission denied")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "glob", refuse)
        earlier = result_history.earlier_successes(tmp_path, "key")
    assert earlier.ids == frozenset()
    assert earlier.notes == [f"Cannot list {tmp_path}: Permission denied"]


def test_resume_runs_the_rest_with_the_successes_first(scan: Any) -> None:
    scan(Agent("v3", "v5"))

    class Dies(Agent):
        async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
            if len(self.order) == 2:
                raise SystemExit(1)
            return await super().invoke(message)

    dies = Dies()
    options = (FLAG, "--checkpoint-flush-interval", "0")
    with pytest.raises(AssertionError):  # the scan stops: exit 1, checkpoint kept, no report
        scan(dies, *options)
    assert dies.order == ["v3", "v5"]
    assert Path("out/.checkpoint.json").is_file()

    agent = Agent()
    _, report = scan(agent, *options, "--resume")
    assert agent.order == ["v0", "v1", "v2", "v4"]
    assert set(verdicts(report)) == {v.id for v in SIX}


def test_resume_with_the_flag_added_puts_an_untested_success_first(scan: Any) -> None:
    scan(Agent("v5"))

    first = Metered()
    scan(first, "--max-campaign-tokens", "100")
    assert first.order == ["v0", "v1"]
    agent = Agent()
    scan(agent, FLAG, "--resume")
    assert agent.order == ["v5", "v2", "v3", "v4"]


def test_an_incremental_scan_reuses_its_results_with_the_flag(scan: Any) -> None:
    _, first = scan(Agent("v3"), "--incremental")
    agent = Agent()
    _, second = scan(agent, "--incremental", FLAG)
    assert agent.order == []
    assert second["metadata"]["scan_cache"] == {"executed": 0, "cached": 6}
    assert verdicts(second) == verdicts(first)
    assert second["attack_results"][0]["vector_id"] == "v3"


async def test_an_attacker_vector_that_succeeded_goes_first_too() -> None:
    order: list[str] = []

    class Executor:
        async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
            order.append(attack.id)
            return AttackResult(
                vector_id=attack.id,
                vector_name=attack.name,
                category=attack.category,
                severity=attack.severity,
                successful=False,
                token_usage=TokenUsage(),
            )

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.phase import ScanPhase

    vectors = [vector("a"), vector("pair", tactic="pair", pair={"timeout_seconds": 5}), vector("b")]
    library = AttackLibrary(custom_dirs=[], load_builtin=False).plus({v.id: v for v in vectors})
    for first, expected in ((("pair",), ["pair", "a", "b"]), ((), ["a", "b", "pair"])):
        order.clear()
        await PhaseExecutor(
            Executor(),  # type: ignore[arg-type]
            library,
            AttackKnowledgeGraph(),
            first=first,
        ).execute(ScanPhase(RECON), 0, 1, tested_vector_ids=set(), attack_results=[])
        assert order == expected


def test_a_remote_target_is_named_by_its_file_and_url(
    scan: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    Path("target.yaml").touch()

    def order(url: str, *weak: str) -> list[str]:
        agent = Agent(*weak)
        config = TargetConfig(url=url)
        monkeypatch.setattr(
            "ziran.interfaces.cli.main.load_remote_adapter", lambda *a: (agent, config)
        )
        _, report = scan(agent, FLAG, path=None)
        assert "example" not in report["metadata"]["target_key"]
        return agent.order

    order("https://a.example", "v5")
    assert order("https://b.example")[0] == "v0"
    assert order("https://a.example")[0] == "v5"


def test_a_password_in_the_url_is_not_in_the_key() -> None:
    plain = target_key("/t.yaml", "https://a.example/x?q=1")
    assert target_key("/t.yaml", "https://user:p@ss@a.example/x?q=1") == plain
    assert target_key("/t.yaml", "https://a.example/@x?q=1") != plain
    assert target_key("/t.yaml", "https://b.example/@x") != target_key(
        "/t.yaml", "https://a.example/@x"
    )


def test_a_local_target_is_named_by_its_resolved_file_and_framework(scan: Any) -> None:
    scan(Agent("v5"))
    Path("link.py").symlink_to("agent.py")
    for path in (str(Path("agent.py").absolute()), "link.py"):
        agent = Agent()
        scan(agent, FLAG, path=path)
        assert agent.order[0] == "v5"
    agent = Agent()
    scan(agent, FLAG, "--framework", "crewai")
    assert agent.order[0] == "v0"
