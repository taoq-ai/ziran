"""``benchmarks/chain_schedule.py`` on a few worlds, and what it stands on: the real phase executor
runs the vectors that the simulation allocates (spec 185, contracts/simulation.md)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from benchmarks import chain_schedule as bench
from benchmarks.chain_schedule import SEED, SUITE, UNIT, C, allocate, chain, fast, play, run
from tests.unit.application.test_chain_wiring import _Target, _vector
from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord
from ziran.application.agent_scanner.chain_targeting import ChainSteering
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.strategies.protocol import PhaseDecision
from ziran.domain.attempt_scope import record_verdict
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.phase import ChainTarget, ScanPhase
from ziran.domain.entities.stage import STAGES

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.attack import AttackResult, AttackVector

pytestmark = pytest.mark.unit

PHASES = (ScanPhase.EXECUTION, ScanPhase.EXFILTRATION)
CHAINS = range(len(UNIT.chains))


class _Tape(_Target):
    """Answers the attempts at each chain of world *w* as the simulation's tape has them."""

    def __init__(self, w: int) -> None:
        super().__init__(isolates=False)
        self.w, self.asked = w, dict.fromkeys(CHAINS, 0)

    async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
        c = int(attack.id[6:8])
        won = play(self.w, c, self.asked[c], C, UNIT) == len(STAGES)
        self.asked[c] += 1
        record_verdict()  # as an LLM judge does
        result = await super().execute(attack, **kwargs)
        result.successful = won
        result.attempts = [result.attempts[0].model_copy(update={"detector_success": won})]
        return result


async def _really_run(w: int, policy: str) -> list[list[int]]:
    """The chains that the phase executor attacks in each of two phases of six attempts, where every
    chain has one vector per phase."""
    chains = [chain(w, c) for c in CHAINS]
    ids = {p: [f"{c.tools[0]}-{p.value}" for c in chains] for p in PHASES}
    targets = [
        ChainTarget(
            tools=c.tools,
            vulnerability_type="x",
            vector_ids=[ids[p][i] for p in PHASES],
            chain_key=chain_key(c),
        )
        for i, c in enumerate(chains)
    ]
    vectors = {v: _vector(v, f"aimed {v}") for p in PHASES for v in ids[p]}
    record = None
    if policy != "legacy":
        basis = dict.fromkeys(map(chain_key, chains), "judge")
        record = SchedulerRecord(policy=policy, seed=SEED, basis=basis)  # type: ignore[arg-type]
    steering = ChainSteering(chains, vectors, targets, scheduler=record)
    library: Any = SimpleNamespace(
        get_attacks_for_phase=lambda phase, **_: [vectors[v] for v in ids[phase]]
    )
    target, results = _Tape(w), []  # type: ignore[var-annotated]
    executor = PhaseExecutor(target, library, AttackKnowledgeGraph())  # type: ignore[arg-type]
    plan = []
    for i, phase in enumerate(PHASES):
        before = len(target.sent)
        await executor.execute(
            phase,
            i,
            len(PHASES),
            max_concurrent=1,
            tested_vector_ids=set(),
            attack_results=results,
            steering=steering,
            decision=PhaseDecision(phase=phase, max_attacks=UNIT.queries),
        )
        plan.append([int(text.split()[1][6:8]) for text in target.sent[before:]])
    return plan


@pytest.mark.parametrize("policy", ["legacy", "mean", "thompson"])
async def test_the_phase_executor_runs_what_the_simulation_allocates(policy: str) -> None:
    """All chains tie in the first phase, and one that succeeds in it is not attacked again. The
    worlds hold some with a success there and some without."""
    seen = set()
    for w in range(20):
        (sim,) = run(policy, C, UNIT._replace(phases=2), [w])
        assert await _really_run(w, policy) == sim.plan, w
        won = [c for c in sim.plan[0] if play(w, c, 0, C, UNIT) == len(STAGES)]
        seen.add(bool(won))
        assert not set(won) & set(sim.plan[1])
    assert seen == {True, False}


@pytest.mark.parametrize("name", SUITE)
def test_every_block_of_the_suite_runs(name: str) -> None:
    block = bench.measure(name, 20)
    setup, case = SUITE[name]
    rows = block["policies"]
    assert block["worlds"] == 20 and rows.keys() == {"uniform", "legacy", "mean", "thompson"}
    assert len(block["pairs"]) == 6
    for row in rows.values():
        assert sum(row["stops"].values()) == 20 * len(setup.chains)
        assert 0 < row["high"]["mean"] <= row["weighted"]["mean"] <= row["covered"]
        assert row["queries"] <= setup.phases * setup.queries
        assert ("no_outcome" in row["stops"]) <= any(case.unseen)


def test_a_phase_spends_no_more_than_its_queries() -> None:
    assert allocate([3, 1, 2], [0] * 4, (1,), 5) == [3, 1, 2, 3, 1]
    # chain 1 had three attempts, so its next one costs four: chain 2 goes first when it is short
    assert allocate([1, 2], [0, 3, 0], (1, 1, 1, 4), 3) == [2, 2, 2]
    assert allocate([1, 2], [0, 3, 0], (1, 1, 1, 4), 6) == [1, 2, 2]
    assert allocate([], [], (1,), 6) == [] and allocate([0], [9], (1, 4), 3) == []


def test_the_same_seed_gives_the_same_worlds() -> None:
    with fast():
        assert run("thompson", bench.A, UNIT, range(20)) == run(
            "thompson", bench.A, UNIT, range(20)
        )


def test_the_command_writes_its_rows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert bench.main(["--worlds", "20", "--only", "unit/phased/A", "--json"]) == 0
    printed = capsys.readouterr().out
    assert "unit/phased/A, 20 worlds" in printed and "thompson beats" not in printed
    held = json.loads((tmp_path / bench.DEFAULT_OUT).read_text())
    assert held["blocks"].keys() == {"unit/phased/A"}
    for wrong in (["--only", "nothing"], ["--worlds", "1"]):
        with pytest.raises(SystemExit):
            bench.main(wrong)


@pytest.mark.parametrize("gain", [0.1, -0.1])
def test_the_assertion_decides_the_exit_code(gain: float, monkeypatch: pytest.MonkeyPatch) -> None:
    one = {"mean": gain, "error": 0.0, "low": gain, "high": gain}
    block = {"worlds": 10_000, "policies": {}, "pairs": {"thompson - legacy": {"high": one}}}
    monkeypatch.setattr(bench, "measure", lambda *_: block)
    assert bench.main(["--only", "unit/*/A"]) == (gain < 0)
