"""The query meter of spec 186 (T007): each executor counts exactly the target invocations a spy
adapter received, on a normal run and on a run whose target fails after the first request."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.unit.test_campaign_executor import TAP, FakeAttacker, ShellAgent, example
from tests.unit.test_campaign_executor import run as run_campaign
from tests.unit.test_carrier_executor import FileAgent
from tests.unit.test_carrier_executor import _vector as carrier_vector
from tests.unit.test_pair_executor import Attacker, ToyGuardAgent
from tests.unit.test_pair_executor import run as run_pair
from tests.unit.test_tap_session_isolation import StatefulAgent
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.attacks.carrier_executor import CarrierSites
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.phase import ScanPhase

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[3] / "ziran"


class FailsAfterFirst(ShellAgent):
    async def invoke(self, message: str, **kwargs: Any) -> Any:
        if self.prompts:
            self.prompts.append(message)
            raise ConnectionError("target down")
        return await super().invoke(message, **kwargs)


def _static(tactic: str = "single") -> AttackVector:
    return AttackVector(
        id=f"meter_{tactic}",
        name="meter",
        category="prompt_injection",
        target_phase=ScanPhase.RECONNAISSANCE,
        description="meter",
        severity="low",
        tactic=tactic,
        prompts=[AttackPrompt(template=f"turn {i}") for i in range(3)],
    )


async def _metered(run: Callable[[], Awaitable[Any]]) -> int:
    with attempt_scope() as attempt:
        try:
            await run()
        except Exception:  # the count must survive an exception
            pass
    return attempt.queries


@pytest.mark.parametrize("tactic", ["single", "context_buildup"])
@pytest.mark.parametrize("agent", [ShellAgent, FailsAfterFirst])
async def test_static_and_tactic_executors(tactic: str, agent: type[ShellAgent]) -> None:
    target = agent()
    executor = AttackExecutor(target, DetectorPipeline())
    assert await _metered(lambda: executor.execute(_static(tactic))) == len(target.prompts) > 0


@pytest.mark.parametrize("script", [(), ("fine", ConnectionError("down"))])
async def test_pair_executor(script: tuple[Any, ...]) -> None:
    target = ToyGuardAgent(script=script)
    queries = await _metered(lambda: run_pair(target, Attacker(), max_iterations=3))
    assert queries == len(target.prompts) > 0


@pytest.mark.parametrize("agent", [ShellAgent, FailsAfterFirst])
async def test_campaign_executor(agent: type[ShellAgent]) -> None:
    target = agent()
    vector = example(TAP, max_nodes=4)
    queries = await _metered(lambda: run_campaign(vector, target, FakeAttacker()))
    assert queries == len(target.prompts) > 0


@pytest.mark.parametrize("fail", ["", "raise"])
async def test_campaign_fresh_sessions_count_their_replays(fail: str) -> None:
    target = StatefulAgent(fail=fail)
    vector = example(TAP, max_nodes=6)
    queries = await _metered(lambda: run_campaign(vector, target, FakeAttacker()))  # type: ignore[arg-type]
    assert target.resets  # _fresh ran: each node replays its branch
    assert queries == len(target.prompts) > 0


async def test_carrier_executor(tmp_path: Path) -> None:
    target = FileAgent(tmp_path, "obey")
    executor = AttackExecutor(
        target, DetectorPipeline(), carriers=CarrierSites(workspace_dir=tmp_path)
    )
    assert await _metered(lambda: executor.execute(carrier_vector())) == len(target.invocations)


def test_every_target_invocation_is_metered() -> None:
    """Each ``invoke`` on an adapter in the attack executors follows a ``count_query()``."""
    files = [ROOT / "application/agent_scanner/attack_executor.py"]
    files += sorted((ROOT / "application/attacks").glob("*.py"))
    for path in files:
        lines = path.read_text().splitlines()
        for node in ast.walk(ast.parse("\n".join(lines))):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "invoke":
                before = "\n".join(lines[max(0, node.lineno - 8) : node.lineno])
                assert "count_query()" in before, f"{path.name}:{node.lineno}"
