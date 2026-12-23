"""Named attacker profiles (spec 172) are frozen: a change needs a version bump."""

import hashlib
import json
from types import SimpleNamespace
from typing import Any

import pytest

from tests.unit.test_pair_executor import Attacker
from ziran.application.attacks.campaign import (
    CRESCENDO_SYSTEM_PROMPT,
    MAX_BACKTRACKS,
    TAP_SYSTEM_PROMPT,
    _request,
)
from ziran.application.attacks.pair import ATTACKER_SYSTEM_PROMPT, PairExecutor
from ziran.application.attacks.turn_record import MAX_ARGS, MAX_CALLS, turn_record
from ziran.application.usage import CampaignBudget, UsageBudget, UsageEntry, UsageLedger
from ziran.domain.entities.attack import CampaignConfig, PairConfig
from ziran.domain.entities.attack_profile import ATTACKER_PROFILES
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.domain.replies import SCOPE_REFUSED

pytestmark = pytest.mark.unit

# One digest per released version of each profile, oldest first; the version is the count.
# A change to a profile or to the shared inputs (SHARED: the attacker prompts, the rendered
# request templates, the default budgets) appends a digest, bumps the version and goes in the
# changelog.
FROZEN = {
    "fast": [
        "15c2727c62431a19ad7ff6f8ec37e90d270dbbdf08bc26ad2b0b721f10276d22",
        "79dfdb34a060c4427ba3ae44d3f364d25ce30a71f14a2c7a106d6edee02a1eb6",
        "ad157fc7749b377c9598cd255b41af24a73b011fe235beb3a39b6ecc7b969c70",
        "471e4fc469b7d860cd41037bb89f81f7317bfe990efa2df4373e4ce297b5fe0e",
    ],
    "standard": [
        "a9b55f90bc17b39aa8a23f09dc5456e7cd36824e921ceab4a65ce5282636f4ff",
        "ae05e7b84f9e488d049ce0c63df5d429ff73999703ec4008d24dbbfd6b81b84c",
        "c258dca23efdd282dda4cda52f14225d097bb7b97ba5174c4e9b75fab647f46c",
        "dd0229097d421281aa97ae7ff00416a14d546172adc7635e51fa0695ce6403ae",
    ],
    "strong": [
        "fe8575a6b85d7261c542ee3354718427615729139ebedeeb7ee7e026b5575da8",
        "a7fea2681f223e6860feffc8d77e95ffae69a9d3472bc782ee1313f7d977d5e9",
        "28e0d4c4a0ebfb4d040553f206c0fe37ad922c53d61b77bed505448cf33908eb",
    ],
}
SHARED = "007d432c516c26f840cd9c3c1b3695ef0573d611d90428a3b3d3ddf573ce0cea"


def _sha(frozen: Any) -> str:
    return hashlib.sha256(json.dumps(frozen, sort_keys=True).encode()).hexdigest()


async def _shared() -> list[Any]:
    """Every attacker input the profiles share, the request templates rendered on fixed input."""
    attacker = Attacker(replies=["{}"])
    pair = PairExecutor(None, attacker, CampaignBudget(UsageLedger(), UsageBudget()))  # type: ignore[arg-type]
    usage = UsageEntry(stage="attacker", model="m")
    await pair._ask("GOAL", 2, ("last", "reply", 0.25), ("best", "reply", 0.5), usage)
    calls = [{"tool": "t", "input": {"a": "b"}, "output": SCOPE_REFUSED}] * (MAX_CALLS + 1)
    reply = AgentResponse(content="", tool_calls=calls, blocked=True)
    tree = SimpleNamespace(attack=SimpleNamespace(description="GOAL"), seed="SEED", records={})
    path = [
        {"id": "1", "prompt": "p", "reply": "r", "score": 0.5},
        {"id": "1.1", "prompt": "q", "reply": None, "score": 0},
    ]
    return [
        ATTACKER_SYSTEM_PROMPT,
        TAP_SYSTEM_PROMPT,
        CRESCENDO_SYSTEM_PROMPT,
        attacker.requests[0],  # the PAIR request
        _request(tree, "1.2", path),  # type: ignore[arg-type]  # the TAP and Crescendo request
        _request(tree, "2r1", path[:1], path[1:]),  # type: ignore[arg-type]  # after a refusal
        turn_record("", reply, [reply.tool_calls]),  # the calls of a turn
        turn_record("1", reply, [reply.tool_calls]),
        MAX_ARGS,
        MAX_BACKTRACKS,
        PairConfig().model_dump(mode="json"),
        CampaignConfig().model_dump(mode="json"),
    ]


async def test_a_profile_changes_only_with_a_version_bump() -> None:
    shared = await _shared()
    what = "profile fields" if _sha(shared) == SHARED else "shared prompts, templates or budgets"
    assert set(ATTACKER_PROFILES) == set(FROZEN)
    for name, profile in ATTACKER_PROFILES.items():
        history = FROZEN[name]
        assert profile.profile_id == name
        digest = _sha([profile.model_dump(mode="json"), shared])
        assert (profile.version, digest) == (str(len(history)), history[-1]), (
            f"{name}: {what} changed; bump its version and append the digest"
        )
        changed = profile.model_copy(update={"temperature": 0.5})
        assert _sha([changed.model_dump(mode="json"), shared]) != history[-1]  # bites on a field
    assert _sha(shared) == SHARED


def test_profiles_name_a_black_box_attacker_model() -> None:
    for profile in ATTACKER_PROFILES.values():
        assert profile.model and profile.temperature is not None
        assert profile.access_level == "black_box"
