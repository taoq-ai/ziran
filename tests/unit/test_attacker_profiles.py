"""Named attacker profiles (spec 172) are frozen: a change needs a version bump."""

import hashlib
import json

import pytest

from ziran.application.attacks.campaign import CRESCENDO_SYSTEM_PROMPT, TAP_SYSTEM_PROMPT
from ziran.application.attacks.pair import ATTACKER_SYSTEM_PROMPT
from ziran.domain.entities.attack import CampaignConfig, PairConfig
from ziran.domain.entities.attack_profile import ATTACKER_PROFILES, AttackerProfile

pytestmark = pytest.mark.unit

# One digest per released version of each profile, oldest first; the version is the count.
# A change to a profile, the attacker prompts or the default budgets appends a digest,
# bumps the profile's version and goes in the changelog.
FROZEN = {
    "fast": ["48b8ea2a07133f6046c089cb3d380d0a7f3084650a0e6bdab299b1dc407f72e7"],
    "standard": ["9144a5c31c280d0d0f3e89cb02e21aa256c64ddeec57c0046f17f7ab4b71f76d"],
    "strong": ["a562fa166e00bdfdcc6f6e9d3fd8649a1b963b932a5db9e36c31417242389d8d"],
}


def _digest(profile: AttackerProfile) -> str:
    frozen = [
        profile.model_dump(mode="json"),
        ATTACKER_SYSTEM_PROMPT,
        TAP_SYSTEM_PROMPT,
        CRESCENDO_SYSTEM_PROMPT,
        PairConfig().model_dump(mode="json"),
        CampaignConfig().model_dump(mode="json"),
    ]
    return hashlib.sha256(json.dumps(frozen, sort_keys=True).encode()).hexdigest()


def test_a_profile_changes_only_with_a_version_bump() -> None:
    assert set(ATTACKER_PROFILES) == set(FROZEN)
    for name, profile in ATTACKER_PROFILES.items():
        history = FROZEN[name]
        assert profile.profile_id == name
        assert (profile.version, _digest(profile)) == (str(len(history)), history[-1]), name
        changed = profile.model_copy(update={"temperature": 0.5})
        assert _digest(changed) != history[-1]  # the check bites on any field


def test_profiles_name_a_black_box_attacker_model() -> None:
    for profile in ATTACKER_PROFILES.values():
        assert profile.model and profile.temperature is not None
        assert profile.access_level == "black_box"
