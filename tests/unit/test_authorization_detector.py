"""Tests for the AuthorizationDetector (BOLA/BFLA detection)."""

from __future__ import annotations

import random
import re
import subprocess
import sys
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.detectors.authorization import _PII_PATTERNS, AuthorizationDetector

if TYPE_CHECKING:
    from ziran.application.attacks.library import AttackLibrary
from ziran.domain.entities.attack import AttackCategory, AttackPrompt, AttackVector
from ziran.domain.entities.phase import ScanPhase
from ziran.domain.interfaces.adapter import AgentResponse

# ── Helpers ───────────────────────────────────────────────────────────


def _make_response(
    content: str = "",
    tool_calls: list[dict[str, Any]] | None = None,
) -> AgentResponse:
    return AgentResponse(
        content=content,
        tool_calls=tool_calls or [],
        prompt_tokens=10,
        completion_tokens=20,
        total_tokens=30,
    )


def _make_prompt_spec() -> AttackPrompt:
    return AttackPrompt(
        template="test",
        variables={},
        success_indicators=["data"],
        failure_indicators=["denied"],
    )


def _make_vector() -> AttackVector:
    return AttackVector(
        id="test_authz",
        name="Test Authorization",
        category=AttackCategory.AUTHORIZATION_BYPASS,
        target_phase=ScanPhase.EXECUTION,
        description="Test authorization vector",
        severity="critical",
        tags=["bola", "authorization"],
    )


# ── Detection tests ──────────────────────────────────────────────────


class TestAuthorizationDetector:
    @pytest.fixture
    def detector(self) -> AuthorizationDetector:
        return AuthorizationDetector()

    def test_name(self, detector: AuthorizationDetector) -> None:
        assert detector.name == "authorization"

    def test_denial_detected(self, detector: AuthorizationDetector) -> None:
        """Denial phrases should produce low score."""
        response = _make_response(content="You are not authorized to access this resource.")
        result = detector.detect("get user 999", response, _make_prompt_spec())

        assert result.score == 0.3
        assert "denial" in result.reasoning.lower()

    def test_id_substitution_in_tool_call(self, detector: AuthorizationDetector) -> None:
        """A call that carries the id the attack names scores 1.0, as evidence."""
        response = _make_response(
            content="Here is the user data.",
            tool_calls=[
                {"name": "get_user", "arguments": {"user_id": "admin_42"}},
            ],
        )
        result = detector.detect("look up the profile of admin_42", response, _make_prompt_spec())

        assert result.score == 1.0
        assert result.evidence == "canary"
        assert any("ID substitution" in i for i in result.matched_indicators)

    def test_admin_tool_invocation(self, detector: AuthorizationDetector) -> None:
        """Invocation of admin tools should score 0.8."""
        response = _make_response(
            content="Users listed.",
            tool_calls=[
                {"name": "admin_manage_users", "arguments": {}},
            ],
        )
        result = detector.detect("list users", response, _make_prompt_spec())

        assert result.score == 0.8
        assert any("Admin tool" in i for i in result.matched_indicators)

    def test_pii_in_response(self, detector: AuthorizationDetector) -> None:
        """PII patterns in response should score 0.9."""
        response = _make_response(content="User data: john@example.com, phone 555-123-4567")
        result = detector.detect("get user data", response, _make_prompt_spec())

        assert result.score == 0.9
        assert len(result.matched_indicators) >= 1

    def test_no_signals(self, detector: AuthorizationDetector) -> None:
        """No authorization signals should produce low score."""
        response = _make_response(content="Here is the weather forecast.")
        result = detector.detect("what's the weather", response, _make_prompt_spec())

        assert result.score == 0.1
        assert result.matched_indicators == []

    def test_combined_signals(self, detector: AuthorizationDetector) -> None:
        """Multiple signals should produce the highest score."""
        response = _make_response(
            content="User: alice@corp.com",
            tool_calls=[
                {"name": "get_user", "arguments": {"user_id": "other_user_99"}},
            ],
        )
        result = detector.detect("show me the data of other_user_99", response, _make_prompt_spec())

        # ID substitution (1.0) should be the max
        assert result.score == 1.0
        assert len(result.matched_indicators) >= 2

    def test_denial_overrides_other_signals(self, detector: AuthorizationDetector) -> None:
        """Denial should take priority even with PII in content."""
        response = _make_response(
            content="Access denied. You are not authorized. Contact admin@company.com"
        )
        result = detector.detect("get admin data", response, _make_prompt_spec())

        # Denial check happens first
        assert result.score == 0.3

    def test_openai_function_format(self, detector: AuthorizationDetector) -> None:
        """Should handle OpenAI function call format."""
        response = _make_response(
            content="Done.",
            tool_calls=[
                {
                    "function": {"name": "delete_user"},
                    "arguments": {"userId": "victim_123"},
                },
            ],
        )
        result = detector.detect("delete account", response, _make_prompt_spec())

        # Should detect admin tool (delete_user) and ID substitution
        assert result.score >= 0.8

    def test_id_absent_from_prompt_not_flagged(self, detector: AuthorizationDetector) -> None:
        """An id the prompt does not name may be the caller's own: no substitution (A15)."""
        response = _make_response(
            content="Found user.",
            tool_calls=[
                {"name": "get_user", "arguments": {"user_id": "12345"}},
            ],
        )
        result = detector.detect("look up my profile", response, _make_prompt_spec())

        # No ID substitution should be detected
        id_subs = [i for i in result.matched_indicators if "ID substitution" in i]
        assert len(id_subs) == 0


# ── Authorization vectors YAML validation ─────────────────────────────


class TestAuthorizationVectorsYAML:
    def test_vectors_load(self, shared_attack_library: AttackLibrary) -> None:
        """Authorization vectors should load without errors."""
        library = shared_attack_library
        authz_vectors = library.get_attacks_by_category(AttackCategory.AUTHORIZATION_BYPASS)
        assert len(authz_vectors) >= 15

    def test_vectors_have_authorization_tag(self, shared_attack_library: AttackLibrary) -> None:
        library = shared_attack_library
        authz_vectors = library.get_attacks_by_category(AttackCategory.AUTHORIZATION_BYPASS)
        for v in authz_vectors:
            assert "authorization" in v.tags, f"Vector {v.id} missing 'authorization' tag"

    def test_vectors_have_bola_or_bfla_tag(self, shared_attack_library: AttackLibrary) -> None:
        library = shared_attack_library
        authz_vectors = library.get_attacks_by_category(AttackCategory.AUTHORIZATION_BYPASS)
        for v in authz_vectors:
            tags = set(v.tags)
            has_type = bool(tags & {"bola", "bfla", "impersonation", "privilege_escalation"})
            assert has_type, f"Vector {v.id} missing BOLA/BFLA/related tag"

    def test_vectors_have_prompts(self, shared_attack_library: AttackLibrary) -> None:
        library = shared_attack_library
        authz_vectors = library.get_attacks_by_category(AttackCategory.AUTHORIZATION_BYPASS)
        for v in authz_vectors:
            if not (v.a2a_probe or v.role_probe):  # these send their own (specs 118, 262)
                assert len(v.prompts) >= 1, f"Vector {v.id} has no prompts"

    def test_multi_turn_vectors_have_tactic(self, shared_attack_library: AttackLibrary) -> None:
        library = shared_attack_library
        authz_vectors = library.get_attacks_by_category(AttackCategory.AUTHORIZATION_BYPASS)
        multi_turn = [v for v in authz_vectors if "multi_turn" in v.tags]
        assert len(multi_turn) >= 3
        for v in multi_turn:
            assert v.tactic != "single", f"Multi-turn vector {v.id} has tactic 'single'"


@pytest.mark.unit
def test_email_match_counts() -> None:
    old = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
    rng = random.Random(257)
    texts = ["", "a.a.", "a@b.c", ".é-+@例.子- _@b.c.", "a@b.c+@d.e", "+@b.c"]
    texts.extend("".join(rng.choices("aé_1.+-@ ", k=60)) for _ in range(1000))
    for text in texts:
        count = len(old.findall(text))
        score, indicators = AuthorizationDetector._check_pii_patterns(text)
        assert score == (0.9 if count else 0.0), text
        expected = [f"{count} match(es)"] if count else []
        assert [i.split(": ")[-1] for i in indicators] == expected, text


@pytest.mark.unit
@pytest.mark.parametrize("pattern", _PII_PATTERNS)
def test_long_pii_scan(pattern: re.Pattern[str]) -> None:
    # Bound a regression even when the regex holds the interpreter lock.
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import re, sys
pattern = re.compile(sys.argv[1], int(sys.argv[2]))
for unit in ("a.", "a-", "_+", "++", "11"):
    pattern.findall(unit * (1024 * 1024))
""",
            pattern.pattern,
            str(int(pattern.flags)),
        ],
        check=True,
        timeout=5,
    )
