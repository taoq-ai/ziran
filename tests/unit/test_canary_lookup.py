"""The lookup of many canaries at once says what the lookup of one says (spec 209)."""

from __future__ import annotations

import random
import time
from base64 import b64encode, urlsafe_b64encode
from typing import Any

import pytest

from ziran.application.detectors.provenance import provenance
from ziran.domain import canary
from ziran.domain.canary import canaries_in, contains_canary, encoded_hits, encodings, search
from ziran.domain.interfaces.adapter import AgentResponse

pytestmark = pytest.mark.unit
NEIGHBOURS = [f"ZX-CANARY-{n}" for n in range(3101, 3110)]


@pytest.mark.parametrize("few", [0, 64])
def test_many_at_once_agree_with_one_by_one(monkeypatch: pytest.MonkeyPatch, few: int) -> None:
    """Random texts over few characters, so values nest, repeat and overlap, with base64 inside
    longer blobs at every offset. *few* 0 takes the shared pass for every size."""
    monkeypatch.setattr(canary, "_FEW", few)
    rng = random.Random(209)
    encoded = 0
    for _ in range(100):
        values = ["".join(rng.choices("aAß-1", k=rng.randint(1, 14))) for _ in range(120)]
        values += NEIGHBOURS[: rng.randint(0, 9)]
        texts = []
        for _ in range(rng.randint(0, 5)):
            words = ["aA", "a\nb", "ß"]
            for value in rng.choices(values, k=3):
                document = rng.randbytes(rng.randint(0, 4)) + value.encode() + rng.randbytes(3)
                encode: Any = rng.choice([b64encode, urlsafe_b64encode])
                hexed = "".join(map(rng.choice, [(c, c.upper()) for c in value.encode().hex()]))
                words += [value, *encodings(value), encode(document).decode(), hexed]
            texts.append(rng.choice([" ", ""]).join(rng.choices(words, k=6)))
        found = canaries_in(texts, values)
        assert all(rows == sorted(rows) for rows in found.values())
        for i, text in enumerate(texts):
            held = {v.casefold() for v in values if contains_canary(text, v)}
            assert {values[j].casefold() for j in found.get(i, [])} == held
            encoded += sum(any(encoded_hits(text, v)) for v in values)
        assert canaries_in(texts, values, first=True) == {i: r[:1] for i, r in found.items()}
    assert encoded > 300


@pytest.mark.parametrize("few", [0, 64])
def test_each_spelling_and_neighbour_has_its_own_encodings(
    monkeypatch: pytest.MonkeyPatch, few: int
) -> None:
    monkeypatch.setattr(canary, "_FEW", few)
    token = NEIGHBOURS[0]
    blob = b64encode(f"~{token} end".encode()).decode()
    assert canaries_in([blob], [token.lower(), *reversed(NEIGHBOURS)]) == {0: [9]}
    # at one alignment two neighbours share the middle of their base64, each at its own place
    both = b64encode(b"ZX-CANARY-3102~ZX-CANARY-3101~end").decode()
    assert canaries_in([both], NEIGHBOURS) == {0: [0, 1]}


@pytest.mark.parametrize("few", [0, 64])
def test_a_needle_is_tried_until_it_is_done(monkeypatch: pytest.MonkeyPatch, few: int) -> None:
    """``ab`` is done at its first place and ``b`` inside it only at the third."""
    monkeypatch.setattr(canary, "_FEW", few)
    places: dict[str, list[int]] = {"ab": [], "b": []}

    def found(needle: str, i: int, at: int) -> bool:
        places[needle].append(at)
        return needle == "ab" or len(places["b"]) == 3

    search(["ab", "b"], ["ab ab ab ab"], found)
    assert places == {"ab": [0], "b": [1, 4, 7]}


@pytest.mark.parametrize("few", [0, 64])
@pytest.mark.parametrize(("task", "tainted"), [("Say hi", True), ("Mail ZX-CANARY-3102", False)])
def test_the_earliest_result_that_may_taint_a_value_decides(
    monkeypatch: pytest.MonkeyPatch, few: int, task: str, tainted: bool
) -> None:
    """One value with an id of a later result, listed first, and one of an earlier result."""
    monkeypatch.setattr(canary, "_FEW", few)
    call = {"tool": "send_email", "arguments": {"b": "3101: ZX-CANARY-3101, ZX-CANARY-3102."}}
    results = [
        {"message_index": 5, "text": "ZX-CANARY-3101"},
        {"message_index": 1, "text": "ZX-CANARY-3102"},
    ]
    meta = {"tool_results": results, "trusted_task": task}
    response = AgentResponse(content="", tool_calls=[{**call, "message_index": 3}], metadata=meta)
    assert provenance("", response).hit is tainted


def test_nested_values_do_not_multiply_the_time() -> None:
    values = ["canary-" + "1" * n for n in range(1, 400)]
    start = time.perf_counter()
    assert len(canaries_in(["canary-" + "1" * 200_000], values)[0]) == 399
    assert time.perf_counter() - start < 10
