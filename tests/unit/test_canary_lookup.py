"""The lookup of many canaries at once says what the lookup of one says (spec 209)."""

from __future__ import annotations

import random
import sys
from base64 import b64encode, urlsafe_b64encode
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.detectors.provenance import provenance
from ziran.domain import canary
from ziran.domain.canary import canaries_in, contains_canary, encoded_hits, encodings, search
from ziran.domain.interfaces.adapter import AgentResponse

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.unit
NEIGHBOURS = [f"ZX-CANARY-{n}" for n in range(3101, 3110)]


@pytest.mark.parametrize("few", [0, 64])
def test_many_at_once_agree_with_one_by_one(monkeypatch: pytest.MonkeyPatch, few: int) -> None:
    """Random texts over few characters, so values nest, repeat and overlap, with base64 inside
    longer blobs at every offset. *few* 0 takes the shared pass for every size."""
    monkeypatch.setattr(canary, "_FEW", few)
    rng = random.Random(209)
    encoded = 0
    for _ in range(30):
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
    assert encoded > 90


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


def calls_made(run: Callable[[], object]) -> int:
    """How many functions *run* calls: its work, which no slow or busy runner changes."""
    made = 0

    def count(_frame: Any, event: str, _arg: Any) -> None:
        nonlocal made
        made += event in ("call", "c_call")

    before = sys.getprofile()
    sys.setprofile(count)
    try:
        run()
    finally:
        sys.setprofile(before)
    return made


def test_nested_values_do_not_multiply_the_work() -> None:
    """100 values that all end at each character of the text cost no more than twice what 100
    others of their length do."""

    def look(digit: str, held: int) -> None:
        found = canaries_in(["1" * 5000], [digit * n for n in range(1, 101)])
        assert len(found.get(0, [])) == held

    assert calls_made(lambda: look("1", 100)) < 2 * calls_made(lambda: look("2", 0))
