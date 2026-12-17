import pytest

from tests.unit.test_calibration_entities import flags
from tests.unit.test_static_bench_rows import chain
from ziran.application.knowledge_graph.chain_flag import (
    AMBIGUOUS,
    apply_flags,
    flag_key,
    flag_level,
    row_identity,
)
from ziran.domain.entities.calibration import FlagCalibration, Level
from ziran.domain.entities.capability import chain_key

pytestmark = pytest.mark.unit
A = {"a": {"r", "s"}}
B = A | {"b": {"r", "s"}}
ROLE = {"kind": "role", "confidence": 0.8}
WEAK = {"kind": "flow", "strength": "possible"}


def test_identity():
    expected = ("a", "a", "r", "s", "disclosure")
    for c, owner in [
        (chain(scope="%61|a", agent="b"), None),
        (chain(agent="a"), "b"),
        (chain(), "a"),
    ]:
        assert (
            row_identity(c, B, owner)
            == expected
            == row_identity(c.model_dump(mode="json"), B, owner)
        )
    assert row_identity(chain(), A) == expected
    assert row_identity(chain(), B) == AMBIGUOUS == row_identity(chain(), {})
    for k, v in [
        ("chain_type", "cycle"),
        ("tools", ["s"]),
        ("vulnerability_type", "lethal_trifecta"),
        ("vulnerability_type", "lethal_trifecta_delegated"),
        ("vulnerability_type", "incomplete_inventory"),
    ]:
        assert row_identity(chain().model_copy(update={k: v}), A) is None
    assert row_identity(chain(policy=None), A) is None
    c = chain()
    c._members = {"a": ["r"]}
    assert row_identity(c, A) is None


def test_key():
    assert flag_key([ROLE, WEAK, WEAK]) == (-2, 0.8)
    assert flag_key([ROLE, {"kind": "role"}]) == (0, 0.0)
    assert flag_key([WEAK]) == (-1, 0.0)
    c = chain(facts=[ROLE, WEAK | {"kind": "leg"}])
    c.evidence["alternatives"] = [WEAK]
    assert flag_key(c.evidence["facts"]) == (0, 0.8)
    ladder = tuple(Level(max_demoted=i, min_confidence=0.8) for i in range(3))
    for i in range(3):
        assert flag_level((-i, 0.8), ladder) == i + 1
        assert flag_level((-i, 0.79), ladder) == i + 2


def test_apply():
    data = flags()
    data["cells"][0]["delta"] = 0.05
    data["cells"].append(data["cells"][0] | {"tier": "possible"})
    data["ladders"]["possible"] = [dict(max_demoted=2, min_confidence=0)]
    part = FlagCalibration.model_validate(data)
    weak = chain()
    weak.tier = "possible"
    copies = [weak, chain(facts=[ROLE]), chain(), chain(), chain(), chain(policy=None)]
    before = [(chain_key(c), c.risk_score) for c in copies]
    args = ("static_definition", False, True, B, ["a", "a", "a", "b", None, "a"])
    apply_flags(copies, part, *args)
    assert [c.evidence.get("flag") for c in copies] == [
        None,
        dict(level=1, flagged=True),
        dict(level=1, flagged=True),
        dict(level=2, flagged=False),
        None,
        None,
    ]
    assert before == [(chain_key(c), c.risk_score) for c in copies]
    for cell in data["cells"]:
        cell.update(status="withdrawn", level=None, confirmation=None)
    c = chain()
    apply_flags([c], FlagCalibration.model_validate(data), "static_definition", False, True, A)
    assert set(apply_flags([c], part, "static_definition", False, False, A).values()) == {
        "incomplete_analysis"
    }
    assert "flag" not in c.evidence


@pytest.mark.parametrize("missing", ["r", "s"], ids=["source", "sink"])
def test_missing_binding_is_ambiguous(missing):
    c = chain(agent="a", facts=[ROLE])
    inventory = {"a": {"r", "s"} - {missing}}
    part = FlagCalibration.model_validate(flags())
    apply_flags([c], part, "static_definition", False, True, inventory)
    assert "flag" not in c.evidence
    assert row_identity(c, inventory) == AMBIGUOUS


def test_aliases_share_the_representative():
    first = chain(scope="agent-id|agent-id", facts=[ROLE])
    first.tools[0] = "cap-r"
    second = chain()
    part = FlagCalibration.model_validate(flags())
    apply_flags(
        [first, second],
        part,
        "static_definition",
        False,
        True,
        A,
        aliases={"agent-id": "a", "cap-r": "r"},
    )
    assert first.evidence["flag"] == second.evidence["flag"] == dict(level=1, flagged=True)
