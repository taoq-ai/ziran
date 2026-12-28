"""Changes to the certified experiment require fresh independent sources."""

import json
import shutil

import pytest

from benchmarks.static import check_lock, issue, ledger
from benchmarks.static import learn_then_test as ltt
from tests.unit.test_issue import release
from tests.unit.test_learn_then_test import freeze_systems, plan
from tests.unit.test_static_bench_rows import chain

pytestmark = pytest.mark.unit


def register_both_modes(data):
    flags = plan()
    [cell] = flags["cells"]
    cell["delta"] = 0.05
    flags["cells"].append(cell | {"typed": True})
    for root in (data, check_lock.ROOT):
        (root / "calibration_plan.json").write_text(
            json.dumps(check_lock.plan(root) | {"flags": flags})
        )


def test_new_certified_cell_without_test_rows(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    freeze_systems(data, monkeypatch, cal=29)
    register_both_modes(data)
    analyze = ltt.run
    typed = False

    def replay(units, mode):
        if mode == "typed" and not (typed and units[0].unit == "cal_flags"):
            return []
        return analyze(units, mode)

    monkeypatch.setattr(ltt, "run", replay)
    first = issue.issue(data, path)
    assert [c.status for c in first.flags.cells] == ["withdrawn", "insufficient_support"]
    shutil.rmtree(data / "items/test")
    typed = True
    monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "c" * 64)
    second = issue.issue(data, path)
    assert [c.confirmation for c in second.flags.cells] == ["pending", "empty"]
    old, new = ledger.read(path.parent / "ledger.jsonl")
    assert old.rows_digest != new.rows_digest and new.reserve_read["flags"]
    assert new.flags.keys() == {ltt.key(c) for c in second.flags.cells}
    assert check_lock.main(["--release", "--artifact", str(path)]) == 0


def test_row_level_change_without_reserve(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    freeze_systems(data, monkeypatch, cal=29, test=29, reserve=0, positive_test=True)
    register_both_modes(data)
    analyze = ltt.run
    demote = False

    def replay(units, mode):
        result = analyze(units, mode)
        if mode == "typed":
            rows = result[0][1].evidenced
            if units[0].unit == "cal_flags":
                rows.append(chain(policy="integrity"))  # Keep the typed cutoff at level 1.
            elif demote:
                rows[0].evidence["facts"] = []
        return result

    monkeypatch.setattr(ltt, "run", replay)
    first = issue.issue(data, path).flags.cells
    assert [(c.level, c.confirmation) for c in first] == [(2, "confirmed"), (1, "confirmed")]
    shutil.rmtree(data / "items/test")
    demote = True
    monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "c" * 64)
    second = issue.issue(data, path).flags.cells
    assert [(c.level, c.confirmation) for c in second] == [(2, "untested"), (1, "untested")]
    old, new = ledger.read(path.parent / "ledger.jsonl")
    assert old.flags.keys() == new.flags.keys()
    assert old.rows_digest != new.rows_digest


def test_cutoff_change_without_reserve(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    freeze_systems(data, monkeypatch, test=22, reserve=0, positive_test=True)
    analyze = ltt.run

    def loose_errors(units, mode):
        result = analyze(units, mode)
        if units[0].unit == "cal_flags":
            result[0][1].evidenced.append(chain(policy="integrity"))
        return result

    monkeypatch.setattr(ltt, "run", loose_errors)
    [first] = issue.issue(data, path).flags.cells
    assert (first.level, first.confirmation) == (1, "confirmed")
    shutil.rmtree(data / "items/test")
    monkeypatch.setattr(ltt, "run", analyze)
    monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "c" * 64)
    [second] = issue.issue(data, path).flags.cells
    assert (second.level, second.confirmation) == (2, "untested")


def test_no_partial_carry(tmp_path):
    kw = dict(
        path=tmp_path / "ledger",
        data_version="v",
        code_hash="c",
        typing_plan_sha256="typing",
        flags_plan_sha256="flags",
        components=("a",),
        reserve=(),
        digest="same",
    )
    ledger.issue(**kw, cells=("a",), pre_look_digest="old", look=lambda keys: {"a": "ok"})
    entry = ledger.issue(
        **kw,
        cells=("a", "b"),
        pre_look_digest="new",
        look=lambda keys: pytest.fail("reopened labels"),
    )
    assert {k: v.status for k, v in entry.flags.items()} == {"a": "untested", "b": "untested"}
