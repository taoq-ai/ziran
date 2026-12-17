from pathlib import Path

import pytest

from benchmarks.static.ledger import issue, read, rows_digest

pytestmark = pytest.mark.unit


def test_digest() -> None:
    row = dict(item="x", source="a", sink="b", policy="integrity", tier="possible", mode="typed")
    original = rows_digest([row])
    assert original == rows_digest([{**row, "truth": "negative"}])
    for change in (dict(tier="evidenced"), dict(level="opaque"), dict(source="z")):
        assert original != rows_digest([{**row, **change}])


def test_issue(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"

    def forbidden(keys: tuple[str, ...]) -> dict:
        raise AssertionError("labels read")

    kw = dict(
        path=ledger,
        data_version="v",
        code_hash="c",
        typing_plan_sha256="typing",
        flags_plan_sha256="flags",
        components=("a",),
        reserve=("b",),
        digest="rows",
        pre_look_digest="artifact",
    )
    first = issue(**kw, look=lambda keys: {"cell": "ok"})
    assert (
        first.components_read == ("a",)
        and not first.roles
        and not first.roles_digest
        and not first.reserve_read["roles"]
    )
    assert first.date and first.issued_digest and first.kind == "confirmatory"
    assert issue(**kw, look=forbidden) == first and len(read(ledger)) == 1
    prefix = ledger.read_bytes()
    kw.update(pre_look_digest="next", typing_plan_sha256="new", code_hash="other")
    carried = issue(**kw, look=forbidden)
    assert carried.flags["cell"].status == "carried" and carried.flags["cell"].source == first.id
    assert not carried.components_read and not carried.reserve_read["flags"]
    kw.update(pre_look_digest="third", digest="new", reserve=("a",))
    with pytest.raises(ValueError):
        issue(**kw, look=forbidden)
    kw.update(reserve=("b",))
    seen = []
    second = issue(**kw, look=lambda keys: seen.extend(keys) or {"cell": "bad"})
    assert seen == ["b"] and second.reserve_read["flags"] == ("b",)
    assert issue(**kw, look=forbidden) == second
    kw.update(pre_look_digest="last", digest="last")
    assert issue(**kw, look=forbidden).flags["cell"].status == "untested"
    assert len(read(ledger)) == 4 and ledger.read_bytes().startswith(prefix)
    # Both the original test component and the reserve stay exposed across versions.
    for exposed in ("a", "b"):
        kw.update(data_version="other", components=(exposed,), reserve=("fresh",))
        with pytest.raises(ValueError, match="component already exposed"):
            issue(**kw, look=forbidden)
    assert len(read(ledger)) == 4


def test_failed_look(tmp_path: Path) -> None:
    path = tmp_path / "ledger"
    with pytest.raises(ZeroDivisionError):
        issue(
            path=path,
            data_version="v",
            code_hash="c",
            typing_plan_sha256="t",
            flags_plan_sha256="f",
            components=("a",),
            reserve=(),
            digest="rows",
            pre_look_digest="p",
            look=lambda keys: 1 / 0,
        )
    assert read(path)[0].components_read == ("a",)


def test_replay_without_labels(tmp_path: Path) -> None:
    import json

    from benchmarks.static.replay import run
    from benchmarks.static.rows import scoring_rows
    from benchmarks.static.schema import Inputs
    from tests.unit.test_static_bench_fixtures import ROOT

    data = json.loads((ROOT / "items/dev/curl.json").read_bytes())
    inputs = Inputs(id=data["id"], replay=data["replay"])
    path = tmp_path / "labels"
    path.write_text(json.dumps(data["labels"]))
    path.unlink()
    rows = scoring_rows(run(inputs.replay, "typed"), inputs, "typed").rows
    assert rows and rows_digest(rows) == rows_digest(reversed(rows))


def test_flag_section_breaks_carry(tmp_path: Path) -> None:
    kw = dict(
        path=tmp_path / "ledger",
        data_version="v",
        code_hash="c",
        typing_plan_sha256="typing",
        flags_plan_sha256="flags",
        components=("a",),
        reserve=("b",),
        digest="rows",
        pre_look_digest="artifact",
    )
    first = issue(**kw, look=lambda keys: {"cell": "ok"})
    kw.update(pre_look_digest="next", flags_plan_sha256="different")
    assert issue(**kw, look=lambda keys: {"cell": "bad"}).reserve_read["flags"] == ("b",)
    kw.update(pre_look_digest="third", flags_plan_sha256="flags")
    assert issue(**kw, look=lambda keys: pytest.fail("unexpected")).flags["cell"].source == first.id


def test_retry_key_only_counts_read_components(tmp_path: Path) -> None:
    kw = dict(
        path=tmp_path / "ledger",
        data_version="v",
        code_hash="c",
        typing_plan_sha256="typing",
        flags_plan_sha256="flags",
        components=("a",),
        reserve=("b",),
        digest="rows",
        pre_look_digest="artifact",
    )
    first = issue(**kw, look=lambda keys: {"cell": "ok"})
    kw.update(reserve=("unused",))
    assert issue(**kw, look=lambda keys: pytest.fail("unexpected")) == first
    assert len(read(kw["path"])) == 1


def test_oversized_outcome_records_failed_exposure(tmp_path: Path) -> None:
    path = tmp_path / "ledger"
    with pytest.raises(ValueError, match="exceeds"):
        issue(
            path=path,
            data_version="v",
            code_hash="c",
            typing_plan_sha256="t",
            flags_plan_sha256="f",
            components=("a",),
            reserve=(),
            digest="rows",
            pre_look_digest="artifact",
            look=lambda keys: {"cell": "x" * (1 << 20)},
        )
    (entry,) = read(path)
    assert entry.components_read == ("a",) and entry.error and not entry.issued_digest
