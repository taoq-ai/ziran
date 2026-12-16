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
    kw.update(data_version="other")
    with pytest.raises(ValueError):
        issue(**kw, look=forbidden)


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
