import pytest

from benchmarks.static.ledger import issue, roles_digest, rows_digest
from tests.unit.test_role_fit import panel

pytestmark = pytest.mark.unit


def test_label_free_digest():
    p = panel(tools=("neutral",), votes=("yes",))
    b = p.bindings[0].model_copy(update={"label": None})
    bare = p.model_copy(update={"bindings": (b,)})
    changed = b.model_copy(
        update={"record": b.record.model_copy(update={"description": "read notes"})}
    )
    other = bare.model_copy(update={"bindings": (changed,)})
    digest = roles_digest([bare])
    assert digest != roles_digest([other])
    row = dict(item="x", source="a", sink="b", policy="p", mode="typed", tier="possible")
    assert rows_digest([row]) != rows_digest([{**row, "tier": "evidenced"}])
    assert roles_digest([bare]) == digest
    assert rows_digest([]) == rows_digest([])
    with pytest.raises(ValueError):
        roles_digest([panel()])


@pytest.mark.parametrize("flags", [True, False])
@pytest.mark.parametrize("roles", [True, False])
def test_independent_looks(tmp_path, flags, roles):
    seen = []

    def look(keys):
        seen.extend(keys)
        return {"cell": 1}

    def read_roles(keys):
        seen.extend(keys)
        return {"source": 1}

    kw = dict(
        path=tmp_path / "ledger",
        data_version="v",
        code_hash="code",
        typing_plan_sha256="typing",
        flags_plan_sha256="flags",
        components=("a",),
        reserve=("b",),
        digest="rows",
        pre_look_digest="artifact",
        look=look,
        role_components=tuple(f"r{i}" for i in range(150)),
        role_reserve=("fresh",),
        role_digest="roles",
        role_look=read_roles,
    )
    first = issue(**kw)
    assert len(seen) == 151
    seen.clear()
    assert issue(**kw) == first and not seen
    kw.update(
        pre_look_digest="next",
        code_hash="next",
        digest="changed" if flags else "rows",
        role_digest="changed" if roles else "roles",
    )
    second = issue(**kw)
    assert set(seen) == ({"fresh"} if roles else set()) | ({"b"} if flags else set())
    assert second.flags["cell"].status == ("looked" if flags else "carried")
    assert second.roles["source"].status == ("looked" if roles else "carried")
    if roles:
        assert second.reserve_read["roles"] == ("fresh",)
        seen.clear()
        kw.update(pre_look_digest="more", role_digest="new")
        assert issue(**kw).roles["source"].status == "untested" and not seen
    else:
        assert second.roles["source"].source == first.id
        kw.update(pre_look_digest="more", flags_plan_sha256="different")
        assert issue(**kw).roles["source"].source == first.id


def test_unfrozen_role_look_is_refused(tmp_path):
    path = tmp_path / "ledger"
    with pytest.raises(ValueError, match="freeze"):
        issue(
            path=path,
            data_version="v",
            code_hash="c",
            typing_plan_sha256="typing",
            flags_plan_sha256="",
            components=(),
            reserve=(),
            digest="",
            pre_look_digest="",
            look=lambda keys: {},
            role_components=("p",),
            role_digest="roles",
            role_look=lambda keys: pytest.fail("unfrozen look"),
        )
    assert not path.exists()
