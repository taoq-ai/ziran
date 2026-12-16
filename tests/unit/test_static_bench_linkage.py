import pytest

from benchmarks.static.linkage import Origin, components, placement
from benchmarks.static.splits import draw

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("link", ["repository", "owner", "upstream", "providers", "fingerprints"])
def test_links(link: str) -> None:
    fields = {link: ("p",) if link in ("providers", "fingerprints") else "p"}
    a = Origin(**fields)
    frozen = components({"a": a, "b": a})
    assert frozen["a"] == frozen["b"] == components({"a": a, "b": a, "c": Origin()})["a"]


def test_common_and_parents() -> None:
    a = Origin(fingerprints=("common",))
    assert len(set(components({"a": a, "b": a}, ("common",)).values())) == 2
    assert (
        len(
            set(
                components({"a": Origin(), "b": Origin(), "c": Origin(parents=("a", "b"))}).values()
            )
        )
        == 1
    )
    assert (
        len(set(components({"a": Origin(repository="r"), "b": Origin(upstream="r")}).values())) == 1
    )


def test_addition() -> None:
    origins = {"a": Origin(owner="x"), "b": Origin(repository="y")}
    frozen = {"a": "dev", "b": "test"}
    assert placement(Origin(owner="x", repository="y"), origins, frozen) == "quarantine"
    assert frozen == {"a": "dev", "b": "test"}
    assert placement(Origin(owner="x"), origins, frozen) == "dev"
    assert placement(Origin(repository="y"), origins, frozen) == "quarantine"
    assert placement(Origin(), origins, frozen) is None
    before = draw(origins, 42)
    labels = {"a": "no", "agreement": 0}
    assert labels and draw(origins, 42) == before
