import json
from pathlib import Path

import pytest

from benchmarks.static.linkage import Origin
from benchmarks.static.splits import build_manifest, digest, draw, verify
from tests.unit.test_static_bench_schema import sample

pytestmark = pytest.mark.unit


def test_bands() -> None:
    origins = {str(i): Origin(owner="o") for i in range(4)}
    origins.update(
        p=Origin(provider=True),
        q=Origin(provider=True),
        s=Origin(providers=("p",)),
        d=Origin(kind="fixture"),
        c=Origin(kind="constructed", parents=("d",)),
        z=Origin(kind="quota"),
        late=Origin(kind="post_freeze", parents=("s",)),
        private=Origin(kind="quota", parents=("0",)),
    )
    result = draw(origins, 198)
    assert result.splits["s"] == result.splits["p"] == result.splits["late"] == "dev"
    assert result.hubs == ("p",)
    assert result.splits["q"] in ("cal_roles", "test", "reserve") and result.panels == ("q",)
    assert result.splits["c"] == result.splits["d"] == "dev"
    assert result.splits["z"] == "challenge" and result.quarantined == ("private",)
    assert len({result.splits[str(i)] for i in range(4)}) == 1
    assert len(set(result.items) & set("0123")) == 3 and result.exclusions


@pytest.mark.parametrize("folder", ["items", "panels"])
def test_byte(tmp_path: Path, folder: str) -> None:
    root = tmp_path
    folder_path = root / folder / "dev"
    folder_path.mkdir(parents=True)
    file = folder_path / "x.json"
    file.write_text(json.dumps(sample()))
    (root / "linkage.json").write_text('{"canary":"x","components":{"x":"c"}}')
    manifest = build_manifest(root)
    (root / "manifest.json").write_text(manifest.model_dump_json())
    verify(root, "dev")
    file.write_bytes(file.read_bytes() + b" ")
    assert digest(root, "dev") != manifest.digests["dev"]
    with pytest.raises(ValueError):
        verify(root, "dev")


def test_misdeclared_components(tmp_path: Path) -> None:
    from benchmarks.static.splits import load

    root = tmp_path
    graph = dict(
        canary="x",
        frame={"a": {"owner": "shared"}, "b": {"owner": "shared"}},
        components={"a": "x", "b": "y"},
        splits={"a": "dev", "b": "challenge"},
    )
    (root / "linkage.json").write_text(json.dumps(graph))
    (root / "manifest.json").write_text(build_manifest(root).model_dump_json())
    with pytest.raises(ValueError):
        load(root, "dev")


def test_frozen_bands_and_panel_draw() -> None:
    from benchmarks.static.splits import panel_bindings

    frame = {"system": Origin(), "provider": Origin(provider=True)}
    bands = {"systems": {"cal_flags": (0, 100)}, "providers": {"cal_roles": (0, 100)}}
    assert draw(frame, 198, bands=bands).splits == {"system": "cal_flags", "provider": "cal_roles"}
    choices = panel_bindings("provider", list("abcdef"), 198)
    assert len(set(choices)) == 3 and choices == panel_bindings("provider", list("fedcba"), 198)
    with pytest.raises(ValueError):
        panel_bindings("provider", ["a", "b"], 198)


def test_reject_mismatched_frozen_links(tmp_path: Path) -> None:
    from benchmarks.static.linkage import components
    from benchmarks.static.splits import load

    frame = {"x": Origin(kind="fixture", owner="wrong")}
    graph = dict(
        canary="x",
        frame={"x": frame["x"].model_dump()},
        components=components(frame),
        splits={"x": "dev"},
    )
    (tmp_path / "linkage.json").write_text(json.dumps(graph))
    folder = tmp_path / "items/dev"
    folder.mkdir(parents=True)
    (folder / "item.json").write_text(json.dumps(sample()))
    (tmp_path / "manifest.json").write_text(build_manifest(tmp_path).model_dump_json())
    with pytest.raises(ValueError):
        load(tmp_path, "dev")


def test_linkage_bytes_are_frozen(tmp_path: Path) -> None:
    linkage = tmp_path / "linkage.json"
    linkage.write_bytes(b'{"canary":"x","components":{"x":"c"}}')
    manifest = build_manifest(tmp_path)
    (tmp_path / "manifest.json").write_text(manifest.model_dump_json())
    verify(tmp_path, "dev")

    linkage.write_bytes(linkage.read_bytes() + b" ")
    with pytest.raises(ValueError, match="manifest mismatch"):
        verify(tmp_path, "dev")
