import hashlib
import json
import shutil

import pytest

from tests.unit.test_calibration_entities import example
from ziran.application.calibration import family
from ziran.application.calibration.artifact import block, code_hash, load_artifact

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "data", [None, b"!", b" " * (1024**2) + b"{}", b'{"record":{}}', b'{"extra":1}']
)
def test_refuse(tmp_path, data):
    path = tmp_path / "artifact"
    if data:
        path.write_bytes(data)
    with pytest.raises(ValueError):
        load_artifact(path, None)
    path.write_text(json.dumps(example()))
    with pytest.raises(ValueError):
        load_artifact(path, tmp_path)


@pytest.mark.parametrize(
    "profile,kind,stale,status",
    [
        ("other", "static_definition", False, "unsupported_profile"),
        ("other", None, True, "unsupported_profile"),
        ("rules", None, False, "unsupported_population"),
        ("rules", "in_process", False, "unsupported_population"),
        ("rules", "static_definition", True, "stale_calibration"),
        ("rules", "static_definition", False, "applied"),
    ],
)
def test_projection(tmp_path, profile, kind, stale, status):
    raw = example()
    part = raw["role_typing"]
    part["scorer"]["profile"] = profile
    part["roles"]["egress"]["threshold"] = 0.123456
    if not stale:
        raw["code_hash"] = code_hash(part["families"])
    path = tmp_path / "file"
    path.write_text(json.dumps(raw))
    result = block(load_artifact(path, None), kind, True)
    assert result.role_typing.status == status
    assert result.artifact_digest == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    assert (
        ".123456" not in result.model_dump_json() and '"threshold":' not in result.model_dump_json()
    )


def test_every_covered_file(tmp_path, monkeypatch):
    from benchmarks.static import check_lock, issue
    from tests.unit.test_issue import release

    data, artifact = release(tmp_path, monkeypatch)
    issue.issue(data, artifact)
    args = ["--artifact", str(artifact)]
    shutil.copytree("ziran", tmp_path / "ziran", ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(family, "ROOT", tmp_path)
    kinds = ["static_definition"]
    expected = code_hash(kinds)
    assert len(expected) == 64
    for name in ("doc.md", "test.py"):
        (tmp_path / name).write_text("outside")
    assert code_hash(kinds) == expected and check_lock.main(["--release", *args]) == 0
    for name in family.hashed_paths(kinds):
        path = tmp_path / name
        data = path.read_bytes()
        path.write_bytes(data + b" ")
        assert check_lock.main(["--release", *args]) == 1, name
        if path.name in {
            "claude_code_audit.py",
            "claude_code_plugin.py",
            "claude_mcp_config.py",
            "claude_code_guards.py",
            "guard_config.py",
        }:
            assert code_hash(kinds) != expected
            assert check_lock.main(args) == 0
        path.write_bytes(data)
    assert code_hash(kinds) == expected


def test_symlink_within_scan(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    path = tmp_path / "outside"
    path.write_text(json.dumps(example()))
    (root / "inside").symlink_to(path)
    with pytest.raises(ValueError):
        load_artifact(root / "inside", root)


def test_valid_json_one_byte_over_limit(tmp_path):
    path = tmp_path / "artifact"
    content = json.dumps(example()).encode().ljust(1 << 20, b" ")
    path.write_bytes(content)
    load_artifact(path)
    path.write_bytes(content + b" ")
    with pytest.raises(ValueError):
        load_artifact(path)


def test_outside_link_points_into_scan(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "art").write_text(json.dumps(example()))
    (tmp_path / "alias").symlink_to(root, target_is_directory=True)
    (tmp_path / "art").symlink_to(root / "art")
    for path in (tmp_path / "alias" / "art", tmp_path / "art"):
        with pytest.raises(ValueError):
            load_artifact(path, root)
