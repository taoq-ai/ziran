import json
import shutil

import pytest

from benchmarks.static import check_lock, issue
from benchmarks.static.ledger import read
from benchmarks.static.linkage import sha
from tests.unit.test_role_fit import freeze, panel, plan

pytestmark = pytest.mark.unit


def release(root, monkeypatch):
    public = root / "tag"
    public.mkdir()
    monkeypatch.setattr(check_lock, "ROOT", public)
    data = root / "private"
    data.mkdir()
    freeze(data, {"cal_roles": [panel()], "test": [panel("test")], "reserve": [panel("more")]})
    (data / "calibration_plan.json").write_text(json.dumps({"typing": plan()}))
    for file in ("manifest.json", "calibration_plan.json"):
        shutil.copy(data / file, public / file)
    return data, root / "out" / "artifact.json"


def test_reissue(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    lock = check_lock.ROOT / "calibration.lock"
    args = ["--release", "--artifact", str(path)]
    assert not lock.exists()
    issue.issue(data, path)
    assert check_lock.main(args) == 0
    digest = sha(path.read_bytes())
    assert "record" not in json.loads(path.read_bytes())
    assert path.with_suffix(".record.json").exists()
    (data / "panels/test/test.json").unlink()
    issue.issue(data, path)
    ledger = path.parent / "ledger.jsonl"
    assert len(read(ledger)) == 1
    monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "b" * 64)
    assert check_lock.main(args) == 1
    issue.issue(data, path)
    assert check_lock.main(args) == 0
    assert digest in json.loads(lock.read_bytes())["withdrawn"]
    first, second = read(ledger)
    assert second.roles["report"].source == first.id
    for i, status in enumerate(("looked", "untested")):
        monkeypatch.setattr(check_lock, "code_hash", lambda kinds, i=i: str(i) * 64)
        monkeypatch.setattr(issue, "roles_digest", lambda panels, i=i: str(i))
        issue.issue(data, path)
        assert read(ledger)[-1].roles["report"].status == status
        assert json.loads(path.read_bytes())["role_typing"]
        (data / "panels/reserve/more.json").unlink(missing_ok=True)


@pytest.mark.parametrize(
    "filename",
    [
        "manifest.json",
        "calibration_plan.json",
        "panels/cal_roles/p.json",
        "panel_inputs/test/test.json",
    ],
)
def test_mismatch_refused(tmp_path, monkeypatch, filename):
    data, path = release(tmp_path, monkeypatch)
    (data / filename).write_text("{}")
    with pytest.raises(ValueError):
        issue.issue(data, path)
    assert not path.exists()
    assert not (check_lock.ROOT / "calibration.lock").exists()


def test_changed_input_before_carry(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    (data / "panels/test/test.json").unlink()
    bare = data / "panel_inputs/test/test.json"
    changed = json.loads(bare.read_bytes())
    changed["bindings"][0]["record"]["description"] = "read a different record"
    bare.write_text(json.dumps(changed))
    monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "b" * 64)
    with pytest.raises(ValueError):
        issue.issue(data, path)
    assert len(read(path.parent / "ledger.jsonl")) == 1


def test_role_look_leaves_system_labels_closed(tmp_path, monkeypatch):
    from benchmarks.static.splits import digest

    data, path = release(tmp_path, monkeypatch)
    system = data / "items/test/system.json"
    system.parent.mkdir(parents=True)
    system.write_text("{}")
    linkage = data / "linkage.json"
    graph = json.loads(linkage.read_bytes())
    graph["item_hashes"] = {"test": {"items/test/system.json": sha(system.read_bytes())}}
    linkage.write_text(json.dumps(graph))
    file = data / "manifest.json"
    manifest = json.loads(file.read_bytes())
    manifest["digests"]["test"] = digest(data, "test")
    manifest["counts"]["test"] += 1
    manifest["linkage_sha256"] = sha(linkage.read_bytes())
    file.write_text(json.dumps(manifest))
    shutil.copy(file, check_lock.ROOT / file.name)
    system.unlink()
    issue.issue(data, path)
    assert read(path.parent / "ledger.jsonl")[0].roles["report"].status == "looked"
