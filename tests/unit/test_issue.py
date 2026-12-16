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
