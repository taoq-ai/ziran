import json

import pytest

from benchmarks.static import check_lock, issue
from tests.unit.test_issue import release

pytestmark = pytest.mark.unit


def test_missing(tmp_path, monkeypatch):
    _, path = release(tmp_path, monkeypatch)
    assert check_lock.main([]) == 0
    with pytest.raises(SystemExit) as exc:
        check_lock.main(["--release"])
    assert exc.value.code == 2
    args = ["--release", "--artifact", str(path)]
    assert check_lock.main(args) == 1
    (check_lock.ROOT / "calibration_plan.json").write_text("{}")
    assert check_lock.main(args) == 0


@pytest.mark.parametrize(
    "change", ["plan", "table", "manifest", "profile", "code", "flags", "swapped"]
)
def test_verification(tmp_path, monkeypatch, capsys, change):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    lock = check_lock.ROOT / "calibration.lock"
    before = lock.read_bytes()
    if change == "code":
        monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "different")
    elif change == "manifest":
        (check_lock.ROOT / "manifest.json").write_bytes(
            (data / "manifest.json").read_bytes() + b" "
        )
    elif change == "swapped":
        path.write_bytes(path.read_bytes() + b" ")
    else:
        file = check_lock.ROOT / "calibration_plan.json"
        raw = json.loads(file.read_bytes())
        if change == "flags":
            raw["flags"] = {"cells": ["new"]}
        else:
            raw["typing"][change] = {
                "table": {"source": {"schema": 0.8}},
                "profile": "another",
                "plan": 123,
            }[change]
        file.write_text(json.dumps(raw))
    args = ["--artifact", str(path)]
    assert check_lock.main(args) == int(change == "swapped")
    if change != "swapped":
        assert "reissue" in capsys.readouterr().err
        assert check_lock.main([]) == 0
    assert check_lock.main(["--release", *args]) == 1
    assert lock.read_bytes() == before


def test_pr_lock_disagreement_warns_even_with_original_file(tmp_path, monkeypatch, capsys):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    lock = check_lock.ROOT / "calibration.lock"
    raw = json.loads(lock.read_bytes())
    raw["profile"] = "retired"
    lock.write_text(json.dumps(raw))
    args = ["--artifact", str(path)]
    assert check_lock.main(args) == 0
    assert "reissue" in capsys.readouterr().err
    assert check_lock.main(["--release", *args]) == 1


def test_write_cannot_reinstate_withdrawn_digest(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    old = path.read_bytes()
    with monkeypatch.context() as change:
        change.setattr(check_lock, "code_hash", lambda kinds: "b" * 64)
        issue.issue(data, path)
    lock = check_lock.ROOT / "calibration.lock"
    before = lock.read_bytes()
    path.write_bytes(old)
    result = check_lock.main(["--write", "--artifact", str(path)])
    assert result == 1
    assert lock.read_bytes() == before
