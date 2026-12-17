import json
import shutil
from pathlib import Path

import pytest

from benchmarks.static import check_lock, issue
from benchmarks.static.ledger import read
from benchmarks.static.linkage import sha
from tests.unit.test_role_fit import freeze, panel, plan

pytestmark = pytest.mark.unit


def release(root: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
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
    assert [e.roles["report"].status for e in read(ledger)] == ["looked", "carried"]
    monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "b" * 64)
    assert check_lock.main(args) == 1
    issue.issue(data, path)
    assert check_lock.main(args) == 0
    assert digest in json.loads(lock.read_bytes())["withdrawn"]
    first, repeated, second = read(ledger)
    assert second.roles["report"].source == repeated.roles["report"].source == first.id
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


def set_seed(data, seed):
    for root in (data, check_lock.ROOT):
        file = root / "calibration_plan.json"
        raw = json.loads(file.read_bytes())
        raw["typing"]["seed"] = seed
        file.write_text(json.dumps(raw))


def test_changed_output_must_reconcile_prior_exposure(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    set_seed(data, 200)
    fresh = tmp_path / "other" / path.name
    original = issue.validated

    def guard(root, split, seed):
        assert split == "cal_roles", "test labels opened before reconciliation"
        return original(root, split, seed)

    monkeypatch.setattr(issue, "validated", guard)
    with pytest.raises(ValueError, match="ledger"):
        issue.issue(data, fresh)
    assert not fresh.exists()


def test_failed_reserve_stays_spent(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    set_seed(data, 200)
    (data / "panels/test/test.json").unlink()
    (data / "panels/reserve/more.json").unlink()
    with pytest.raises(ValueError, match="manifest mismatch"):
        issue.issue(data, path)
    ledger = path.parent / "ledger.jsonl"
    failed = read(ledger)[-1]
    assert failed.error and failed.reserve_read["roles"] and not failed.issued_digest
    set_seed(data, 201)
    artifact = issue.issue(data, path)
    last = read(ledger)[-1]
    assert artifact.role_typing and last.roles["report"].status == "untested"
    assert not last.components_read and not last.reserve_read["roles"]
    assert last.issued_digest == sha(path.read_bytes()) and not last.error
    result = check_lock.main(["--release", "--artifact", str(path)])
    assert result == 0


def test_new_typing_plan_spends_reserve(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    set_seed(data, 200)
    issue.issue(data, path)
    entry = read(path.parent / "ledger.jsonl")[-1]
    assert entry.roles["report"].status == "looked" and entry.reserve_read["roles"]


def test_frozen_records_must_match_labelled_records(tmp_path, monkeypatch):
    from benchmarks.static.splits import digest

    data, path = release(tmp_path, monkeypatch)
    label = data / "panels/test/test.json"
    changed = json.loads(label.read_bytes())
    changed["bindings"][0]["record"]["description"] = "read a different record"
    label.write_text(json.dumps(changed))
    file = data / "manifest.json"
    manifest = json.loads(file.read_bytes())
    manifest["digests"]["test"] = digest(data, "test")
    file.write_text(json.dumps(manifest))
    shutil.copy(file, check_lock.ROOT / file.name)
    with pytest.raises(ValueError, match="Panel inputs differ from frozen records"):
        issue.issue(data, path)
    assert not path.exists()


def test_provider_type_required_before_private_look(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    freeze(
        data,
        {
            "cal_roles": [panel()],
            "test": [panel("test", provider_type=None)],
            "reserve": [panel("more")],
        },
    )
    shutil.copy(data / "manifest.json", check_lock.ROOT / "manifest.json")
    with pytest.raises(ValueError, match="provider type"):
        issue.issue(data, path)
    assert not (path.parent / "ledger.jsonl").exists()


@pytest.mark.parametrize(
    "kind,bands",
    [
        ("providers", {}),
        ("providers", {"test": [1, 100]}),
        ("providers", {"test": [0, 70], "reserve": [65, 100]}),
        ("providers", {"test": [0, 101]}),
        ("providers", {"cal_flags": [0, 100]}),
        ("systems", {"cal_roles": [0, 100]}),
    ],
)
def test_bad_bands_are_usage_errors(tmp_path, monkeypatch, kind, bands):
    import sys

    data, path = release(tmp_path, monkeypatch)
    file = data / "manifest.json"
    manifest = json.loads(file.read_bytes())
    manifest["bands"][kind] = bands
    file.write_text(json.dumps(manifest))
    shutil.copy(file, check_lock.ROOT / file.name)
    monkeypatch.setattr(sys, "argv", ["issue", "--data", str(data), "--out", str(path)])
    code = issue.main()
    assert code == 2
    assert not (path.parent / "ledger.jsonl").exists()


def test_stale_nonempty_ledger_refused_before_reserve(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    ledger = path.parent / "ledger.jsonl"
    old = ledger.read_bytes()
    set_seed(data, 200)
    issue.issue(data, path)
    ledger.write_bytes(old)
    set_seed(data, 201)
    monkeypatch.setattr(issue, "validated", lambda *_: pytest.fail("reopened labels"))
    with pytest.raises(ValueError, match="Reconcile"):
        issue.issue(data, path)
    assert ledger.read_bytes() == old


@pytest.mark.parametrize("ending", [b"\n", b""])
def test_ledger_can_grow_past_one_mib(tmp_path, monkeypatch, ending):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    ledger = path.parent / "ledger.jsonl"
    original = ledger.read_bytes().rstrip().ljust((1 << 20) - len(ending), b" ") + ending
    ledger.write_bytes(original)
    set_seed(data, 200)
    issue.issue(data, path)
    assert ledger.stat().st_size > 1 << 20
    assert ledger.read_bytes().startswith(original)
    first, second = read(ledger)
    assert first.components_read and second.reserve_read["roles"]
    for folder in ("test", "reserve"):
        shutil.rmtree(data / "panels" / folder)
    issue.issue(data, path)
    code = check_lock.main(["--release", "--artifact", str(path)])
    assert code == 0
    set_seed(data, 201)
    issue.issue(data, path)
    assert read(ledger)[-1].roles["report"].status == "untested"


def test_fresh_nonce_without_another_look(tmp_path, monkeypatch):
    from ziran.application.calibration.artifact import block, load_artifact

    data, path = release(tmp_path, monkeypatch)
    lock = check_lock.ROOT / "calibration.lock"
    args = ["--release", "--artifact", str(path)]
    first = issue.issue(data, path)
    old = sha(path.read_bytes())
    checked = check_lock.main(args)
    assert checked == 0
    monkeypatch.setattr(issue, "validated", lambda *_: pytest.fail("reopened labels"))
    second = issue.issue(data, path)
    current = sha(path.read_bytes())
    assert current != old
    assert first.nonce != second.nonce
    assert first.model_dump(exclude={"nonce"}) == second.model_dump(exclude={"nonce"})
    checked = check_lock.main(args)
    assert checked == 0
    public = json.loads(lock.read_bytes())
    assert public["artifact_digest"] == current and old in public["withdrawn"]
    projection = block(load_artifact(path), "static_definition", False)
    assert projection.artifact_digest == "sha256:" + current
    for text in (lock.read_text(), projection.model_dump_json()):
        assert "nonce" not in text and first.nonce not in text and second.nonce not in text
    original, carried = read(path.parent / "ledger.jsonl")
    assert carried.roles["report"].source == original.id
    assert not carried.components_read and not carried.reserve_read["roles"]
    assert carried.issued_digest == current


def test_identical_retry_of_failed_look_does_not_spend_reserve(tmp_path, monkeypatch):
    data, path = release(tmp_path, monkeypatch)
    (data / "panels/test/test.json").unlink()
    with pytest.raises(ValueError, match="manifest mismatch"):
        issue.issue(data, path)
    monkeypatch.setattr(issue, "validated", lambda *_: pytest.fail("spent reserve on retry"))
    with pytest.raises(ValueError, match="previous look failed"):
        issue.issue(data, path)
    assert len(read(path.parent / "ledger.jsonl")) == 1


@pytest.mark.parametrize("failure", ["lock", "verification", "rename"])
def test_failed_reissue_preserves_verified_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    lock = check_lock.ROOT / "calibration.lock"
    record = path.with_suffix(".record.json")
    args = ["--release", "--artifact", str(path)]
    result = check_lock.main(args)
    assert result == 0
    before = {p: p.read_bytes() for p in (path, lock, record)}
    ledger = path.parent / "ledger.jsonl"
    history = ledger.read_bytes()

    with monkeypatch.context() as patch:
        if failure == "lock":
            # A previous interrupted write left the exclusive lock temp file behind.
            blocked = lock.with_suffix(".lock.tmp")
            blocked.touch()
        elif failure == "verification":
            check = check_lock.main

            def fail_release(argv: list[str]) -> int:
                return 1 if "--release" in argv else check(argv)

            patch.setattr(check_lock, "main", fail_release)
        else:
            replace = Path.replace

            def fail_rename(source: Path, target: Path) -> Path:
                if target == path:
                    assert lock.read_bytes() != before[lock]
                    raise OSError("injected artifact rename failure")
                return replace(source, target)

            patch.setattr(Path, "replace", fail_rename)

        with pytest.raises((ValueError, OSError)):
            issue.issue(data, path)
        if failure == "lock":
            blocked.unlink()

    for file, original in before.items():
        assert file.read_bytes() == original
    result = check_lock.main(args)
    assert result == 0
    assert ledger.read_bytes().startswith(history) and len(read(ledger)) == 2

    issue.issue(data, path)
    for file, original in before.items():
        assert file.read_bytes() != original
    result = check_lock.main(args)
    assert result == 0


def test_flag_release(tmp_path, monkeypatch):
    from benchmarks.static import learn_then_test as ltt
    from tests.unit.test_learn_then_test import freeze_systems

    data, path = release(tmp_path, monkeypatch)
    freeze_systems(data, monkeypatch)
    args = ["--release", "--artifact", str(path)]
    artifact = issue.issue(data, path)
    assert check_lock.main(args) == 0
    [cell] = artifact.flags.cells
    assert cell.status == "withdrawn"
    history = path.parent / "ledger.jsonl"
    [first] = read(history)
    assert first.flags[ltt.key(cell)].status == "looked" and first.issued_digest == sha(
        path.read_bytes()
    )
    assert first.pre_look_digest != first.issued_digest
    assert json.loads(path.with_suffix(".record.json").read_bytes())["flags"]["fit"]
    for folder in ("items", "panels"):
        shutil.rmtree(data / folder / "test")
    monkeypatch.setattr(check_lock, "code_hash", lambda kinds: "c" * 64)
    assert issue.issue(data, path).flags == artifact.flags
    assert read(history)[-1].flags[ltt.key(cell)].status == "carried"
    shutil.rmtree(data / "panels/reserve")
    monkeypatch.setattr(ltt, "test_digest", lambda *_: "changed")
    assert issue.issue(data, path).flags.cells[0].confirmation == "pending"
    assert read(history)[-1].reserve_read["flags"]
    shutil.rmtree(data / "items/reserve")
    monkeypatch.setattr(ltt, "test_digest", lambda *_: "again")
    assert issue.issue(data, path).flags.cells[0].confirmation == "untested"
    assert check_lock.main(args) == 0
