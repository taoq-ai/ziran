"""The four file inputs fail as usage errors, before any write or private look."""

import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from benchmarks.static import check_lock, issue
from tests.unit.test_issue import release
from ziran.interfaces.cli import main

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("kind", ["artifact", "lock", "manifest", "ledger"])
@pytest.mark.parametrize(
    "bad",
    [
        "malformed",
        "shape",
        "oversize",
        "duplicate",
        "directory",
        "fifo",
        "nested",
        "symlink",
        "NaN",
        "Infinity",
        "-Infinity",
        "unreadable",
    ],
)
def test_usage_error(tmp_path, monkeypatch, kind, bad):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    lock = check_lock.ROOT / "calibration.lock"
    ledger = path.parent / "ledger.jsonl"
    file = {
        "artifact": path,
        "lock": lock,
        "manifest": check_lock.ROOT / "manifest.json",
        "ledger": ledger,
    }[kind]
    content = file.read_bytes()
    if bad == "malformed":
        file.write_bytes(b"{")
    elif bad == "nested":
        file.write_bytes(b"[" * 400_000)
    elif bad == "symlink":
        target = file.with_suffix(".valid")
        file.rename(target)
        file.symlink_to(target)
    elif bad == "unreadable":
        original_open = os.open

        def denied(name, *args, **kwargs):
            if name == file:
                raise PermissionError
            return original_open(name, *args, **kwargs)

        monkeypatch.setattr(os, "open", denied)
    elif bad in ("NaN", "Infinity", "-Infinity"):
        if kind == "ledger":
            obj = json.loads(content)
            obj["roles"]["report"]["outcome"] = float(bad)
            file.write_text(json.dumps(obj) + "\n")
        else:
            file.write_text(bad)
    elif bad == "shape":
        file.write_bytes(b"[]")
    elif bad == "oversize":
        file.write_bytes(content.rstrip().ljust((1 << 20) + 1, b" "))
    elif bad == "duplicate":
        key = b'"data_version":"static-dev",'
        assert key in content
        file.write_bytes(content.replace(key, key + key, 1))
    else:
        file.unlink()
        if bad == "fifo":
            if not hasattr(os, "mkfifo"):
                pytest.skip("FIFO unavailable")
            os.mkfifo(file)
        else:
            file.mkdir()
        original = Path.open

        def regular_only(self, *args, **kwargs):
            assert self != file, "non-regular input opened"
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", regular_only)
    unchanged = {p: p.read_bytes() for p in (lock, ledger, path) if p.is_file()}
    if kind == "artifact":
        agent = tmp_path / "agent.py"
        agent.write_text("pass\n")
        with patch.object(main, "load_agent_adapter") as loader:
            result = CliRunner().invoke(
                main.cli,
                [
                    "scan",
                    "--framework",
                    "langchain",
                    "--agent-path",
                    str(agent),
                    "--calibration",
                    str(path),
                ],
            )
            assert result.exit_code == 2, result.output
            loader.assert_not_called()
    elif kind == "ledger":
        monkeypatch.setattr(sys, "argv", ["issue", "--data", str(data), "--out", str(path)])
        code = issue.main()
        assert code == 2
        assert not ledger.with_name("ledger.jsonl.lock").exists()
    else:
        code = check_lock.main([])
        assert code == 2
    if kind != "ledger":
        code = check_lock.main(["--release", "--artifact", str(path)])
        assert code == 2
    assert all(p.read_bytes() == before for p, before in unchanged.items())


def test_nested_duplicate_in_valid_artifact(tmp_path):
    from tests.unit.test_calibration_entities import example
    from ziran.application.calibration.artifact import load_artifact

    file = tmp_path / "art"
    file.write_text(
        json.dumps(example()).replace('"alpha": 0.05', '"alpha": 0.05, "alpha": 0.05', 1)
    )
    with pytest.raises(ValueError):
        load_artifact(file)


@pytest.mark.parametrize("private", [True, False])
@pytest.mark.parametrize("bad", ["deep", "oversize", "symlink", "duplicate"])
def test_plan_usage_error(tmp_path, monkeypatch, private, bad):
    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)
    file = (data if private else check_lock.ROOT) / "calibration_plan.json"
    if bad == "deep":
        file.write_bytes(b"[" * 400_000)
    elif bad == "oversize":
        file.write_bytes(file.read_bytes().ljust((1 << 20) + 1, b" "))
    elif bad == "symlink":
        file.rename(file.with_suffix(".valid"))
        file.symlink_to(file.with_suffix(".valid"))
    else:
        file.write_bytes(b'{"typing":null,' + file.read_bytes()[1:])
    if not private:
        code = check_lock.main([])
        assert code == 2
    monkeypatch.setattr(sys, "argv", ["issue", "--data", str(data), "--out", str(path)])
    code = issue.main()
    assert code == 2


def test_private_label_stays_out_of_issuance_errors(tmp_path, monkeypatch, capsys):
    from benchmarks.static.splits import digest

    data, path = release(tmp_path, monkeypatch)
    panel = data / "panels/cal_roles/p.json"
    raw = json.loads(panel.read_bytes())
    raw["bindings"][0]["label"]["roles"]["source"] = "PLANTED_PRIVATE_LABEL"
    panel.write_text(json.dumps(raw))
    manifest = data / "manifest.json"
    value = json.loads(manifest.read_bytes())
    value["digests"]["cal_roles"] = digest(data, "cal_roles")
    for root in (data, check_lock.ROOT):
        (root / manifest.name).write_text(json.dumps(value))
    monkeypatch.setattr(sys, "argv", ["issue", "--data", str(data), "--out", str(path)])
    code = issue.main()
    err = capsys.readouterr().err
    assert code == 1 and "PLANTED_PRIVATE_LABEL" not in err
    assert err.strip() == "--data (ValidationError)"


@pytest.mark.parametrize("kind", ["check", "audit"])
def test_private_value_stays_out_of_artifact_errors(tmp_path, monkeypatch, capsys, kind):
    from ziran.interfaces.cli import calibration_options

    data, path = release(tmp_path, monkeypatch)
    issue.issue(data, path)

    def invalid(*args):
        raise ValueError("PLANTED_PRIVATE_LABEL")

    if kind == "check":
        monkeypatch.setattr(check_lock, "load_artifact", invalid)
        code = check_lock.main(["--release", "--artifact", str(path)])
        err = capsys.readouterr().err
        assert code == 1
        field = "--artifact"
    else:
        agent = tmp_path / "agent.py"
        agent.write_text("pass\n")
        monkeypatch.setattr(calibration_options, "load_artifact", invalid)
        result = CliRunner().invoke(main.cli, ["audit", str(agent), "--calibration", str(path)])
        err = result.stderr
        assert result.exit_code == 2
        field = "--calibration"
    assert "PLANTED_PRIVATE_LABEL" not in err
    assert field in err and "ValueError" in err


def test_successful_issuance_is_silent(tmp_path, monkeypatch, capsys):
    data, path = release(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["issue", "--data", str(data), "--out", str(path)])
    code = issue.main()
    assert code == 0
    assert capsys.readouterr() == ("", "")
