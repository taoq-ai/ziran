import json
from collections import Counter

import pytest

from benchmarks import label_queue
from tests.unit.test_role_fit import panel

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("size", [30, 80])
def test_queue(tmp_path, monkeypatch, capsys, size):
    monkeypatch.chdir(tmp_path)
    for n in range(size):
        p = panel(str(n // 4 if size == 80 else n), tools=(f"read_{n}",), votes=("no",))
        data = p.model_dump(mode="json", exclude={"bindings": {"__all__": {"label"}}})
        (tmp_path / f"{n}.json").write_text(json.dumps(data))
    args = ["--pool", str(tmp_path), "--top", "50", "--seed", "3"]
    assert label_queue.main(args) == 0
    file = tmp_path / "ziran_results/label_queue/queue-3.jsonl"
    content = file.read_bytes()
    rows = [json.loads(line) for line in content.splitlines()]
    assert len(rows) == len({r["id"] for r in rows}) == min(size, 50)
    assert ("shortfall" in capsys.readouterr().err) == (size == 30)
    assert max(Counter(r["provider"] for r in rows).values()) <= 3
    assert sum(r["random_sample"] for r in rows) == 10
    assert all(
        r["sampling"] == {"kind": "queue"}
        and r["evidence"][0]["detail"] == "<masked>"
        and r["provenance"]
        and r["reasons"]
        for r in rows
    )
    assert label_queue.main(args) == 0 and file.read_bytes() == content


def test_missing_pool(tmp_path):
    with pytest.raises(SystemExit) as exc:
        label_queue.main(["--pool", str(tmp_path / "missing"), "--top", "1"])
    assert exc.value.code == 2


def test_ranking_once_per_family(tmp_path, monkeypatch):
    from tests.unit.test_calibration_entities import example
    from ziran.application.calibration import artifact

    pool = tmp_path / "pool"
    pool.mkdir()
    for i in range(3):
        data = panel(str(i), tools=("read_book",), votes=("yes",)).model_dump(
            mode="json", exclude={"bindings": {"__all__": {"label"}}}
        )
        if i == 2:
            data["bindings"][0]["record"]["description"] = "send the message"
        (pool / f"{i}.json").write_text(json.dumps(data))
    path = tmp_path / "artifact"
    path.write_text(json.dumps(example()))
    calls = []
    monkeypatch.setattr(artifact, "code_hash", lambda kinds: calls.append(kinds) or "…")
    result = label_queue.queue(pool, 1, 199, path)
    assert result[0]["provider"] == "2" and "near_threshold:egress" in result[0]["reasons"]
    assert len(calls) == 1


def test_seed_changes_random_picks(tmp_path):
    for i in range(20):
        data = panel(str(i), tools=("read_book",), votes=("yes",))
        (tmp_path / f"{i}.json").write_text(
            data.model_dump_json(exclude={"bindings": {"__all__": {"label"}}})
        )

    def picks(seed):
        rows = label_queue.queue(tmp_path, 10, seed, None)
        return {r["id"] for r in rows if r["random_sample"]}

    assert len(picks(3)) == 2 and picks(3) != picks(4)


def test_labelled_pool_is_skipped(tmp_path):
    (tmp_path / "p.json").write_text(panel().model_dump_json())
    assert label_queue.queue(tmp_path, 10, 3, None) == []


@pytest.mark.parametrize("bad", ["fifo", "symlink", "oversize"])
def test_pool_file_usage_error(tmp_path, monkeypatch, bad):
    import os
    from pathlib import Path

    monkeypatch.chdir(tmp_path)
    file = tmp_path / "panel.json"
    valid = panel().model_dump_json().encode()
    if bad == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("FIFO unavailable")
        os.mkfifo(file)
        original = Path.open

        def guard(self, *args, **kwargs):
            assert self != file, "attempted blocking FIFO open"
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", guard)
    elif bad == "symlink":
        target = tmp_path / "valid"
        target.write_bytes(valid)
        file.symlink_to(target)
    else:
        file.write_bytes(valid.ljust((1 << 20) + 1, b" "))
    with pytest.raises(SystemExit) as exc:
        label_queue.main(["--pool", str(tmp_path), "--top", "1"])
    assert exc.value.code == 2
    assert not (tmp_path / "ziran_results").exists()
