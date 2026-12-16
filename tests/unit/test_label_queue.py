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
