import json
from typing import get_args
from unittest.mock import patch

import pytest

from tests.unit.test_calibration_entities import example, flags
from ziran.application.calibration.artifact import block, load_artifact
from ziran.domain.entities.calibration import FlagStatus

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("status", get_args(FlagStatus))
def test_public_fields_only(tmp_path, status):
    part = flags()
    part["ladders"]["evidenced"][0]["min_confidence"] = 0.987654321
    cell = part["cells"][0]
    if status != "certified":
        cell.update(status=status, level=None, confirmation=None)
    raw = example() | {"flags": part}
    raw["role_typing"]["roles"]["egress"]["threshold"] = 0.87654321
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(raw))
    record = path.with_suffix(".record.json")
    record.mkdir()
    with patch("ziran.application.calibration.artifact.code_hash", return_value=raw["code_hash"]):
        info = block(load_artifact(path), "static_definition", False)
    assert info.flags.tiers["evidenced"].status == status
    text = info.model_dump_json()
    for secret in (
        '"threshold":',
        "ladders",
        "seed",
        "nonce",
        ".987654321",
        ".87654321",
        "precision",
        "interval",
    ):
        assert secret not in text
    assert info.flags.tiers["possible"].model_dump() == {"status": "unsupported_population"}


def test_sparse_release_never_logs_replay_or_opens_system_labels(
    tmp_path, monkeypatch, capsys, caplog
):
    import logging
    import shutil
    import sys

    from benchmarks.static import issue, ledger
    from benchmarks.static import learn_then_test as ltt
    from tests.unit.test_issue import release
    from tests.unit.test_learn_then_test import freeze_systems
    from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis
    from ziran.domain.entities.calibration import CalibrationArtifact

    data, path = release(tmp_path, monkeypatch)
    freeze_systems(data, monkeypatch)
    shutil.rmtree(data / "items/test")

    def empty(*args):
        print("PRIVATE_REPLAY")
        logging.warning("PRIVATE_REPLAY")
        return [("a", ChainAnalysis([], [], []))]

    monkeypatch.setattr(ltt, "run", empty)
    monkeypatch.setattr(sys, "argv", ["issue", "--data", str(data), "--out", str(path)])
    assert issue.main() == 0
    [cell] = CalibrationArtifact.model_validate_json(path.read_bytes()).flags.cells
    assert cell.status == "insufficient_support" and cell.level is None
    assert not ledger.read(path.parent / "ledger.jsonl")[0].flags
    captured = capsys.readouterr()
    assert "PRIVATE_REPLAY" not in captured.out + captured.err + caplog.text
