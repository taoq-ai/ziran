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
