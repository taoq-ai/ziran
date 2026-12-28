import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from tests.unit.test_cli_main import _minimal_campaign_result
from ziran.application.static_analysis.analyzer import AnalysisReport
from ziran.domain.entities.calibration import CalibrationArtifact
from ziran.domain.entities.phase import CampaignResult

pytestmark = pytest.mark.unit


def example():
    return json.loads(
        (
            Path(__file__).resolve().parents[2]
            / "specs/199-calibrated-role-typing/contracts/artifact.md"
        )
        .read_text()
        .split("```json")[1]
        .split("```")[0]
    )


def test_example():
    part = CalibrationArtifact.model_validate(example()).role_typing
    assert "uniform true holder" in part.population
    assert AnalysisReport().calibration is None
    assert (
        "calibration" not in CampaignResult.model_validate(_minimal_campaign_result()).model_dump()
    )


@pytest.mark.parametrize(
    "key,value",
    [
        ("extra", 1),
        ("threshold", None),
        ("threshold", 0),
        ("alpha", 0),
        ("delta", 1),
        ("alpha", float("nan")),
        ("delta", float("inf")),
        ("delta", 0.04),
        ("status", "insufficient_support"),
        ("table", -1),
        ("table", 1.01),
    ],
)
def test_invalid(key, value):
    raw = example()
    part = raw["role_typing"]
    if key == "table":
        part["scorer"]["table"]["egress"]["schema"] = value
    else:
        part["roles"]["egress"][key] = value
    with pytest.raises(ValidationError):
        CalibrationArtifact.model_validate(raw)


def test_valid_high_alpha():
    raw = example()
    raw["role_typing"]["roles"]["source"]["alpha"] = 0.95
    assert CalibrationArtifact.model_validate(raw).role_typing.roles["source"].alpha == 0.95


@pytest.mark.parametrize("nonce", [None, "", "0" * 63, "X" * 64, "a" * 65])
def test_private_nonce_required(nonce):
    raw = example()
    if nonce is None:
        raw.pop("nonce", None)
    else:
        raw["nonce"] = nonce
    with pytest.raises(ValidationError):
        CalibrationArtifact.model_validate(raw)


def flags():
    return dict(
        population="synthetic endpoints",
        plan_sha256="b" * 64,
        budget=0.1,
        seed=200,
        test_seed=201,
        ladders={
            "evidenced": [
                dict(max_demoted=0, min_confidence=0.8),
                dict(max_demoted=0, min_confidence=0.0),
            ]
        },
        cells=[
            dict(
                tier="evidenced",
                family="static_definition",
                alpha=0.1,
                delta=0.1,
                status="certified",
                level=1,
                confirmation="untested",
            )
        ],
    )


def test_flags():
    raw = example() | {"flags": flags()}
    assert CalibrationArtifact.model_validate(raw).flags.cells[0].level == 1
    assert "flags" not in CalibrationArtifact.model_validate(example()).model_dump()


@pytest.mark.parametrize(
    "bad",
    [
        {"test_seed": 200},
        {"budget": 0.09},
        {"duplicate": True},
        {"ladder": []},
        {"ladders": flags()["ladders"] | {"possible": []}},
        {"ladder": [0.9, 0.9]},
        {"ladder": [0.7, 0.8]},
        {"ladder": [1 - i / 10 for i in range(9)]},
        {"ladder": [float("nan")]},
        {"ladder": [1.1]},
        {"level": None},
        {"level": 3},
        {"level": 0},
        {"confirmation": None},
        {"status": "withdrawn", "level": None},
        {"status": "withdrawn", "confirmation": None},
        {"alpha": float("inf")},
        {"delta": 0},
    ],
)
def test_bad_flags(bad):
    part = flags()
    if "ladder" in bad:
        part["ladders"]["evidenced"] = [
            dict(max_demoted=0, min_confidence=c) for c in bad["ladder"]
        ]
    elif "duplicate" in bad:
        part["cells"][0]["delta"] = 0.05
        part["cells"] *= 2
    elif bad.keys() & part.keys():
        part.update(bad)
    else:
        part["cells"][0].update(bad)
    with pytest.raises(ValidationError):
        CalibrationArtifact.model_validate(example() | {"flags": part})


def test_confirmed_report_needs_targets():
    from ziran.domain.entities.calibration import FlagTierBlock

    with pytest.raises(ValidationError):
        FlagTierBlock(status="certified", level=1, confirmation="confirmed")
