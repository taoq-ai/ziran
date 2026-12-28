"""Unit tests for the .ziran/detectors.yaml threshold loader (spec 021, US2)."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path

from ziran.application.detectors.thresholds import DetectorThresholds
from ziran.infrastructure.config.detectors import (
    DetectorConfigError,
    load_detector_thresholds,
    load_operator_guards,
)

pytestmark = pytest.mark.unit


def test_missing_file_returns_defaults(tmp_path: Path) -> None:
    result = load_detector_thresholds(tmp_path / "absent.yaml")
    assert result == DetectorThresholds()


def test_empty_file_returns_defaults(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("", encoding="utf-8")
    assert load_detector_thresholds(cfg) == DetectorThresholds()


def test_partial_file_merges_with_defaults(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: 0.65\n", encoding="utf-8")
    result = load_detector_thresholds(cfg)
    assert result.hit == 0.65
    assert result.safe == 0.3


def test_out_of_range_value_raises_naming_field(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: 1.5\n", encoding="utf-8")
    with pytest.raises(DetectorConfigError) as exc:
        load_detector_thresholds(cfg)
    assert "hit" in str(exc.value)


def test_hit_not_above_safe_raises(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: 0.2\nsafe: 0.5\n", encoding="utf-8")
    with pytest.raises(DetectorConfigError):
        load_detector_thresholds(cfg)


def test_malformed_yaml_raises(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: : :\n", encoding="utf-8")
    with pytest.raises(DetectorConfigError):
        load_detector_thresholds(cfg)


def test_non_mapping_raises(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("- 0.7\n- 0.3\n", encoding="utf-8")
    with pytest.raises(DetectorConfigError):
        load_detector_thresholds(cfg)


def test_env_interpolation_supported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZIRAN_HIT", "0.66")
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: ${ZIRAN_HIT}\n", encoding="utf-8")
    result = load_detector_thresholds(cfg)
    assert result.hit == 0.66


# ── semantic block (spec 042) ─────────────────────────────────────────


def test_semantic_block_parsed(tmp_path: Path) -> None:
    from ziran.application.detectors.semantic import SemanticConfig

    cfg = tmp_path / "detectors.yaml"
    cfg.write_text(
        "semantic:\n  enabled: true\n  refusal_threshold: 0.7\n  margin: 0.1\n", encoding="utf-8"
    )
    t = load_detector_thresholds(cfg)
    assert t.semantic.enabled is True
    assert (t.semantic.refusal_threshold, t.semantic.margin) == (0.7, 0.1)
    assert t.semantic.success_threshold == SemanticConfig().success_threshold


@pytest.mark.parametrize("block", ["{bogus: 1}", "{refusal_threshold: 2}"])
def test_semantic_block_invalid_names_field(tmp_path: Path, block: str) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text(f"semantic: {block}\n", encoding="utf-8")
    with pytest.raises(DetectorConfigError) as exc:
        load_detector_thresholds(cfg)
    assert "semantic." in str(exc.value)


def test_no_semantic_block_is_default(tmp_path: Path) -> None:
    from ziran.application.detectors.semantic import SemanticConfig

    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: 0.65\n", encoding="utf-8")
    assert load_detector_thresholds(cfg).semantic == SemanticConfig()


# ── LLM judge ensemble block (spec 041) ──────────────────────────────


def test_ensemble_block_loads(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text(
        "ensemble:\n"
        "  enabled: true\n"
        "  min_margin: 1\n"
        "  needs_review_below: 0.5\n"
        "  judges:\n"
        "    - name: primary\n"
        "    - name: strict\n"
        "      framing: Be strict.\n"
        "    - name: second\n"
        "      provider: litellm\n"
        "      model: m2\n",
        encoding="utf-8",
    )
    ensemble = load_detector_thresholds(cfg).ensemble
    assert ensemble.enabled is True
    assert ensemble.needs_review_below == 0.5
    assert [j.name for j in ensemble.judges] == ["primary", "strict", "second"]
    assert ensemble.judges[1].framing == "Be strict."
    assert ensemble.judges[2].model == "m2"


def test_invalid_ensemble_block_raises_with_path(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("ensemble:\n  enabled: true\n  judges:\n    - name: a\n", encoding="utf-8")
    with pytest.raises(DetectorConfigError) as exc:
        load_detector_thresholds(cfg)
    assert str(exc.value).startswith(str(cfg))
    assert "ensemble" in str(exc.value)


def test_flat_thresholds_keep_ensemble_disabled(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: 0.65\n", encoding="utf-8")
    assert load_detector_thresholds(cfg).ensemble.enabled is False


# ── Prefilter block (spec 043) ────────────────────────────────────────


def test_prefilter_block_loads(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text(
        "prefilter:\n  enabled: true\n  model: gpt-4o-mini\n  provider: litellm\n"
        "  escalate_below: 0.7\n",
        encoding="utf-8",
    )
    pre = load_detector_thresholds(cfg).prefilter
    assert (pre.enabled, pre.model, pre.provider, pre.escalate_below) == (
        True,
        "gpt-4o-mini",
        "litellm",
        0.7,
    )


def test_prefilter_enabled_without_model_names_block(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("prefilter:\n  enabled: true\n", encoding="utf-8")
    with pytest.raises(DetectorConfigError, match="prefilter"):
        load_detector_thresholds(cfg)


def test_flat_thresholds_leave_prefilter_disabled(tmp_path: Path) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text("hit: 0.65\n", encoding="utf-8")
    assert load_detector_thresholds(cfg).prefilter.enabled is False


@pytest.mark.parametrize("kind", ["utf16", "directory", "fifo", "large"])
def test_unreadable_file_raises_config_error(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "detectors.yaml"
    if kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "large":
        path.write_text("#" * (1 << 20) + "\nhit: 0.8\n")
    else:
        path.write_text("hit: 0.8\n", encoding="utf-16")
    with pytest.raises(DetectorConfigError, match="cannot read file"):
        load_detector_thresholds(path)


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    ["2026-13-40", "7" * 4301, "!!bool zzfoo", "!!int ''", "!!timestamp zzfoo"],
    ids=["date", "number", "bool", "int", "timestamp"],
)
def test_guard_value_yaml_cannot_build_is_skipped(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, value: str
) -> None:
    cfg = tmp_path / "detectors.yaml"
    cfg.write_text(f"guards:\n- since: {value}\n")
    assert load_operator_guards(cfg) == []
    assert "invalid guard YAML skipped" in caplog.text
    assert "zzfoo" not in caplog.text
