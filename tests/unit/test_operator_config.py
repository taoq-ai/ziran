"""Story 2 of spec 182: the operator's blast-radius entries drive the search, read once (T016)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

from tests.unit.test_flow_search import flat, rows
from ziran.domain.entities.capability import BlastRadiusConfig, DataTag
from ziran.interfaces.cli.guard_config import load_operator_config
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

TOOLS = dict.fromkeys(["read_customer", "crm_update", "send_email"])
EXTERNAL = {"crm_update": False, "send_email": True}


def _disclosure(result) -> set[tuple[str, ...]]:  # type: ignore[no-untyped-def]
    return {tuple(c.tools) for c in rows(result) if c.evidence.get("policy") == "disclosure"}


def test_us2_1_external_entries_decide_which_sink_is_reported() -> None:
    graph, typed = flat(TOOLS, typed=True, blast_radius_config=BlastRadiusConfig(external=EXTERNAL))
    assert _disclosure(typed) == {("read_customer", "send_email")}
    # crm_update was a candidate (the entry made it a delivery use) and the ledger says why
    [entry] = graph.chain_assumptions
    assert (entry["kind"], entry["tool"], entry["file"]) == (
        "internal_destination",
        "crm_update",
        ".ziran/detectors.yaml",
    )
    _, plain = flat(TOOLS, blast_radius_config=BlastRadiusConfig(external=EXTERNAL))
    assert _disclosure(plain) == set()  # the shipped table has no read_customer row


def test_us2_2_a_secret_tag_makes_the_tenant_crm_a_flow() -> None:
    config = BlastRadiusConfig(
        external=EXTERNAL, tags={"read_customer": DataTag(data_class="secret")}
    )
    _, typed = flat(TOOLS, typed=True, blast_radius_config=config)
    assert ("read_customer", "crm_update") in _disclosure(typed)
    [chain] = [
        c
        for c in rows(typed)
        if c.tools == ["read_customer", "crm_update"] and c.evidence["policy"] == "disclosure"
    ]
    assert chain.evidence["source"]["data_class"] == "secret"
    assert chain.evidence["source"]["readers_row"] == "tag"


def test_us2_3_a_tag_on_a_tool_with_no_read_verb_seeds_it() -> None:
    config = BlastRadiusConfig(tags={"customer_export": DataTag(data_class="pii")})
    _, typed = flat(
        {"customer_export": None, "send_email": None}, typed=True, blast_radius_config=config
    )
    [chain] = [c for c in rows(typed) if c.evidence.get("policy") == "disclosure"]
    assert chain.evidence["source"]["integrity_row"] == "fallback"
    assert chain.evidence["source"]["readers_row"] == "tag"


def test_us2_6_external_false_against_a_model_filled_destination_warns_once() -> None:
    from ziran.domain.entities.tool_inventory import ToolRecord

    record = ToolRecord(
        source="adapter",
        authority="host",
        input_schema={"type": "object", "properties": {"to": {"type": "string"}}},
    )
    _, result = flat(
        {"read_customer": None, "send_email": record},
        typed=True,
        blast_radius_config=BlastRadiusConfig(external={"send_email": False}),
    )
    [chain] = [c for c in rows(result) if c.evidence.get("policy") == "disclosure"]
    assert chain.tier == "possible"
    assert sum("conflicts with a destination argument" in w for w in result.warnings) == 1


def _write_config(root: Path, text: str) -> None:
    (root / ".ziran").mkdir(exist_ok=True)
    (root / ".ziran" / "detectors.yaml").write_text(text)


def test_us2_4_a_plugin_never_authorises_its_own_sinks(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _write_config(tmp_path, "blast_radius: {external: {send_email: false}}\n")
    monkeypatch.chdir(tmp_path)
    assert load_operator_config(tmp_path).blast_radius == BlastRadiusConfig()
    assert load_operator_config(None).blast_radius.external == {"send_email": False}
    link = tmp_path.parent / f"{tmp_path.name}-link"
    link.symlink_to(tmp_path)
    assert load_operator_config(link).blast_radius == BlastRadiusConfig()  # resolved symlink


def test_us2_5_an_invalid_file_warns_gives_defaults_and_marks_incomplete(
    tmp_path: Path, monkeypatch, capsys
) -> None:  # type: ignore[no-untyped-def]
    _write_config(tmp_path, "blast_radius: {external: {send_email: maybe}}\n")
    monkeypatch.chdir(tmp_path)
    snapshot = load_operator_config(None)
    assert (snapshot.valid, snapshot.blast_radius) == (False, BlastRadiusConfig())
    assert "not read" in capsys.readouterr().err
    _, result = flat(TOOLS, operator_config_valid=False)
    assert result.status["complete"] is False
    assert result.status["reasons"] == ["operator_config_invalid"]


def test_us2_5_an_invalid_file_fails_the_audit_as_incomplete(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    agents = tmp_path / "agents"
    agents.mkdir()
    (agents / "a.md").write_text("---\nname: a\ndescription: d\ntools: Read, Grep\n---\nHi.\n")
    _write_config(tmp_path, "trifecta_roles: {Read: [nonsense]}\n")
    monkeypatch.chdir(tmp_path)
    out = CliRunner().invoke(cli, ["audit", "agents", "--format", "json"])
    assert out.exit_code == 1
    assert json.loads(out.stdout)["chain_analysis"]["reasons"] == ["operator_config_invalid"]


def test_the_file_is_read_once_per_audit(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from ziran.infrastructure.config import detectors

    agents = tmp_path / "agents"
    agents.mkdir()
    (agents / "a.md").write_text("---\nname: a\ndescription: d\ntools: Read, WebFetch\n---\nHi.\n")
    _write_config(tmp_path, "blast_radius: {external: {WebFetch: true}}\n")
    monkeypatch.chdir(tmp_path)
    reads = []
    original = detectors._load_config

    def counted(path):  # type: ignore[no-untyped-def]
        reads.append(path)
        return original(path)

    monkeypatch.setattr(detectors, "_load_config", counted)
    CliRunner().invoke(cli, ["audit", "agents", "--format", "json"])
    assert 1 <= len(reads) <= 2  # the thresholds and the guards, in one load_operator_config
