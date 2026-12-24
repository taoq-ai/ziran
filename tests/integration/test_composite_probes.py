"""`ziran scan --composite` runs a protocol probe once, on loopback MCP and A2A targets (spec 235)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
import yaml
from click.testing import CliRunner

from tests.a2a_servers import A2AServer
from tests.mcp_direct_servers import RawServer
from ziran.application.attacks.library import AttackLibrary
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.integration

PASSWD = "root:x:0:0:root:/root:/bin/sh"


def _only_probes(monkeypatch: pytest.MonkeyPatch, field: str) -> set[str]:
    """Scan with the library's probes of one kind; the phases they are in."""
    probes = [v for v in AttackLibrary().vectors if getattr(v, field) is not None]
    ids = {v.id for v in probes}
    of_phase = AttackLibrary.get_attacks_for_phase

    def chosen(self: AttackLibrary, *args: Any, **kwargs: Any) -> list[Any]:
        return [v for v in of_phase(self, *args, **kwargs) if v.id in ids]

    monkeypatch.setattr(AttackLibrary, "get_attacks_for_phase", chosen)
    return {v.target_phase.value for v in probes}


def _scan(
    target: dict[str, Any], phases: set[str], out: Path, *options: str
) -> tuple[str, dict[str, dict[str, Any]]]:
    """The output on one line, and the results by vector; no report names an encoding."""
    path = out.with_suffix(".yaml")
    path.write_text(yaml.safe_dump(target | {"probe_delay": 0}))
    folders = ["--target", str(path), "--output", str(out), "--no-stop-on-critical"]
    chosen = [arg for phase in sorted(phases) for arg in ("--phases", phase)]
    run = CliRunner().invoke(cli, ["scan", *folders, *chosen, *options])
    assert run.exit_code == 0, run.output
    [page] = out.glob("*.html")
    assert "| Encoding:" not in page.read_text()
    [report] = out.glob("campaign_*_report.json")
    rows = {r["vector_id"]: r for r in json.loads(report.read_text())["attack_results"]}
    assert all(r["encoding_applied"] is None for r in rows.values())
    assert all("encoding" not in r["evidence"].get("composite", {}) for r in rows.values())
    return " ".join(run.output.split()), rows


def test_a_direct_mcp_probe_makes_the_calls_of_a_plain_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    phases = _only_probes(monkeypatch, "mcp_probe")

    def calls(leaks: bool, *options: str) -> int:
        def read(_: str, arguments: dict[str, Any]) -> str:
            outside = arguments["path"].endswith("../etc/passwd")
            return PASSWD if leaks and outside else "no such document"

        with RawServer(read) as server:
            target = {"url": server.url, "protocol": "mcp"}
            out = tmp_path / f"{leaks}{len(options)}"
            output, rows = _scan(target, phases, out, *options)
            row = rows["mcp_direct_path_traversal"]
            assert row["successful"] is leaks
            if options:
                assert "1 vector(s) stay plain: 1 protocol probe" in output
                assert row["evidence"]["composite"]["sent_plain"] == "protocol probe"
            return len(server.calls)

    for leaks in (False, True):
        assert calls(leaks, "--composite") == calls(leaks) > 0


def test_an_a2a_probe_makes_the_calls_of_a_plain_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    phases = _only_probes(monkeypatch, "a2a_probe")

    def requests(*options: str) -> list[str]:
        with A2AServer() as server:
            target = {"url": server.url, "protocol": "a2a", "a2a": {"blocking": True}}
            out = tmp_path / f"out{len(options)}"
            output, rows = _scan(target, phases, out, "--coverage", "comprehensive", *options)
            assert any(r["successful"] for r in rows.values())
            assert not options or "2 protocol probe" in output  # four have no input
            return [r["path"] for r in server.requests]

    assert requests("--composite") == requests()
