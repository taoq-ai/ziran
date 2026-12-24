"""Unit tests for DriftFinding fingerprint + alertable mapping."""

from __future__ import annotations

import pytest

from ziran.application.registry_watch.watcher_service import _left_out_alert
from ziran.domain.entities.alerting import drift_fingerprint
from ziran.domain.entities.registry import DriftFinding

pytestmark = pytest.mark.unit


def _finding(**kw: object) -> DriftFinding:
    base = {
        "server_name": "prod-mcp-server",
        "drift_type": "permission_changed",
        "severity": "high",
        "tool_name": "write_file",
        "field": "permissions",
        "previous_value": "[]",
        "current_value": "['fs:write']",
        "message": "Tool 'write_file' permissions changed on server 'prod-mcp-server'",
    }
    base.update(kw)
    return DriftFinding(**base)  # type: ignore[arg-type]


def test_fingerprint_matches_helper_and_ignores_value() -> None:
    f = _finding()
    assert f.fingerprint() == drift_fingerprint(
        "prod-mcp-server", "write_file", "permission_changed"
    )
    # Changing only the after-value must NOT change the fingerprint.
    assert f.fingerprint() == _finding(current_value="['fs:write','net']").fingerprint()


def test_fingerprint_changes_with_drift_kind() -> None:
    assert _finding().fingerprint() != _finding(drift_type="description_changed").fingerprint()


def test_to_alertable_maps_fields_and_inline_diff() -> None:
    a = _finding().to_alertable()
    assert a.kind == "registry_drift"
    assert a.severity == "high"
    assert a.fields["Server"] == "prod-mcp-server"
    assert a.fields["Tool"] == "write_file"
    # Before/after included inline (no remote snapshot URL available).
    assert a.fields["Previous"] == "[]"
    assert a.fields["Current"] == "['fs:write']"
    assert a.links == []
    assert a.fingerprint == _finding().fingerprint()


def test_only_the_typosquat_of_a_tool_has_another_fingerprint_than_before() -> None:
    """Another fingerprint files an existing issue again."""
    added = _finding(server_name="s", tool_name="t", drift_type="tool_added")
    assert added.fingerprint() == "5b135dc93d708fa8"
    server = _finding(server_name="s", tool_name=None, drift_type="typosquat")
    assert server.fingerprint() == "f2462aad7ff66b87"
    assert _left_out_alert("s", [added]).fingerprint == "91d7e55f14541c7a"
    assert _left_out_alert("s2", [added]).fingerprint != "91d7e55f14541c7a"

    tool = [
        _finding(server_name="near", tool_name="near", drift_type="typosquat", source=s)
        for s in ("s", "s2")
    ]
    assert len({f.fingerprint() for f in tool}) == 2
    assert tool[1].to_alertable().fields["Server"] == "s2"


def test_each_poisoning_of_a_tool_has_its_own_fingerprint() -> None:
    """GitHub files one issue for a fingerprint, so two texts must not share one."""
    base = {"drift_type": "tool_poisoning", "field": "title", "pattern": "a", "current_value": "x"}
    first = _finding(**base)
    others = [_finding(**{**base, key: "b"}) for key in ("field", "pattern", "current_value")]
    assert len({f.fingerprint() for f in (first, *others)}) == 4
    assert first.fingerprint() == _finding(**base, severity="low", message="m").fingerprint()
    assert "pattern" not in first.model_dump()
