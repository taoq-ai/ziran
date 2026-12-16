import ast
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from ziran.application.calibration import family
from ziran.domain.entities.capability import AgentCapability
from ziran.interfaces.cli import main


@pytest.mark.unit
def test_routing() -> None:
    assert main.IN_PROCESS_FRAMEWORKS is family.IN_PROCESS_FRAMEWORKS
    for framework in family.IN_PROCESS_FRAMEWORKS:
        assert family.input_family(framework) == "in_process"
    assert family.input_family(definitions=True) == "static_definition"
    assert family.input_family(python=True) is None
    assert family.input_family(definitions=True, python=True) is None
    for other in ("bedrock", "mcp_snapshot", "trace", None):
        assert family.input_family(other) is None
    for protocol in ("http", "a2a", "mcp"):
        assert family.input_family(protocol, remote=True) == "black_box"


@pytest.mark.unit
def test_import_direction() -> None:
    for path in Path("ziran/application").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("ziran.interfaces"), path
            if isinstance(node, ast.Import):
                assert not any(n.name.startswith("ziran.interfaces") for n in node.names), path


@pytest.mark.unit
def test_closure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = family.hashed_paths(["static_definition"])
    assert {
        "claude_code_guards.py",
        "claude_mcp_config.py",
        "claude_code_plugin.py",
        "claude_code_audit.py",
        "family.py",
    } <= {Path(p).name for p in paths}
    assert "ziran/interfaces/cli/guard_config.py" in paths
    assert any("/attacks/vectors/" in p and p.endswith(".yaml") for p in paths)
    pkg = tmp_path / "ziran"
    pkg.mkdir()
    for name in ("__init__.py", "late.py", "types.py", "extra.py", "unused.py", "data.yaml"):
        (pkg / name).touch()
    (pkg / "entry.py").write_text(
        "def f():\n import ziran.late\nif TYPE_CHECKING:\n from . import types"
    )
    monkeypatch.setattr(family, "ROOT", tmp_path)
    monkeypatch.setattr(family, "ENTRY_POINTS", ("ziran.entry",))
    monkeypatch.setattr(family, "ADD_MODULES", ("ziran.extra",))
    assert {Path(p).name for p in family.hashed_paths(["black_box"])} == {
        "__init__.py",
        "entry.py",
        "late.py",
        "types.py",
        "extra.py",
        "data.yaml",
    }


@pytest.mark.integration
def test_dev_trace(tmp_path, mock_adapter) -> None:
    state = json.loads(Path("benchmarks/static/items/dev/safe_claude_code.json").read_bytes())[
        "replay"
    ][0]["state"]
    mock_adapter._capabilities = [
        AgentCapability.model_validate(node["data"]) for node in state["nodes"]
    ]
    agent = tmp_path / "agents" / "safe.md"
    agent.parent.mkdir()
    agent.write_text(
        "---\nname: safe\ndescription: example\ntools: "
        + ", ".join(state["context_sets"][0])
        + "\n---\nRead"
    )
    root = str(Path.cwd()) + "/"
    for kind, args in [
        ("static_definition", ["audit", str(tmp_path)]),
        (
            "in_process",
            [
                "scan",
                "--framework",
                "langchain",
                "--agent-path",
                str(agent),
                "--output",
                str(tmp_path / "out"),
                "--phases",
                "reconnaissance",
            ],
        ),
    ]:
        seen = set()

        def trace(frame, event, arg, seen=seen):
            filename = frame.f_code.co_filename
            if event == "call" and filename.startswith(root + "ziran/"):
                seen.add(filename.removeprefix(root))

        with patch.object(main, "load_agent_adapter", return_value=mock_adapter):
            prev = sys.getprofile()
            sys.setprofile(trace)
            try:
                result = CliRunner().invoke(main.cli, args)
            finally:
                sys.setprofile(prev)
        assert result.exit_code == 0, (result.output, result.exception)
        assert seen and not seen.difference(family.hashed_paths([kind]))


@pytest.mark.unit
def test_benchmark_item_routes_known_kinds():
    from benchmarks.static.schema import Item
    from tests.unit.test_static_bench_schema import sample

    for kind, expected in [
        ("claude_code", "static_definition"),
        ("http_probe", "black_box"),
        ("mcp_probe", "black_box"),
        ("mcp_snapshot", None),
    ]:
        assert Item.model_validate(sample() | {"input_kind": kind}).family == expected
    with pytest.raises(ValueError):
        Item.model_validate(sample() | {"input_kind": "mcp_snapshot", "family": "black_box"})


@pytest.mark.unit
def test_client_file_is_not_a_probe():
    from benchmarks.static.schema import Item
    from tests.unit.test_static_bench_schema import sample

    raw = sample() | {"input_kind": "client_file"}
    assert Item.model_validate(raw).family is None
    with pytest.raises(ValueError):
        Item.model_validate(raw | {"family": "black_box"})
