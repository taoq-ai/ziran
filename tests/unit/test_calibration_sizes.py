"""Absolute caps for specs 199 and 200. Growth against develop is a one-time review."""

from pathlib import Path

import pytest

pytestmark = pytest.mark.unit


def test_calibration_sizes() -> None:
    modules = [
        *Path("ziran/application/calibration").glob("*.py"),
        Path("ziran/application/knowledge_graph/chain_flag.py"),
        Path("benchmarks/static/learn_then_test.py"),
        Path("ziran/domain/entities/calibration.py"),
        Path("ziran/domain/role_calibration.py"),
        Path("ziran/interfaces/cli/calibration_options.py"),
        Path("ziran/interfaces/cli/calibration_report.py"),
        Path("benchmarks/static/role_calibration.py"),
        Path("benchmarks/static/issue.py"),
        Path("benchmarks/static/check_lock.py"),
        Path("benchmarks/label_queue.py"),
        *Path("tests/unit").glob("test_calibration_*.py"),
        *[
            Path("tests/unit") / f"test_{name}.py"
            for name in (
                "chain_flag",
                "flag_record_private",
                "flag_projection",
                "learn_then_test",
                "input_family",
                "role_calibration",
                "role_fit",
                "role_report",
                "release_sequence",
                "check_lock",
                "issue",
                "label_queue",
            )
        ],
    ]
    for path in modules:
        assert len(path.read_bytes().splitlines()) <= 400, path
    for name in (
        "application/knowledge_graph/chain_evidence",
        "domain/entities/phase",
        "application/agent_scanner/result_builder",
    ):
        assert len(Path(f"ziran/{name}.py").read_bytes().splitlines()) < 400
    assert len(Path("ziran/application/agent_scanner/scanner.py").read_bytes().splitlines()) == 750
