from pathlib import Path

import pytest

pytestmark = pytest.mark.unit


def test_absolute_caps() -> None:
    tests = Path(__file__).parent
    files = [
        *Path("benchmarks/static").rglob("*"),
        Path("benchmarks/intervals.py"),
        *tests.glob("test_static_bench_*.py"),
        tests / "test_bench_intervals.py",
    ]
    for path in files:
        if path.is_file() and "__pycache__" not in path.parts:
            assert len(path.read_bytes().splitlines()) <= 400, path
    assert len(Path("ziran/application/agent_scanner/scanner.py").read_bytes().splitlines()) <= 750
