"""Exercise Hatch's version selection with competing Git tags (runs `uv build`, which fetches
the build backend from the package index)."""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("uv") is None, reason="needs the uv binary")
def test_build_uses_release_tag_when_non_version_tag_is_closer(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    for name in (".gitignore", "pyproject.toml", "README.md", "LICENSE", "NOTICE"):
        shutil.copyfile(root / name, tmp_path / name)
    (tmp_path / "ziran").mkdir()
    (tmp_path / "ziran" / "__init__.py").touch()

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init")
    git("config", "user.name", "Packaging Test")
    git("config", "user.email", "packaging@example.invalid")
    git("add", ".")
    git("commit", "-m", "Release")
    git("tag", "v0.46.0")
    git("tag", "-a", "v0", "-m", "Floating action tag")
    git("commit", "--allow-empty", "-m", "Evaluated build")
    git("tag", "-a", "g13-release", "-m", "Evaluation tag")
    git("commit", "--allow-empty", "-m", "Development")

    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("SETUPTOOLS_SCM_PRETEND_VERSION")
    }
    env["PYTHONWARNINGS"] = "error::DeprecationWarning"
    build = subprocess.run(
        ["uv", "build", "--wheel", "--python", sys.executable, "--out-dir", str(tmp_path / "dist")],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    (wheel,) = (tmp_path / "dist").glob("*.whl")
    assert wheel.name.startswith("ziran-0.46.1.dev2+")
    with ZipFile(wheel) as archive:
        assert "ziran/_version.py" in archive.namelist()
