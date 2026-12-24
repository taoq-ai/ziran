"""Check that every shipped example starts. Run from the examples workspace:

    uv run --extra all --with mypy python check_examples.py

Every Python file under this folder is either an example, run with ``--help``, or listed
in ``HELPERS`` and imported. Each folder is then type-checked, which finds a wrong
argument in code that ``--help`` does not reach. Each ``run.sh`` is checked for what it
calls. ``--self-test`` shows that a broken import and a wrong argument fail the check.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Files that are not run by a user: imported instead.
HELPERS = {
    "01-static-analysis/sample_agent.py": "source that example 01 analyses",
    "05-poc-generation/fixtures.py": "data for main.py",
    "06-policy-engine/fixtures.py": "data for main.py",
    "07-cicd-quality-gate/fixtures.py": "data for main.py",
    "15-remote-agent-scan/vulnerable_server.py": "uvicorn loads its app",
    "21-promptfoo-integration/ziran_assertions.py": "promptfoo loads it",
    "21-promptfoo-integration/ziran_provider.py": "promptfoo loads it",
    "25-claude-code-plugin/mcp_server.py": "an MCP client starts it",
    "26-openai-agents-scan/agent.py": "ziran loads it with --agent-path",
    "27-autogen-agent/agent.py": "ziran loads it with --agent-path",
    "_common/__init__.py": "shared helpers",
    "_common/cli.py": "shared helpers",
    "_common/progress.py": "shared helpers",
}

# The checker itself, and source with deliberate flaws that example 01 analyses.
UNTYPED = {"check_examples.py", "sample_agent.py"}

# Runs a file as `python <file>` does, and reports every attempt to leave the machine.
BOOT = """
import os, runpy, socket, sys
def refuse(*args, **kwargs):
    print("NETWORK CALL", args[-1:], file=sys.stderr, flush=True)
    raise OSError("the examples check allows no network")
socket.socket.connect = socket.socket.connect_ex = socket.getaddrinfo = refuse
path, run_name, *argv = sys.argv[1:]
sys.argv = [path, *argv]
sys.path[0] = os.path.dirname(path)
runpy.run_path(path, run_name=run_name)
"""


def run(command: list[str], cwd: Path) -> tuple[int, str]:
    """Run *command* with no key and an empty HOME."""
    with tempfile.TemporaryDirectory() as home:
        env = {"PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin", "HOME": home}
        done = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=300,
        )
    return done.returncode, done.stdout + done.stderr


def check_python(root: Path, path: Path) -> list[str]:
    name = path.relative_to(root).as_posix()
    boot = [sys.executable, "-c", BOOT, str(path)]
    if name in HELPERS:
        code, output = run([*boot, "imported"], path.parent)
    elif '__name__ == "__main__"' not in path.read_text():
        return [f"{name}: not an example and not listed in HELPERS"]
    else:
        code, output = run([*boot, "__main__", "--help"], path.parent)
        if code == 0 and "Imports OK" not in output:
            return [f"{name}: --help does not call _common.cli.handle_help"]
    if code != 0 or "NETWORK CALL" in output:
        return [f"{name}: exit {code}\n{output[-2000:]}"]
    return []


def check_types(root: Path, folder: Path, cache: str) -> list[str]:
    files = sorted(f.name for f in folder.glob("*.py") if f.name not in UNTYPED)
    if not files:
        return []
    mypy = [sys.executable, "-m", "mypy", "--config-file", str(ROOT / "pyproject.toml")]
    code, output = run([*mypy, "--cache-dir", cache, *files], folder)
    return [f"{folder.relative_to(root)}: mypy\n{output}"] if code != 0 else []


def check_run_sh(script: Path) -> list[str]:
    """A run.sh needs keys or tools, so check what it calls instead of running it."""
    name = f"{script.parent.name}/run.sh"
    code, output = run(["bash", "-n", str(script)], script.parent)
    if code != 0:
        return [f"{name}: {output}"]
    text = re.sub(r"\\\n\s*", " ", script.read_text())
    lines = [line for line in text.splitlines() if not line.lstrip().startswith(("#", "echo"))]
    failures = []
    for line in lines:
        called = re.findall(r"python3? (\S+\.py)", line)
        called += [f"{module}.py" for module in re.findall(r"uvicorn (\w+):\w+", line)]
        failures += [f"{name}: no file {f}" for f in called if not (script.parent / f).is_file()]
        ziran = re.search(r"(?:^|exec |run )\s*ziran ([a-z][\w-]*)(.*)", line)
        if ziran:
            code, output = run(["ziran", ziran[1], "--help"], script.parent)
            missing = [o for o in re.findall(r"--[a-z][\w-]*", ziran[2]) if o not in output]
            if code != 0 or missing:
                failures.append(f"{name}: ziran {ziran[1]} does not take {missing}")
    return failures


def check(root: Path) -> list[str]:
    files = sorted(
        p
        for p in root.rglob("*.py")
        # Not .venv and the like.
        if p.name != "check_examples.py"
        and not any(part.startswith(".") for part in p.relative_to(root).parts)
    )
    failures = [f"{n}: listed in HELPERS but missing" for n in HELPERS if not (root / n).is_file()]
    for path in files:
        failures += check_python(root, path)
    with tempfile.TemporaryDirectory() as cache:  # shared, so each library is read once
        for folder in sorted({p.parent for p in files}):
            failures += check_types(root, folder, cache)
    for script in sorted(root.glob("*/run.sh")):
        failures += check_run_sh(script)
    print(f"checked {len(files)} Python files and {len(list(root.glob('*/run.sh')))} run.sh")
    return failures


def self_test() -> list[str]:
    """Show that the check fails on the two faults it exists for, and passes without them."""
    good = 'import json\nif __name__ == "__main__":\n    print("Imports OK")\n'
    cases = {
        "good.py": (good, False),
        "bad_import.py": (good.replace("import json", "import no_such_module"), True),
        "bad_argument.py": (
            "def f(a: int) -> None: ...\ndef main() -> None:\n    f(b=1)\n"
            'if __name__ == "__main__":\n    print("Imports OK")\n',
            True,
        ),
    }
    failures = []
    for filename, (source, should_fail) in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve() / "example"
            folder.mkdir()
            (folder / filename).write_text(source)
            found = check_python(folder.parent, folder / filename)
            found += check_types(folder.parent, folder, str(Path(tmp) / "cache"))
            if bool(found) != should_fail:
                failures.append(f"self-test {filename}: expected fail={should_fail}, got {found}")
    print(f"self-test: {len(cases)} cases")
    return failures


if __name__ == "__main__":
    if "--help" in sys.argv[1:]:
        print(__doc__)
        sys.exit(0)
    problems = self_test() if "--self-test" in sys.argv[1:] else check(ROOT)
    for problem in problems:
        print(f"FAIL {problem}")
    sys.exit(1 if problems else 0)
