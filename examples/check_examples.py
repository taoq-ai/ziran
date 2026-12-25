"""Check that every shipped example starts. Run from the examples workspace:

    uv sync --extra all --extra claude-agent-sdk --group check
    uv run python check_examples.py

Every Python file under this folder is either an example, run with ``--help``, or listed
in ``HELPERS`` and imported. Each folder is then type-checked, which finds a wrong
argument in code that ``--help`` does not reach. Each shell script is checked for what it
calls. ``--self-test`` shows that each of these checks fails on the fault it exists for.
"""

from __future__ import annotations

import os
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
    "32-any-framework/agent.py": "ziran loads it with --agent-path",
    "34-strands-agent/agent.py": "ziran loads it with --agent-path",
    "35-claude-agent-sdk-scan/agent.py": "ziran loads it with --agent-path",
    "37-google-adk-agent/agent.py": "ziran loads it with --agent-path",
    "_common/__init__.py": "shared helpers",
    "_common/cli.py": "shared helpers",
    "_common/progress.py": "shared helpers",
}

# Source with deliberate flaws that example 01 analyses.
UNTYPED = {"sample_agent.py"}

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


def check_script(script: Path) -> list[str]:
    """A script needs keys or tools, so check what it calls instead of running it."""
    name = f"{script.parent.name}/{script.name}"
    code, output = run(["bash", "-n", str(script)], script.parent)
    if code != 0:
        return [f"{name}: {output}"]
    text = re.sub(r"\\\n\s*", " ", script.read_text())
    lines = [line for line in text.splitlines() if not line.lstrip().startswith(("#", "echo"))]
    failures = []
    for line in lines:
        # The file checks below read paths from the script's own folder.
        if re.match(r"\s*cd ", line) and line.strip() != 'cd "$(dirname "$0")"':
            failures.append(f"{name}: changes to another folder: {line.strip()}")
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
        # Not .venv, node_modules and the like.
        if p.name != "check_examples.py"
        and not any(part.startswith((".", "node_modules")) for part in p.relative_to(root).parts)
    )
    failures = [f"{n}: listed in HELPERS but missing" for n in HELPERS if not (root / n).is_file()]
    for path in files:
        failures += check_python(root, path)
    with tempfile.TemporaryDirectory() as cache:  # shared, so each library is read once
        for folder in sorted({p.parent for p in files}):
            failures += check_types(root, folder, cache)
    scripts = sorted(root.glob("*/*.sh"))
    for script in scripts:
        failures += check_script(script)
    print(f"checked {len(files)} Python files and {len(scripts)} shell scripts")
    return failures


def self_test() -> list[str]:
    """Show which check finds each fault, and that a sound example passes both."""
    os.environ["CHECK_SELF_TEST"] = "inherited"  # must not reach an example
    main = 'if __name__ == "__main__":\n    print("Imports OK")\n'
    cases = {  # file: (source, found by running it, found by mypy)
        "good.py": ("import json\n" + main, False, False),
        "bad_import.py": ("import no_such_module\n" + main, True, True),
        "bad_argument.py": (
            "def f(a: int) -> None: ...\ndef g() -> None:\n    f(b=1)\n" + main,
            False,
            True,
        ),
        "dies_at_start.py": ('X = int("x")\n' + main, True, False),
        # The error is swallowed, so only the report of the call can fail this one.
        "calls_out.py": (
            "import socket\ntry:\n    socket.getaddrinfo('localhost', 80)\n"
            "except OSError:\n    pass\n" + main,
            True,
            False,
        ),
        "inherits.py": (
            "import os\nassert 'CHECK_SELF_TEST' not in os.environ\n" + main,
            False,
            False,
        ),
    }
    failures = []
    cache = tempfile.TemporaryDirectory()  # shared by the cases
    for filename, (source, by_run, by_types) in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve() / "example"
            folder.mkdir()
            (folder / filename).write_text(source)
            ran = check_python(folder.parent, folder / filename)
            typed = check_types(folder.parent, folder, cache.name)
        found = " and ".join(n for n, out in (("run", ran), ("mypy", typed)) if out) or "nothing"
        print(f"self-test {filename}: found by {found}")
        if (bool(ran), bool(typed)) != (by_run, by_types):
            failures.append(f"self-test {filename}: not as expected\n{ran}{typed}")
    cache.cleanup()
    return failures


if __name__ == "__main__":
    if "--help" in sys.argv[1:]:
        print(__doc__)
        sys.exit(0)
    problems = self_test() if "--self-test" in sys.argv[1:] else check(ROOT)
    for problem in problems:
        print(f"FAIL {problem}")
    sys.exit(1 if problems else 0)
