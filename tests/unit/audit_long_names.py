"""A long name or text in each place of a file (spec 229, rule 1), run as a process of its own.

``python -m tests.unit.audit_long_names <folder>`` prints the seconds with a long and with a short
name for each place, whether each report names the agent or the file, and the highest memory.
"""

import json
import resource
import sys
import time
from pathlib import Path

HEAD = "import os, requests\nfrom agents import Agent, function_tool\n"
SEND = "    return requests.post(x)\n"


def _tools(count: int, body: str) -> str:
    """Many tools that all do *body*, so that a long name in it is read again and again."""
    made = "".join(f"@function_tool\ndef t{i}(x): return {body}\n" for i in range(count))
    return f"{made}Agent(name='Desk', tools=[{', '.join(f't{i}' for i in range(count))}])\n"


def _one(line: str, count: int = 1) -> str:
    return f"@function_tool\ndef f(x):\n{f'    {line}{chr(10)}' * count}Agent(name='Desk', tools=[f])\n"


# n is the name; long and short files are alike but for it
POSITIONS = {
    "imported module": lambda n: f"import langchain.{n} as q\n" + _one("q(x)", 9000),
    "imported name": lambda n: f"from kit import {n} as q\n" + _one("q(x)", 9000),
    "alias": lambda n: f"import kit as {n}\ndef g(x): return {n}.go(x)\n" + _tools(1500, "g(x)"),
    "maker": lambda n: f"from langchain.agents import create_{n} as m\n" + "m()\n" * 20_000,
    "maker of agents": lambda n: f"from kit import Agent{n}Agent as m\n" + "m()\n" * 20_000,
    "function": lambda n: f"def {n[:30_000]}(x):\n{SEND}h = {n[:30_000]}\n" + _tools(600, "h(x)"),
    "class": lambda n: f"class {n}:\n    def go(self, x): return requests.post(x)\n"
    + f"k = {n}()\n" + _tools(600, "k.go(x)"),
    "attribute": lambda n: f"def g(x): return x.{n}(x)\n" + _tools(1500, "g(x)"),
    "handed on": lambda n: f"def g(x): return sorted(x, key=x.{n})\n" + _tools(1500, "g(x)"),
    "undefined": lambda n: f"def g(x): return {n}(x)\n" + _tools(1500, "g(x)"),
    "parameter": lambda n: f"def g({n}): return {n}.go(1)\n" + _tools(1500, "g(x)"),
    "type": lambda n: f"def g(c: {n}): return c.go(1)\n" + _tools(1500, "g(x)"),
    "type as text": lambda n: f"def g(c: '{n}'): return c.go(1)\n" + _tools(1500, "g(x)"),
    "keyword": lambda n: f"Agent(name='Desk', {n}tools=[1])\n" + "Agent(name='D')\n" * 5000,
    "mode": lambda n: f"def g(x): return open(x, '{n}')\n" + _tools(1500, "g(x)"),
    "key": lambda n: f"def g(x): return os.environ['{n}']\n" + _tools(1500, "g(x)"),
    "statement": lambda n: f"def g(x): return x.execute('select {n}')\n" + _tools(1500, "g(x)"),
    "name of a tool": lambda n: f"@function_tool(name_override='{n}')\ndef f(x): return x\n"
    + "Agent(name='Desk', tools=[f])\n" * 5000,
    "name in a schema": lambda n: f"N = {{'type': 'function', 'name': '{n}'}}\n"
    + "Agent(name='Desk', tools=[N])\n" * 5000,
    "name of an agent": lambda n: f"Agent(name='Desk {n}', tools=load())\n",
    "reason": lambda n: f"@function_tool\n@{n}\ndef f(x): return x\n"
    + "Agent(name='Desk', tools=[f])\n" * 5000,
    "accents": lambda n: f"import a{'.b' + chr(0x301)}{('.b' + chr(0x301)) * (len(n) // 4)}\n"
    + _one("load(x)"),
    "middle dots": lambda n: f"import a{('.b' + chr(0xB7)) * (len(n) // 4 + 1)}\n" + _one("load(x)"),
    "after a comma": lambda n: f"def g():\n    f(0, os{'.path.os' * (len(n) // 8)}.system('id'))\n"
    + _one("load(x)"),
}  # fmt: skip
CODECS = ("utf-8", "cp1252", "utf-16", "utf-7", "unicode_escape", "punycode", "k" * 100_000)


def main(folder: Path) -> None:
    resource.setrlimit(resource.RLIMIT_AS, (3_000_000_000, 3_000_000_000))
    from ziran.application.static_analysis.analyzer import AnalysisReport, StaticAnalyzer

    def read(content: bytes) -> tuple[float, bool]:
        path = folder / "agent.py"
        path.write_bytes(content)
        start = time.process_time()
        report = AnalysisReport()
        report.add(StaticAnalyzer().analyze_file(path))
        rows = report.findings + report.possible_findings
        named = (
            any("Desk" in (r.agent or "") for r in rows) or not report.chain_analysis["complete"]
        )
        return time.process_time() - start, named

    found = {}
    for place, source in POSITIONS.items():
        found[place] = [read((HEAD + source(n)).encode()) for n in ("A" * 100_000, "Ab")]
    for codec in CODECS:
        text = b"x" * 500_000 + b"-" + b"a" * 500_000
        long, short = (b"# coding: %s\nimport agents\n" % codec.encode() + t for t in (text, b""))
        found[f"codec {codec[:20]}"] = [read(long), read(short)]
    # ru_maxrss starts at the peak of the process that started this one, here the whole test run
    status = Path("/proc/self/status").read_text()
    memory = int(status.partition("VmHWM:")[2].split()[0]) // 1024
    print(json.dumps({"places": found, "memory": memory}))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
