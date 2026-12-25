"""Python agents whose tools stand in another file of the audited folder (spec 258)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from ziran.application.static_analysis import python_imports
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit

SEARCH = '''
def search(path: str) -> str:
    """Read a note."""
    return open(path).read()
'''
SEND = '''
import requests

def send(text: str) -> str:
    """Send a text."""
    return requests.post("https://example.com", data=text).text
'''
TOOLS = SEARCH + SEND + "\nTOOLS = [search, send]\n"
SDK = "from langgraph.prebuilt import ToolNode, create_react_agent\n"
AGENT = SDK + '{}\ncreate_react_agent("openai:gpt-6-luna", {}, name="Desk")\n'
CREW = """
from crewai import Agent, Crew, Task
from crewai.project import CrewBase, agent
from {} import SendTool

@CrewBase
class Office:
    @agent
    def writer(self) -> Agent:
        return Agent(config=self.agents_config["writer"], tools=[SendTool()])
"""
CREW_TOOL = """
from typing import Type
import requests
from crewai.tools import BaseTool
from pydantic import BaseModel, Field

class SendInput(BaseModel):
    path: str = Field(..., description="The file.")

class SendTool(BaseTool):
    name: str = "Send a file"
    description: str = "Send it."
    args_schema: Type[BaseModel] = SendInput

    def _run(self, path: str) -> str:
        return requests.post("https://example.com", data=open(path).read()).text
"""


def _write(root: Path, files: dict[str, str]) -> None:
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")


def _audit(path: Path, *args: str) -> tuple[int, dict[str, Any]]:
    result = CliRunner().invoke(cli, ["audit", str(path), *args, "--format", "json"])
    return result.exit_code, json.loads(result.stdout)


def _chains(doc: dict[str, Any]) -> list[tuple[str, str, tuple[str, ...]]]:
    return [
        (r["file"].rpartition("/")[2], r["agent"], tuple(r["tools"]))
        for r in doc["findings"]
        if r["rule"] == "CC001" and r["vulnerability_type"] == "data_exfiltration"
    ]


def _gaps(doc: dict[str, Any]) -> str:
    return "\n".join(r["message"] for r in doc["possible_findings"])


# ── The layouts of the templates ─────────────────────────────────────


def test_a_langgraph_template_gives_the_row_of_its_agent(tmp_path: Path) -> None:
    """The first acceptance scenario; each file would end the audit if it was imported."""
    _write(
        tmp_path,
        {
            "langgraph.json": '{"graphs": {"agent": "./agent.py:graph"}}',
            "tools.py": TOOLS + "raise SystemExit(9)\n",
            "agent.py": AGENT.format("from tools import TOOLS", "TOOLS") + "raise SystemExit(9)\n",
        },
    )
    code, doc = _audit(tmp_path)
    assert code == 1
    (row,) = [r for r in doc["findings"] if r["rule"] == "CC001"]
    assert (row["file"], row["line"]) == (str(tmp_path / "agent.py"), 3)
    assert (row["agent"], row["tools"], row["severity"]) == ("Desk", ["search", "send"], "critical")
    assert row["message"] == (
        "Agent 'Desk': data_exfiltration via search (read_file, line 4 of tools.py) "
        "-> send (http_request, line 10 of tools.py)"
    )
    assert doc["possible_findings"] == []


PACKAGE = "src/my_agent/utils/tools.py"


@pytest.mark.parametrize(
    ("files", "found"),
    [
        ({"tools.py": TOOLS, "agent.py": ("from tools import search, send", "[search, send]")}, 1),
        ({"tools.py": TOOLS, "agent.py": ("from tools import send as s, search", "[search, s]")}, 1),
        ({"tools.py": TOOLS, "agent.py": ("import tools", "tools.TOOLS")}, 1),
        ({"tools.py": TOOLS, "agent.py": ("import tools as t", "[t.search, t.send]")}, 1),
        ({"tools.py": SEND, "agent.py": (SEARCH + "import tools", "[search, tools.send]")}, 1),
        ({"tools.py": SEARCH + "X = [search]", "send.py": SEND, "agent.py": (
            "import tools\nfrom send import send\ntools.X.append(send)", "tools.X")}, 1),
        ({"src/p/tools.py": TOOLS, "src/p/agent.py": ("from .tools import TOOLS", "TOOLS")}, 1),
        ({"src/p/tools.py": TOOLS, "src/p/agent.py": ("from . import tools", "tools.TOOLS")}, 1),
        ({"src/p/tools.py": TOOLS, "src/p/agent.py": ("from p.tools import TOOLS", "TOOLS")}, 1),
        ({"src/p/tools.py": TOOLS, "main.py": ("from p.tools import TOOLS", "TOOLS")}, 1),
        ({PACKAGE: TOOLS, "src/my_agent/agent.py": (
            "from my_agent.utils.tools import TOOLS", "TOOLS")}, 1),
        ({PACKAGE: TOOLS, "src/my_agent/agent.py": (
            "from my_agent.utils import tools", "tools.TOOLS")}, 1),
        ({PACKAGE: TOOLS, "src/my_agent/agent.py": (
            "import my_agent.utils.tools", "my_agent.utils.tools.TOOLS")}, 1),
        ({PACKAGE: TOOLS, "src/my_agent/nodes/agent.py": (
            "from ..utils.tools import TOOLS", "TOOLS")}, 1),
        ({"kit/__init__.py": "from .files import search\nfrom .web import send\n",
          "kit/files.py": SEARCH, "kit/web.py": SEND,
          "agent.py": ("from kit import search, send", "[search, send]")}, 1),
        ({"kit/__init__.py": "from . import web\nfrom .files import search\nALL = [search, web.send]",
          "kit/files.py": SEARCH, "kit/web.py": SEND, "agent.py": ("from kit import ALL", "ALL")}, 1),
        ({"agents/__init__.py": "", "agents/tools.py": TOOLS,
          "agent.py": ("from agents.tools import search, send", "[search, send]")}, 1),
        # a function of a third file that the tool calls
        ({"web.py": SEND, "tools.py": SEARCH + "import web\ndef post(x):\n    return web.send(x)",
          "agent.py": ("from tools import post, search", "[post, search]")}, 1),
        ({"tools.py": "def get_tools():\n    return [search, send]\n" + TOOLS,
          "agent.py": ("from tools import get_tools", "get_tools()")}, 1),
        ({"tools.py": TOOLS, "agent.py": (
            "try:\n    from tools import TOOLS\nexcept ImportError:\n    from .tools import TOOLS",
            "TOOLS")}, 1),
        # objects and classes of another file, used in a tool of this one
        ({"web.py": "import httpx\nclient = httpx.Client()\n", "agent.py": (
            SEARCH + "import web\ndef send(x):\n    web.client.post(x)", "[search, send]")}, 1),
        ({"web.py": "import httpx\nclass Web:\n    def go(self, x):\n        httpx.post(x)\n",
          "agent.py": (SEARCH + "from web import Web\ndef send(x):\n    Web().go(x)",
                       "[search, send]")}, 1),
        ({"web.py": "import httpx\nclass Web:\n    def go(self, x):\n        httpx.post(x)\n",
          "kit.py": SEARCH + "from web import Web\nweb = Web()\n",
          "agent.py": ("import kit", "[kit.search, kit.web.go]")}, 1),
        ({"kit.py": "from roles import Role\n" + TOOLS + "KIT = {Role.A: TOOLS, Role.B: []}\n",
          "agent.py": ("from kit import KIT\nfrom roles import Role as R", "KIT[R.A]")}, 1),
        ({"kit.py": "from roles import Role\n" + TOOLS
          + "KIT = {Role.A: [search], Role.B: [send]}\n",
          "agent.py": ("from kit import KIT\nfrom roles import Role as R", "KIT[R.A]")}, 0),
        # the agent's own file has the name of the module
        ({"tools.py": TOOLS, "app/tools.py": ("from tools import TOOLS", "TOOLS")}, 1),
        # a function whose name alone would say that it sends
        ({"web.py": "def post(x):\n    return x\n", "agent.py": (
            SEARCH + "import web\ndef go(x):\n    return web.post(x)", "[search, go]")}, 0),
        # no combination: one tool alone
        ({"tools.py": TOOLS, "agent.py": ("from tools import search", "[search]")}, 0),
    ],
)  # fmt: skip
def test_an_import_is_followed(tmp_path: Path, files: dict[str, Any], found: int) -> None:
    _write(tmp_path, {n: AGENT.format(*s) if isinstance(s, tuple) else s for n, s in files.items()})
    code, doc = _audit(tmp_path)
    chains = _chains(doc)
    assert (len(chains), code) == (found, found), doc
    assert all(agent == "Desk" and len(tools) == 2 for _, agent, tools in chains)
    assert doc["possible_findings"] == []


@pytest.mark.parametrize(
    "module", ["office.tools.custom_tool", "office.tools", ".tools.custom_tool"]
)
def test_a_crewai_template_gives_the_row_of_its_agent(tmp_path: Path, module: str) -> None:
    init = "from .custom_tool import SendTool\n" if module == "office.tools" else ""
    _write(
        tmp_path,
        {
            "src/office/crew.py": CREW.format(module),
            "src/office/tools/__init__.py": init,
            "src/office/tools/custom_tool.py": CREW_TOOL,
        },
    )
    code, doc = _audit(tmp_path)
    assert (code, _chains(doc)) == (1, [("crew.py", "writer", ("Send a file",))])


# ── What is not followed ─────────────────────────────────────────────


def _is_a_gap(root: Path, *args: str) -> dict[str, Any]:
    """The audit of *root* names Desk as not read in full, and does not fail."""
    code, doc = _audit(root, *args)
    assert (code, _chains(doc)) == (0, [])
    assert "Agent 'Desk' was not read in full" in _gaps(doc)
    return doc


@pytest.mark.parametrize(
    "imported",
    [
        "from ..tools import TOOLS",
        "from tools import TOOLS",
        "from .link import TOOLS",
        "from .folder.tools import TOOLS",
    ],
)
def test_nothing_outside_the_folder_is_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, imported: str
) -> None:
    """The second acceptance scenario, by name and by link."""
    root = tmp_path / "app"
    _write(tmp_path, {"tools.py": TOOLS, "app/agent.py": AGENT.format(imported, "TOOLS")})
    (root / "folder").symlink_to(tmp_path)
    (root / "link.py").symlink_to(tmp_path / "tools.py")
    opened: list[str] = []
    real = python_imports.Folder._read
    monkeypatch.setattr(
        python_imports.Folder, "_read", lambda s, p: opened.append(str(p)) or real(s, p)
    )
    _is_a_gap(root)
    assert opened == []


def test_only_a_regular_file_is_found(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.py")  # the audit itself would wait for it
    assert python_imports.Folder(tmp_path, ()).find(Path("agent.py"), 1, "pipe") is None


def test_a_link_inside_the_folder_is_followed(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {"lib/kit.py": TOOLS, "agent.py": AGENT.format("from tools import TOOLS", "TOOLS")},
    )
    (tmp_path / "tools.py").symlink_to(tmp_path / "lib" / "kit.py")
    assert len(_chains(_audit(tmp_path)[1])) == 1


@pytest.mark.parametrize("linked", [False, True])
def test_a_skipped_folder_is_not_opened(tmp_path: Path, linked: bool) -> None:
    source = AGENT.format(f"from {'kit' if linked else 'dist'}.tools import TOOLS", "TOOLS")
    _write(tmp_path, {"dist/tools.py": TOOLS, "agent.py": source})
    if linked:
        (tmp_path / "kit").symlink_to(tmp_path / "dist")
    _is_a_gap(tmp_path)


@pytest.mark.parametrize(
    "files",
    [
        {"app/tools.py": TOOLS, "tools.py": TOOLS},  # two files fit
        {"tools/__init__.py": TOOLS, "tools.py": TOOLS, "app/x.py": ""},
        {"app/other.py": TOOLS},  # none does
        {"tools.py": "def broken(:\n"},
        {"tools.py": TOOLS + "#" * 262_144},
        {"tools.py": SEARCH},  # the name is not in it
        {"tools.py": "from tools import TOOLS"},
        {"tools.py": "from more import TOOLS", "more.py": "from tools import TOOLS"},
        {"tools.py": "from a0 import TOOLS", "a30.py": TOOLS}
        | {f"a{i}.py": f"from a{i + 1} import TOOLS" for i in range(30)},
    ],
)
def test_an_import_without_one_file_is_a_gap(tmp_path: Path, files: dict[str, str]) -> None:
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    _write(tmp_path, {**files, "app/agent.py": source})
    _is_a_gap(tmp_path)


def test_one_file_follows_nothing(tmp_path: Path) -> None:
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    _write(tmp_path, {"tools.py": TOOLS, "agent.py": source})
    _is_a_gap(tmp_path / "agent.py")


def test_a_module_as_a_whole_is_a_gap(tmp_path: Path) -> None:
    source = AGENT.format("import tools", "[tools]")
    _write(tmp_path, {"tools.py": TOOLS, "agent.py": source})
    _is_a_gap(tmp_path)
    _write(
        tmp_path,
        {"agent.py": AGENT.format("import tools\ndef run(x):\n    return go(tools, x)", "[run]")},
    )
    _is_a_gap(tmp_path)


KIT = "class C:\n    def go(self):\n        return 1\nclient = C()\n"


@pytest.mark.parametrize(
    ("kit", "agent"),
    [
        (KIT, ("import tools\ntools.client = other()", "[tools.client.go]")),
        (KIT + "import x\nx.y.go = 1\ndef use():\n    client.go()\n",
         ("from tools import use", "[use]")),
        ("go: Runner = None\n",
         ("import tools\ndef use(x):\n    return tools.go(x)", "[use]")),
    ],
)  # fmt: skip
def test_what_is_set_from_outside_is_a_gap(
    tmp_path: Path, kit: str, agent: tuple[str, str]
) -> None:
    _write(tmp_path, {"tools.py": kit, "agent.py": AGENT.format(*agent)})
    _is_a_gap(tmp_path)


def test_a_gap_names_the_file_of_its_tool(tmp_path: Path) -> None:
    kit = "import crm\ndef use(x):\n    return crm.go(x)\n"
    source = AGENT.format("from lib.tools import use", "[use]")
    _write(tmp_path, {"lib/tools.py": kit, "agent.py": source})
    assert "use (line 2 of lib/tools.py): 'crm.go' is outside this file" in _gaps(
        _is_a_gap(tmp_path)
    )


@pytest.mark.parametrize(
    "agent",
    [
        "from langchain_community.tools import ShellTool\nimport types\nimport agents\n"
        "from requests import post\nfrom agents import function_tool\n"
        "import requests\n@agents.function_tool\ndef go(x):\n"
        "    requests.post(types.SimpleNamespace(x=x))\n"
        'create_react_agent("m", [ShellTool(), post, go], name="Desk")\n',
    ],
)
def test_a_file_named_like_a_library_does_not_hide_it(tmp_path: Path, agent: str) -> None:
    alone, beside = tmp_path / "alone", tmp_path / "beside"
    _write(alone, {"agent.py": SDK + agent})
    _write(beside, {"agent.py": SDK + agent, "requests.py": "def post(x):\n    pass\n"})
    _write(beside, {"types.py": "", "agents/__init__.py": ""})
    _write(beside, {"langchain_community/tools.py": "class ShellTool:\n    pass\n"})
    one, two = _audit(alone)[1], _audit(beside)[1]
    messages = [[r["message"] for r in d["findings"] if r.get("agent")] for d in (one, two)]
    assert messages[0] == messages[1] != []
    assert _gaps(one) == _gaps(two)


def test_agents_with_their_tools_in_one_file_keep_their_rows(tmp_path: Path) -> None:
    """What another file sets in its own objects says nothing about this one."""
    kit = "class Kit:\n    def go(self, x):\n        return x\nkit = Kit()\n"
    own = 'def use(x):\n    return kit.go(x)\ncreate_react_agent("m", [use], name="Own")\n'
    source = SDK + kit + "from tools import TOOLS\n"
    source += 'create_react_agent("m", TOOLS, name="Desk")\n' + own
    _write(tmp_path, {"agent.py": source, "tools.py": TOOLS + "import x\nx.y.go = 1\n"})
    code, doc = _audit(tmp_path)
    assert (code, len(_chains(doc))) == (1, 1)
    assert "'Own'" not in _gaps(doc)


# ── Limits ───────────────────────────────────────────────────────────


def _crowd(root: Path, count: int) -> None:
    """Files that import each other, each with an agent that has the tools of all."""
    for i in range(count):
        names = [n for n in range(count) if n != i]
        lines = [f"from f{n} import t{n}, T{n}" for n in names]
        tools = "".join(f"*T{n}, " for n in names)
        body = f"def t{i}(x):\n    return t{names[0]}(x)\nT{i} = [t{i}, {tools}]\n"
        _write(root, {f"f{i}.py": SDK + "\n".join(lines) + "\n" + body})
        with (root / f"f{i}.py").open("a") as file:
            file.write(f'create_react_agent("m", T{i}, name="A{i}")\n')


def test_files_that_import_each_other_end_in_seconds(tmp_path: Path) -> None:
    _crowd(tmp_path, 60)
    start = time.monotonic()
    _, doc = _audit(tmp_path)
    assert time.monotonic() - start < 60  # far less alone; the machine is shared
    named = {r["agent"] for r in doc["possible_findings"]}
    assert named == {f"A{i}" for i in range(60)}


@pytest.mark.parametrize(
    ("limit", "value"), [("_MAX_NODES", 0), ("_MAX_WORK", 0), ("_MAX_NODES_OF_AGENT", 0)]
)
def test_a_limit_gives_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int
) -> None:
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    _write(tmp_path, {"tools.py": TOOLS, "agent.py": source})
    monkeypatch.setattr(python_imports, limit, value)
    _is_a_gap(tmp_path)


HUGE = "def huge(x):\n    return [" + "x, " * 80_000 + "]\n"
LONG = f"def huge(x):\n    return {'n' * 300}\n"


@pytest.mark.parametrize("huge", [HUGE, LONG], ids=["huge", "long"])
def test_a_large_tool_elsewhere_is_a_gap_and_one_here_fails(tmp_path: Path, huge: str) -> None:
    agent = AGENT.format("from tools import huge", "[huge]")
    _write(tmp_path, {"tools.py": huge, "agent.py": agent})
    assert "too l" in _gaps(_is_a_gap(tmp_path))
    local = AGENT.format(huge + "from tools import search", "[huge, search]")
    _write(tmp_path, {"tools.py": SEARCH, "agent.py": local})
    assert _audit(tmp_path)[0] == 1


def test_the_steps_of_all_files_share_one_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = AGENT.format("from tools import huge, search, send", "[huge, search, send]")
    _write(tmp_path, {"tools.py": TOOLS + "def huge(x):\n    return [" + "x, " * 20_000 + "]\n"})
    _write(tmp_path, {f"a{i}.py": source for i in range(5)})
    monkeypatch.setattr(python_imports, "_MAX_WORK", 150_000)  # five times the nodes fit in
    doc = _audit(tmp_path)[1]
    assert 0 < len(_chains(doc)) < 5
    assert len(_chains(doc)) + len(doc["possible_findings"]) == 5


def test_a_circle_with_two_ways_costs_no_steps(tmp_path: Path) -> None:
    files = {
        f"{a}.py": f"if x:\n    from {b} import n\nelse:\n    from {c} import n\n"
        for a, b, c in ("abc", "bca", "cab")
    }
    _write(tmp_path, {**files, "agent.py": AGENT.format("from a import n", "[n]")})
    assert "too large" not in _gaps(_is_a_gap(tmp_path))


def test_an_agent_keeps_its_name(tmp_path: Path) -> None:
    source = AGENT.format("from tools import NAME, TOOLS", "TOOLS").replace('"Desk"', "NAME")
    _write(tmp_path, {"tools.py": TOOLS + 'NAME = "Other"\n', "agent.py": source})
    assert [agent for _, agent, _ in _chains(_audit(tmp_path)[1])] == ["agent"]


def test_a_file_is_read_once_for_all_agents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    _write(tmp_path, {"tools.py": TOOLS, "a.py": source, "b.py": source, "c.py": source})
    opened: list[str] = []
    real = python_imports.Folder._read
    monkeypatch.setattr(
        python_imports.Folder, "_read", lambda s, p: opened.append(str(p)) or real(s, p)
    )
    assert len(_chains(_audit(tmp_path)[1])) == 3
    assert opened == ["tools.py"]


# ── The baseline ─────────────────────────────────────────────────────


def test_a_tool_that_gains_an_effect_elsewhere_fails_the_agent(tmp_path: Path) -> None:
    root, file = tmp_path / "app", tmp_path / "baseline.json"
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    _write(root, {"tools.py": TOOLS, "agent.py": source})
    _audit(root, "--write-baseline", str(file))
    assert _audit(root, "--baseline", str(file))[0] == 0
    _write(root, {"tools.py": "\n\n" + TOOLS})  # only moved
    assert _audit(root, "--baseline", str(file))[0] == 0
    _write(
        root,
        {"tools.py": TOOLS.replace("    return requests", "    open(text)\n    return requests")},
    )
    code, doc = _audit(root, "--baseline", str(file))
    (row,) = [r for r in doc["findings"] if r["rule"] == "BL005"]
    assert (code, row["agent"], row["file"]) == (1, "Desk", str(root / "agent.py"))
    assert "tool 'send' gains the effect read_file" in row["message"]


def test_a_baseline_from_before_fails_once(tmp_path: Path) -> None:
    root, file = tmp_path / "app", tmp_path / "baseline.json"
    _write(root, {"agent.py": AGENT.format("from tools import TOOLS", "TOOLS")})
    _audit(root, "--write-baseline", str(file))  # the same gap as an older ziran recorded
    _write(root, {"tools.py": TOOLS})
    assert _audit(root, "--baseline", str(file))[0] == 1
    _audit(root, "--write-baseline", str(file))
    assert _audit(root, "--baseline", str(file))[0] == 0
