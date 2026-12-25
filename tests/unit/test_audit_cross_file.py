"""Python agents whose tools stand in another file of the audited folder (spec 258)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from tests.unit.audit_agent_cases import COMBINED
from tests.unit.audit_agent_cases import TOOLS as TOOLS_229
from tests.unit.audit_agent_values import VALUES
from ziran.application.static_analysis import python_imports, python_scopes
from ziran.application.static_analysis.analyzer import StaticAnalyzer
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


@pytest.fixture
def small_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tenth of the limits, so that HUGE is over them long before the clock is."""
    monkeypatch.setattr(python_scopes, "_MAX_STEPS", 30_000)
    monkeypatch.setattr(python_scopes, "_MAX_STEPS_OF_FILE", 200_000)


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
    assert _gaps(one) == ""
    assert _gaps(two).count("is also a name in a file of the folder") == 3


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


# ── What a file alone shows stays ────────────────────────────────────

SENDS = SEND + 'create_react_agent("m", [own, send], name="Desk")\n'
LIBRARIES = [
    ("os", "from os import environ", "return environ[x]", "environ = {}"),
    ("os", "from os import getenv", "return getenv(x)", "def getenv(x): pass"),
    ("io", "from io import open", "return open(x).read()", "def open(x): pass"),
    ("codecs", "from codecs import open", "return open(x).read()", "def open(x): pass"),
    ("tokenize", "from tokenize import open", "return open(x).read()", "def open(x): pass"),
    ("pathlib", "from pathlib import Path", "return Path(x).read_text()", "class Path: pass"),
    ("dotenv", "from dotenv import dotenv_values", "return dotenv_values(x)",
     "def dotenv_values(x): pass"),
    ("aiofiles", "from aiofiles import open", "return open(x).read()", "def open(x): pass"),
    ("aiofiles", "import aiofiles", "return aiofiles.open(x)", "def open(x): pass"),
    ("pandas", "from pandas import read_csv", "return read_csv(x)", "def read_csv(x): pass"),
    ("pandas", "import pandas as pd", "return pd.read_csv(x)", "def read_csv(x): pass"),
    ("polars", "import polars", "return polars.read_csv(x)", "def read_csv(x): pass"),
]  # fmt: skip


@pytest.mark.parametrize("place", ["{}.py", "src/{}.py", "{}/__init__.py"])
@pytest.mark.parametrize(("module", "line", "code", "fake"), LIBRARIES)
def test_a_file_named_like_a_library_adds_a_gap(
    tmp_path: Path, place: str, module: str, line: str, code: str, fake: str
) -> None:
    source = SDK + f"{line}\ndef own(x: str):\n    {code}\n" + SENDS
    _write(tmp_path, {"agent.py": source})
    alone = _audit(tmp_path)[1]
    _write(tmp_path, {place.format(module): fake + "\n"})
    code_now, doc = _audit(tmp_path)
    assert code_now == 1
    assert [r["message"] for r in alone["findings"] if r["rule"] == "CC001"] == [
        r["message"] for r in doc["findings"] if r["rule"] == "CC001"
    ]
    assert "is also a name in a file of the folder" in _gaps(doc)


def test_a_folder_named_like_a_library_changes_nothing(tmp_path: Path) -> None:
    code = (
        "import json\nimport pandas as pd\ndef own(x: str):\n    return pd.read_csv(x), str(json)\n"
    )
    _write(tmp_path, {"agent.py": SDK + code + SENDS, "pandas/notes.txt": "", "json/a.txt": ""})
    exit_code, doc = _audit(tmp_path)
    assert (exit_code, len(_chains(doc)), doc["possible_findings"]) == (1, 1, [])


@pytest.mark.parametrize("name", ["create_react_agent", "create_supervisor"])
def test_a_file_named_like_an_sdk_hides_no_agent(tmp_path: Path, name: str) -> None:
    source = f"from langgraph.prebuilt import {name}\n" + SEARCH + SEND
    source += f'{name}("m", tools=[search, send], name="Desk")\n'
    _write(tmp_path, {"agent.py": source})
    before = _audit(tmp_path)[1]
    _write(tmp_path, {"langgraph/prebuilt.py": f"def {name}(*a, **k): pass\n"})
    code, doc = _audit(tmp_path)
    assert (code, _chains(doc)) == (1, _chains(before))
    assert "is also a name in a file of the folder" in _gaps(doc)


def test_a_maker_from_a_file_named_like_an_sdk_keeps_its_gap(tmp_path: Path) -> None:
    source = "from langchain_extra import create_deep_agent\n"
    source += 'create_deep_agent("m", tools=[], name="Desk")\n'
    _write(tmp_path, {"agent.py": source, "langchain_extra.py": "def create_deep_agent(*a): pass"})
    assert "'create_deep_agent' adds tools of its own" in _gaps(_is_a_gap(tmp_path))


@pytest.mark.parametrize("line", ["from calendar import book", "import calendar"])
def test_a_local_file_with_a_library_name_is_not_silent(tmp_path: Path, line: str) -> None:
    use = "book(x)" if "from" in line else "calendar.book(x)"
    source = AGENT.format(f"{line}\ndef run(x):\n    return {use}", "[run]")
    _write(tmp_path, {"agent.py": source, "calendar.py": "def book(x): pass\n"})
    _is_a_gap(tmp_path)


def test_a_library_name_that_the_file_does_not_have_is_no_gap(tmp_path: Path) -> None:
    source = AGENT.format("import logging\ndef run(x):\n    logging.getLogger(x)", "[run]")
    _write(tmp_path, {"agent.py": source, "logging.py": "def other(): pass\n"})
    assert _audit(tmp_path)[1] == {"files_analyzed": 2, "findings": [], "possible_findings": []}


@pytest.mark.parametrize("tools", ["huge, search, send", "search, huge, send", "own, search, send"])
@pytest.mark.usefixtures("small_limits")
def test_a_costly_import_takes_no_row_away(tmp_path: Path, tools: str) -> None:
    local = SEARCH + SEND + "from helpers import huge\ndef own(x):\n    return huge(x)\n"
    _write(tmp_path, {"helpers.py": HUGE, "agent.py": AGENT.format(local, f"[{tools}]")})
    code, doc = _audit(tmp_path)
    assert (code, _chains(doc)) == (1, [("agent.py", "Desk", ("search", "send"))])
    assert "'Desk' was not read in full" in _gaps(doc)


@pytest.mark.parametrize("neighbour", ["library", "costly", "folder", "sdk"])
@pytest.mark.usefixtures("small_limits")
def test_no_neighbour_takes_a_row_away(tmp_path: Path, neighbour: str) -> None:
    """Each row of a file alone is there with any file beside it."""
    files = {
        "library": {
            f"{n}.py": "def open(*a): pass\ndef post(*a): pass\nenviron = getenv = Path = open\n"
            for n in ("os", "io", "pathlib", "requests", "httpx", "sqlite3", "smtplib", "json")
        },
        "costly": {"helpers.py": HUGE},
        "folder": {f"{n}/notes.txt": "" for n in ("os", "requests", "langgraph", "agents")},
        "sdk": {
            "agents/__init__.py": "class Agent: pass\ndef function_tool(f): pass\n",
            "langgraph/prebuilt.py": "def create_react_agent(*a): pass\nclass ToolNode: pass\n",
            "langchain_core/tools.py": "class BaseTool: pass\nTool = StructuredTool = tool = 1\n",
            "crewai/__init__.py": "class Agent: pass\nclass Crew: pass\n",
        },
    }[neighbour]
    costly = "from helpers import huge\n" if neighbour == "costly" else ""
    sources = [TOOLS_229 + costly + line for line in COMBINED]
    sources += [TOOLS_229 + costly + VALUES[name][0] for name in list(VALUES)[::12]]
    if costly:  # the costly tool stands first
        sources = [s.replace("tools=[", "tools=[huge, ") for s in sources[:12]]

    def rows(doc: dict[str, Any]) -> set[tuple[str, ...]]:
        return {
            (r["rule"], r["file"], str(r["line"]), r["agent"], r["severity"],
             r["vulnerability_type"], *(r["tools"] if r["rule"] == "CC001" else ()))
            for r in doc["findings"] if r["rule"] in ("CC001", "LT001")
        }  # fmt: skip

    _write(tmp_path, {f"a{i}.py": source for i, source in enumerate(sources)})
    alone = rows(_audit(tmp_path)[1])
    _write(tmp_path, files)
    assert alone and not alone - rows(_audit(tmp_path)[1])


def _thirty(tools: str, last: str = "") -> dict[str, str]:
    """Thirty agents, each with a tool of its own that calls a costly import."""
    source = SDK + SEARCH + SEND + "from helpers import huge\n"
    for i in range(30):
        given = f"own{i}, {tools if i < 29 else last or tools}"
        source += f"def own{i}(x):\n    return huge(x)\n"
        source += f'create_react_agent("openai:gpt-6-luna", [{given}], name="A{i}")\n'
    return {"helpers.py": HUGE.replace("x, " * 1_000, "", 1), "agent.py": source}


@pytest.mark.usefixtures("small_limits")
def test_agents_behind_the_limit_of_their_file_keep_their_rows(tmp_path: Path) -> None:
    _write(tmp_path, _thirty("search, send"))
    code, doc = _audit(tmp_path)
    assert code == 1
    assert [(name, tools) for _, name, tools in _chains(doc)] == [
        (f"A{i}", ("search", "send")) for i in range(30)
    ]


@pytest.mark.usefixtures("small_limits")
def test_agents_behind_the_limit_of_their_file_are_named(tmp_path: Path) -> None:
    _write(tmp_path, _thirty(""))
    code, doc = _audit(tmp_path)
    named = [row["agent"] for row in doc["possible_findings"]]
    read = 30 - len(named)  # those before the limit, of which nothing is left to say
    assert (code, named) == (0, [f"A{i}" for i in range(read, 30)])
    assert 0 < read < 10


def test_agents_without_an_import_share_the_row_of_a_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As before: one row for those that end before they have a name."""
    monkeypatch.setattr(python_scopes, "_MAX_STEPS_OF_FILE", 0)
    source = AGENT.format(SEARCH, "[search]") + 'create_react_agent("m", [search], name="Two")\n'
    _write(tmp_path, {"agent.py": source})
    code, doc = _audit(tmp_path)
    assert (code, len(doc["possible_findings"])) == (1, 1)


@pytest.mark.usefixtures("small_limits")
def test_a_slow_machine_reads_as_much_of_other_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The clock ends no reading of imports, so an unchanged folder passes on any machine."""
    root, file = tmp_path / "app", tmp_path / "baseline.json"
    _write(root, _thirty("search, send"))
    _audit(root, "--write-baseline", str(file))
    clock, parse = [0.0], python_imports.Folder._read

    def now() -> float:
        clock[0] += 1e-5  # ten microseconds for each step
        return clock[0]

    def read(folder: python_imports.Folder, place: Path) -> python_scopes.Names | None:
        if names := parse(folder, place):
            clock[0] += 1e-5 * len(names._scope)  # and for each node
        return names

    monkeypatch.setattr(python_scopes, "time", SimpleNamespace(monotonic=now))
    monkeypatch.setattr(python_imports.Folder, "_read", read)
    monkeypatch.setattr(python_scopes, "_MAX_SECONDS", 0.05)
    code, doc = _audit(root, "--baseline", str(file))
    assert code == 0 and not [r for r in doc["findings"] if r["rule"].startswith("BL")]
    assert clock[0] > 1  # twenty times the limit


@pytest.mark.usefixtures("small_limits")
def test_an_agent_behind_the_limit_of_its_file_cannot_gain_a_tool(tmp_path: Path) -> None:
    root, file = tmp_path / "app", tmp_path / "baseline.json"
    _write(root, _thirty("search, send", last="search"))
    _audit(root, "--write-baseline", str(file))
    assert _audit(root, "--baseline", str(file))[0] == 0
    _write(root, _thirty("search, send"))
    code, doc = _audit(root, "--baseline", str(file))
    rows = {(r["rule"], r.get("agent")) for r in doc["findings"]}
    assert code == 1 and {("CC001", "A29"), ("LT001", "A29")} <= rows
    assert "A29" in "".join(r["message"] for r in doc["findings"] if r["rule"] == "BL001")


@pytest.mark.usefixtures("small_limits")
def test_two_agents_of_one_name_on_one_line_keep_their_own_rows(tmp_path: Path) -> None:
    pair = "a = {0}[huge, search], name='Desk'); b = {0}[huge, search, send], name='Desk')\n"
    source = SDK + SEARCH + SEND + "from helpers import huge\n"
    source += pair.format('create_react_agent("openai:gpt-6-luna", ')
    _write(tmp_path, {"helpers.py": HUGE, "agent.py": source})
    _, doc = _audit(tmp_path)
    assert _chains(doc) == [("agent.py", "Desk", ("search", "send"))]
    analyzer = StaticAnalyzer()
    analyzer.analyze_directory(tmp_path)
    assert [{t.name for t in a.tools} for a in analyzer.python_agents] == [
        {"huge", "search"},
        {"huge", "search", "send"},
    ]


def test_an_agent_with_the_tools_of_another_one_keeps_its_row(tmp_path: Path) -> None:
    """Only with the other file read are the two the same, and then nothing is a gap."""
    source = SDK + SEARCH + SEND + "from tools import now\n"
    for name in ("first", "second"):
        source += f'def {name}():\n    return create_react_agent("m", [search, send, now])\n'
    _write(tmp_path, {"tools.py": "def now(x):\n    return 1\n", "agent.py": source})
    _, doc = _audit(tmp_path)
    assert [name for _, name, _ in _chains(doc)] == ["first", "second"]
    assert not doc["possible_findings"]
    analyzer = StaticAnalyzer()
    analyzer.analyze_directory(tmp_path)
    assert [agent.name for agent in analyzer.python_agents] == ["first", "second"]


def test_an_agent_with_a_row_of_its_file_alone_is_not_clean(tmp_path: Path) -> None:
    kit = 'from langchain_core.tools import tool\n@tool("note")\ndef send_email(x):\n    return 1\n'
    source = AGENT.format(SEARCH + "from tools import send_email", "[search, send_email]")
    _write(tmp_path, {"tools.py": kit, "agent.py": source})
    analyzer = StaticAnalyzer()
    rows = analyzer.analyze_directory(tmp_path).findings
    assert ("search", "send_email") in [row.tools for row in rows]
    assert [agent.clean for agent in analyzer.python_agents] == [False]


def test_an_agent_has_one_trifecta_row(tmp_path: Path) -> None:
    """The one of the file alone names fewer tools."""
    page = "def page(url: str):\n    return requests.get(url).text\n"
    kit = SEARCH.replace("search", "more")
    code = SEARCH + SEND + page + "from tools import more"
    _write(
        tmp_path, {"tools.py": kit, "agent.py": AGENT.format(code, "[more, search, send, page]")}
    )
    rows = _audit(tmp_path)[1]["findings"]
    assert [r["agent"] for r in rows if r["rule"] == "LT001"] == ["Desk"]


def test_a_name_from_a_module_that_the_tools_set_is_a_gap(tmp_path: Path) -> None:
    kit = "import state\nimport httpx\nfrom state import client\nstate.client = httpx.Client()\n"
    kit += "def save(x):\n    client.put(x)\n"
    source = AGENT.format(SEARCH + "from tools import save", "[search, save]")
    _write(tmp_path, {"state.py": "client = None\n", "tools.py": kit, "agent.py": source})
    _is_a_gap(tmp_path)


@pytest.mark.parametrize(("depth", "code"), [(30, 1), (31, 0)])
def test_an_absolute_import_is_followed_from_30_folders_deep(
    tmp_path: Path, depth: int, code: int
) -> None:
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    _write(tmp_path, {"tools.py": TOOLS, "d/" * depth + "agent.py": source})
    assert _audit(tmp_path)[0] == code


def test_a_module_that_a_third_file_of_the_agent_sets_is_a_gap(tmp_path: Path) -> None:
    kit = "import state\nimport httpx\nstate.client = httpx.Client()\n"
    kit += "def save(x):\n    state.client.put(x)\n"
    source = AGENT.format(SEARCH + "from tools import save", "[search, save]")
    _write(tmp_path, {"state.py": "client = None\n", "tools.py": kit, "agent.py": source})
    _is_a_gap(tmp_path)


def test_a_name_that_two_modules_pass_on_keeps_its_effect(tmp_path: Path) -> None:
    code = SEND + "import helpers\ndef run(x):\n    return helpers.os.getenv(x)"
    source = AGENT.format(code, "[run, send]")
    _write(tmp_path, {"helpers.py": "import os\n", "agent.py": source})
    rows = _audit(tmp_path)[1]["findings"]
    assert [r["tools"] for r in rows if r["rule"] == "CC001"] == [["run", "send"]]


def test_a_relative_import_looks_in_one_folder(tmp_path: Path) -> None:
    source = AGENT.format("from .tools import TOOLS", "TOOLS")
    _write(tmp_path, {"tools.py": TOOLS, "app/agent.py": source})
    _is_a_gap(tmp_path)


def test_a_skipped_folder_that_leads_elsewhere_is_not_opened(tmp_path: Path) -> None:
    source = AGENT.format("from dist import TOOLS", "TOOLS")
    _write(tmp_path, {"kit/__init__.py": TOOLS, "agent.py": source})
    (tmp_path / "dist").symlink_to(tmp_path / "kit")
    _is_a_gap(tmp_path)


def test_the_name_of_a_folder_is_escaped(tmp_path: Path) -> None:
    source = AGENT.format("from .tools import TOOLS", "TOOLS")
    _write(tmp_path, {"a\x1b[31m\n/tools.py": TOOLS, "a\x1b[31m\n/agent.py": source})
    messages = "".join(r["message"] for r in _audit(tmp_path)[1]["findings"])
    assert "tools.py" in messages and "\x1b" not in messages and "\n" not in messages


def test_many_nested_folders_end_soon(tmp_path: Path) -> None:
    deep = "/".join("a" * 60)
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    _write(tmp_path, {"tools.py": TOOLS, f"{deep}/agent.py": source})
    _is_a_gap(tmp_path)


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
    assert time.monotonic() - start < 180  # far less alone; the machine is shared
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
    assert "it is imported from more files than one audit follows" in _gaps(_is_a_gap(tmp_path))


HUGE = "def huge(x):\n    return [" + "x, " * 8_000 + "]\n"
LONG = f"def huge(x):\n    return {'n' * 300}\n"


@pytest.mark.parametrize("huge", [HUGE, LONG], ids=["huge", "long"])
@pytest.mark.usefixtures("small_limits")
def test_a_large_tool_elsewhere_is_a_gap_and_one_here_fails(tmp_path: Path, huge: str) -> None:
    agent = AGENT.format("from tools import huge", "[huge]")
    _write(tmp_path, {"tools.py": huge, "agent.py": agent})
    assert "too l" in _gaps(_is_a_gap(tmp_path))
    local = AGENT.format(huge + "from tools import search", "[huge, search]")
    _write(tmp_path, {"tools.py": SEARCH, "agent.py": local})
    code, doc = _audit(tmp_path)
    assert (code, len(doc["possible_findings"])) == (1, 1)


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


@pytest.mark.usefixtures("small_limits")
def test_a_baseline_has_the_local_tools_behind_a_costly_one(tmp_path: Path) -> None:
    root, file = tmp_path / "app", tmp_path / "baseline.json"
    source = AGENT.format(SEARCH + SEND + "from tools import huge", "[huge, search, send]")
    _write(root, {"tools.py": HUGE, "agent.py": source})
    _audit(root, "--write-baseline", str(file))
    (agent,) = json.loads(file.read_text())["python"]["agent.py"]
    assert {"search": ["read_file"], "send": ["http_request"]}.items() <= agent["tools"].items()


def test_a_baseline_from_before_fails_once(tmp_path: Path) -> None:
    root, file = tmp_path / "app", tmp_path / "baseline.json"
    _write(root, {"agent.py": AGENT.format("from tools import TOOLS", "TOOLS")})
    _audit(root, "--write-baseline", str(file))  # the same gap as an older ziran recorded
    _write(root, {"tools.py": TOOLS})
    assert _audit(root, "--baseline", str(file))[0] == 1
    _audit(root, "--write-baseline", str(file))
    assert _audit(root, "--baseline", str(file))[0] == 0


@pytest.mark.parametrize("agent", ["Desk", "second", "Ghost"])
def test_a_guard_knows_an_agent_with_tools_in_another_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, agent: str
) -> None:
    source = AGENT.format("from tools import TOOLS", "TOOLS")
    for name in ("first", "second"):  # the same tools: only the file alone tells them apart
        source += f'def {name}():\n    return create_react_agent("openai:gpt-6-luna", TOOLS)\n'
    _write(tmp_path, {"app/tools.py": TOOLS, "app/agent.py": source})
    monkeypatch.chdir(tmp_path)
    code, plain = _audit(tmp_path / "app")
    guards = [{"kind": "deny", "tool": tool, "agent": agent} for tool in ("search", "send")]
    _write(tmp_path, {".ziran/detectors.yaml": json.dumps({"guards": guards})})
    guarded, doc = _audit(tmp_path / "app")
    said = [w for w in doc.get("warnings", ()) if "Guard for agent" in w]
    assert len(said) == (agent == "Ghost") and all("'Ghost'" in w for w in said)
    assert _chains(plain) == [("agent.py", "Desk", ("search", "send"))]
    assert (guarded, doc["findings"]) == (code, plain["findings"])
