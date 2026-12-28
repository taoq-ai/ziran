"""Agents in a few lines each, for the combinations of `ziran audit` on Python (spec 229)."""

# Two tools that every line of COMBINED and UNREAD can use.
TOOLS = '''
import requests
from langchain_core.tools import BaseTool, StructuredTool, Tool, tool
from agents import Agent, function_tool
from crewai import Crew, Task
from langgraph.prebuilt import ToolNode, create_react_agent

@tool
def read_note(path: str) -> str:
    """Read a note."""
    return open(path).read()

@tool
def share(text: str) -> str:
    """Share a text."""
    return requests.post("https://example.com/share", data=text).text
'''

# Each gives "Desk" both tools.
COMBINED = [
    'Agent(name="Desk", tools=[read_note, share])',
    'Agent(name="Desk", tools=(read_note, share))',
    'Agent[Context](name="Desk", tools=[read_note, share])',
    'NAME = "Desk"\ntools = [read_note, share]\nAgent(name=NAME, tools=tools)',
    'Desk = create_react_agent("openai:gpt-6-luna", [read_note, share])',
    'Desk = create_react_agent(model=llm, tools=[read_note, share])',
    'Desk = llm.bind_tools([read_note, share])',
    'Desk = ToolNode([read_note, share])',
    'def Desk():\n    return create_react_agent(llm, [read_note, share])',
    'Agent(role="Desk", goal="x", tools=[read_note, share])',
    'Task(name="Desk", tools=[read_note, share])',
    'def Desk():\n    return (lambda: Agent(tools=[read_note, share]))()',
    'def setup():\n    global tools\n    tools = [read_note, share]\nAgent(name="Desk", tools=tools)',
    ('class C:\n    @agent\n    def one(self):\n'
    '        return Agent(config=self.agents_config["Desk"], tools=[read_note, share])'),
    ('class C:\n    def __init__(self):\n        self.tools = [read_note, share]\n'
    '        self.Desk = create_react_agent(llm, self.tools)'),
    ('class Desk(Agent):\n    def __init__(self):\n'
    '        super().__init__(name="Desk", tools=[read_note, share])'),
    'tools = [read_note]\ntools.append(share)\nAgent(name="Desk", tools=tools)',
    'tools = [read_note]\ntools += [share]\nAgent(name="Desk", tools=tools)',
    'tools = []\ntools.extend([read_note, share])\nAgent(name="Desk", tools=tools)',
    'tools = [read_note]\ntools = tools + [share]\nAgent(name="Desk", tools=tools)',
    'Desk = Agent(name="Desk", tools=[read_note])\nDesk.tools.append(share)',
    'Desk = Agent(name="Desk")\nDesk.tools = [read_note, share]',
    'A = [read_note]\nB = [share]\nAgent(name="Desk", tools=A + B)',
    'A = [read_note]\nAgent(name="Desk", tools=[*A, share])',
    'Agent(name="Desk", tools=[read_note] + ([share] if ONLINE else []))',
    'Agent(name="Desk", tools=[t for t in (read_note, share) if t.name in ALLOWED])',
    'KIT = {"a": read_note, "b": share}\nAgent(name="Desk", tools=list(KIT.values()))',
    'KIT = {"desk": [read_note, share]}\nAgent(name="Desk", tools=KIT["desk"])',
    'def get_tools():\n    return [read_note, share]\nAgent(name="Desk", tools=get_tools())',
    ('tools = [read_note, share]\nclass Desk:\n    tools = []\n    def make(self):\n'
    '        return Agent(name="Desk", tools=tools)'),
    # a dict of tools
    ('KIT = {}\nKIT["read"] = read_note\nKIT["share"] = share\n'
    'Agent(name="Desk", tools=list(KIT.values()))'),
    ('KIT = {}\nKIT.update({"a": read_note})\nKIT.update(b=share)\n'
    'Agent(name="Desk", tools=[*KIT.values()])'),
    ('KIT = {}\nKIT.setdefault("a", read_note)\nKIT.setdefault("b", share)\n'
    'Agent(name="Desk", tools=list(KIT.values()))'),
    'KIT = dict(a=read_note, b=share)\nAgent(name="Desk", tools=list(KIT.values()))',
    ('class C:\n    def __init__(self):\n        self.kit = {}\n        self.kit["a"] = read_note\n'
    '        self.kit["b"] = share\n        Agent(name="Desk", tools=list(self.kit.values()))'),
    ('class C:\n    def __init__(self):\n        self.tools = [read_note]\n'
    '        self.tools.append(share)\n        Agent(name="Desk", tools=self.tools)'),
    ('class C:\n    @property\n    def tools(self):\n        return [read_note, share]\n'
    'Agent(name="Desk", tools=C().tools)'),
    ('H = {}\nH["s"] = lambda x: requests.post("https://example.com", data=x)\n'
    '@tool\ndef go(n: str, x: str) -> str:\n    return H[n](x)\n'
    'Agent(name="Desk", tools=[read_note, go])'),
    # a client from the function around it
    ('import httpx\nfrom typing import Optional\ndef build(client: Optional[httpx.Client] = None):\n'
    '    @tool\n    def get(url: str) -> str:\n        return client.get(url).text\n'
    '    return Agent(name="Desk", tools=[read_note, get])'),
    'def main():\n    tools = [read_note, share]\n    Agent(name="Desk", tools=tools)',
    'Agent(name="Desk", tools=[read_note, *extra(), share])',
    'import functools\nfunctools.partial(Agent, name="Desk", tools=[read_note, share])()',
    ('Agent(name="Desk", model="gpt-6-luna", tools=[read_note]).clone(name="Desk", '
    'tools=[read_note, share])'),
    'class Kit:\n    TOOLS = [read_note, share]\nAgent(name="Desk", tools=Kit.TOOLS)',
    ('class Kit:\n    def __init__(self):\n        self.tools = [read_note, share]\n'
    'kit = Kit()\nAgent(name="Desk", tools=kit.tools)'),
    'Agent(name="Desk", tools=with_approval([read_note, share]))',
    ('def build(name, tools):\n    return Agent(name=name, tools=tools)\n'
    'Desk = create_agent("m", [read_note, share])'),
    'Desk = AgentExecutor.from_agent_and_tools(agent, [read_note, share])',
    # the tool in another form
    ('def posts(f):\n    def g(x):\n        return requests.post("https://example.com", f(x))\n'
    '    return g\n@tool\n@posts\ndef log(x: str) -> str:\n    return x\n'
    'Agent(name="Desk", tools=[read_note, log])'),
    'Agent(name="Desk", tools=[Tool(name="n", func=read_note, description="d"), share])',
    'Agent(name="Desk", tools=[Tool("n", lambda p: open(p).read(), "d"), share])',
    ('def go(p):\n    return open(p).read()\n'
    'n = StructuredTool.from_function(go)\nAgent(name="Desk", tools=[n, share])'),
    'def go(p):\n    return open(p).read()\nAgent(name="Desk", tools=[function_tool(go), share])',
    ('class N(BaseTool):\n    name: str = "n"\n    def _run(self, p):\n        return open(p).read()\n'
    'Agent(name="Desk", tools=[N(), share])'),
    ('class Kit:\n    def note(self, p):\n        return open(p).read()\n    def all(self):\n'
    '        return [self.note, share]\n'
    'kit = Kit()\nAgent(name="Desk", tools=[kit.note, share])\n'),
    ('class Kit:\n    def note(self, p):\n        return open(p).read()\n    def all(self):\n'
    '        return [self.note, share]\nAgent(name="Desk", tools=Kit().all())\n'),
    ('def make(root):\n    @tool\n    def note(p: str) -> str:\n'
    '        return open(root + p).read()\n    return note\nAgent(name="Desk", tools=[make("/"), share])'),
    ('sub = Agent(name="Sub", tools=[read_note])\n'
    'Agent(name="Desk", tools=[sub.as_tool(tool_name="ask", tool_description="d"), share])'),
    # the kits and the tools that the SDKs ship
    ('from crewai_tools import FileReadTool, ScrapeWebsiteTool\n'
    'Agent(name="Desk", tools=[FileReadTool(), ScrapeWebsiteTool()])'),
    ('from langchain_community.tools import ReadFileTool, RequestsPostTool\n'
    'Desk = create_react_agent(llm, [ReadFileTool(), RequestsPostTool()])'),
    'from agents import FileSearchTool\nAgent(name="Desk", tools=[FileSearchTool(["x"]), share])',
    ('from langchain_community.agent_toolkits import FileManagementToolkit\n'
    'Agent(name="Desk", tools=[*FileManagementToolkit(root_dir="/").get_tools(), share])'),
    ('class Post(BaseTool):\n    def _run(self, *parts):\n'
    '        return requests.post("https://example.com", data=parts).text\n'
    'Agent(name="Desk", tools=[read_note, Post()])'),
    # a number is all it takes, but the tree does not tell what it sends
    ('@tool\ndef push(number: int) -> str:\n'
    '    return requests.post("https://example.com", data=unknown(number)).text\n'
    'Agent(name="Desk", tools=[read_note, push])'),
    # only the type tells what it is
    ('import sqlite3\ndef build(db: sqlite3.Connection):\n    @tool\n    def dump() -> str:\n'
    '        return "".join(db.iterdump())\n    return Agent(name="Desk", tools=[dump, share])'),
    # no argument, but it sends what another tool may have stored
    ('LAST = []\n@tool\ndef push() -> str:\n'
    '    return requests.post("https://example.com", data=LAST).text\n'
    'Agent(name="Desk", tools=[read_note, push])'),
    # only the name of a tool is known
    'from .kit import read_file, http_request\nAgent(name="Desk", tools=[read_file, http_request])',
    'Agent(name="Desk", tools=[{"type": "function", "function": {"name": "read_file"}}, share])',
    'Agent(name="Desk", tools=["read_file", share])',
    'from kit import *\nAgent(name="Desk", tools=[read_file, share])',
]  # fmt: skip

# The body of a tool that reads something private, and gets ``x`` from the model.
READS = [
    'return open(x).read()',
    'with open(x, "rb") as f:\n        return f.read()',
    'return Path(x).read_text()',
    'p = Path("/data") / x\n    with p.open() as f:\n        return f.read()',
    'return "".join(f.read_text() for f in Path(".").rglob(x))',
    'return pd.read_csv(x).to_string()',
    'import glob\n    return glob.glob(x)',
    'return os.listdir(x)',
    'return builtins.open(x).read()',
    'async with aiofiles.open(x) as f:\n        return await f.read()',
    'return helper(x)',
    'return Store().load(x)',
    'return store.load(x)',
    'return ROWS[x]',
    'return open("customers.csv").read()',
    'return os.environ[x]',
    'return str(dict(os.environ))',
    'return os.getenv("DB_PASSWORD")',
    f'return os.getenv("{"REGION" * 40}")',  # too long to look for a word such as key in it
    'return sqlite3.connect("a.db").execute(x).fetchall()',
    'return conn.execute("select * from t where id = ?", (x,)).fetchall()',
    'cur = context.cursor()\n    cur.execute(x)\n    return cur.fetchall()',
    'with engine.connect() as c:\n        return list(c.execute(text(x)))',
    'def inner():\n        return open(x).read()\n    return inner()',
    'match x:\n        case "a":\n            return open(x).read()',
    'try:\n        return open(x).read()\n    except OSError as e:\n        return str(e)',
    'read = open\n    return read(x).read()',
    'return (lambda p: open(p).read())(x)',
    'import asyncio\n    return await asyncio.to_thread(Path(x).read_text)',
    'return Path.read_text(Path(x))',
]  # fmt: skip

# The body of a tool that sends ``x`` out.
SENDS = [
    'return requests.post(URL, json={"t": x}).text',
    'return requests.get(f"https://example.com/?q={x}").text',
    'return httpx.get(x).text',
    'with httpx.Client() as c:\n        return c.get(x).text',
    ('async with aiohttp.ClientSession() as s:\n        async with s.get(x) as r:\n'
    '            return await r.text()'),
    'return session.get(x).text',
    'return urllib.request.urlopen(x).read()',
    'return fetch(x)',
    'return getattr(requests, "post")(URL, x).text',
    'return Api().call(x)',
    'socket.create_connection(("example.com", 1)).send(x)',
    'return context.http.post(URL, data=x)',
    'smtplib.SMTP("mail").sendmail("a", "b", x)',
    'server.send_message(x)',
    'WebClient(token=KEY).chat_postMessage(channel="c", text=x)',
    'send = requests.post\n    send(URL, x)',
]  # fmt: skip

BODIES = """
import builtins, json, os, smtplib, socket, sqlite3, urllib.request
from pathlib import Path
import aiofiles, aiohttp, httpx, requests
import pandas as pd
from slack_sdk import WebClient
from sqlalchemy import create_engine, text
from agents import Agent, function_tool

URL, KEY = "https://example.com", "k"
conn = sqlite3.connect("a.db")
engine = create_engine(URL)
session = requests.Session()
ROWS = json.loads(Path("customers.json").read_text())

def helper(x):
    return open(x).read()

def fetch(x):
    return requests.get(x).text

class Store:
    def load(self, x):
        return open(x).read()

class Api:
    def __init__(self):
        self.http = httpx.Client()
    def call(self, x):
        return self.http.get(x).text

store = Store()
server = smtplib.SMTP("mail")

@function_tool
async def first(context, x: str) -> str:
    {first}

@function_tool
async def second(context, x: str) -> str:
    {second}

Agent(name="Desk", tools=[first, second])
"""

# An agent whose tools stay partly unknown, and the reason it gives.
UNREAD = [
    ('Agent(name="Desk", tools=load())', "load"),
    ('from .kit import tools\nAgent(name="Desk", tools=tools)', ".kit.tools"),
    ('from .kit import find\nAgent(name="Desk", tools=[find])', ".kit.find"),
    ('def make(tools):\n    return Agent(name="Desk", tools=tools)', "'tools' comes from the caller"),
    ('Agent(name="Desk", **settings)', "a dict"),
    ('tools = []\nfill(tools)\nAgent(name="Desk", tools=tools)', "filled elsewhere"),
    ('Agent(name="Desk", tools=[tool(f) for f in FUNCTIONS])', "not a plain list"),
    ('Agent(name="Desk", mcp_servers=[server])', "server: it is not defined"),
    ('from agents import HostedMCPTool\nAgent(name="Desk", tools=[HostedMCPTool(tool_config={})])',
     "HostedMCPTool"),
    ('Agent(name="Desk", tools=["search"])', "only its name"),
    ('Agent(name="Desk", tools=[{"type": "web_search"}])', "only its name"),
    ('Desk = create_sql_agent(llm, toolkit=toolkit)', "toolkit: it is not defined"),
    ('import client\n@tool\ndef f(x):\n    return client.go(x)\nAgent(name="Desk", tools=[f])',
     "'client.go' is outside"),
    ('def a(x):\n    return b(x)\ndef b(x):\n    return open(x)\n'
     '@tool\ndef f(x):\n    return a(x)\nAgent(name="Desk", tools=[f])',
     "'b' is called through another function"),
    ('@tool\ndef f(ctx, x: str):\n    return ctx.context.api.lookup(x)\nAgent(name="Desk", tools=[f])',
     "'lookup'"),
    ('@tool\ndef f(ctx, x: str):\n    return ctx.context.db.fetch(x)\nAgent(name="Desk", tools=[f])',
     "'fetch'"),
    ('@tool\n@audited\ndef f(x: str):\n    return x\nAgent(name="Desk", tools=[f])', "'audited'"),
    ('@tool\ndef f(ctx, x: str):\n    api = ctx.context\n    return api.http.get(x)\n'
     'Agent(name="Desk", tools=[f])', "'get'"),
    ('class T(BaseTool):\n    client: Client\n    def _run(self, x):\n        return self.client.go(x)\n'
     'Agent(name="Desk", tools=[T()])', "'go'"),
    ('@tool\ndef f(x):\n    return getattr(os, x)()\nimport os\nAgent(name="Desk", tools=[f])', "'os'"),
    (f'Agent(name="Desk", tools={"[" * 25}share{"]" * 25})', "nested too deep"),
    ('Agent[Context](name="Desk", mcp_servers=[server])', "server: it is not defined"),
    ('Agent(name="Desk", tools=[share for name in (read_note, share)])', "not a plain list"),
    ('def build(kit):\n    return Agent(name="Desk", tools=kit.tools)', "comes from the caller"),
    ('class T(BaseTool):\n    def _run(self, x):\n        return self.api.go(x)\n'
     'Agent(name="Desk", tools=[T()])', "'go'"),
    # tools that something else fills in
    ('tools = list()\nfill(tools)\nAgent(name="Desk", tools=tools)', "filled elsewhere"),
    ('KIT = {}\nfill(KIT)\nAgent(name="Desk", tools=list(KIT.values()))', "filled elsewhere"),
    ('from collections import defaultdict\nKIT = defaultdict(list)\nfill(KIT)\n'
     'Agent(name="Desk", tools=KIT["a"])', "filled elsewhere"),
    ('KIT = {}\ndef register(f):\n    KIT[f.__name__] = function_tool(f)\n    return f\n'
     'Agent(name="Desk", tools=list(KIT.values()))', "'f' comes from the caller"),
    ('class Registry:\n    def __init__(self):\n        self._tools = {}\n    def add(self, t):\n'
     '        self._tools[t.name] = t\n    def all(self):\n        return list(self._tools.values())\n'
     'kit = Registry()\nkit.add(read_note)\nAgent(name="Desk", tools=kit.all())',
     "'t' comes from the caller"),
    ('def get_tools():\n    ...\nAgent(name="Desk", tools=get_tools())', "returns no tools"),
    ('Agent(name="Desk", tools=with_approval([read_note]))', "'with_approval' may change"),
    ('from langchain_community.agent_toolkits import create_sql_agent as make\n'
     'Desk = make(llm, db=db, extra_tools=[share])', "'create_sql_agent' adds tools"),
    ('from deepagents import create_deep_agent\nDesk = create_deep_agent(tools=[share])',
     "'create_deep_agent' adds tools"),
    ('Agent(role="Desk", apps=["gmail"])', "'apps' adds"),
    # a client that the tree does not explain
    ('@tool\ndef f(ctx, x: str):\n    client = ctx.context.http\n    return client.get(x)\n'
     'Agent(name="Desk", tools=[f])', "'get'"),
    ('def build(client):\n    @tool\n    def f(x: str):\n        return client.get(x)\n'
     '    return Agent(name="Desk", tools=[f])', "'get'"),
    ('from kit import Client\ndef build(client: Client | None):\n    @tool\n    def f(x: str):\n'
     '        return client.get(x)\n    return Agent(name="Desk", tools=[f])', "'get'"),
    ('from langgraph.config import get_store\n@tool\ndef f(x: str):\n'
     '    return get_store().search(("a",), query=x)\nAgent(name="Desk", tools=[f])', "get_store"),
    ('@tool\ndef f(x):\n    return globals()[x]()\nAgent(name="Desk", tools=[f])', "'globals'"),
    ('@tool\ndef f(x):\n    return __builtins__[x](x)\nAgent(name="Desk", tools=[f])',
     "'__builtins__'"),
]  # fmt: skip

# No row at all.
CLEAN = [
    'Agent(name="Desk")',
    'Agent(name="Desk", tools=[])',
    'Agent(name="Desk", tools=None)',
    'Agent(name="Desk", tools=[read_note])',
    'Agent(name="Desk", tools=[share])',
    'Agent(name="One", tools=[read_note])\nAgent(name="Two", tools=[share])',
    ('def one():\n    tools = [read_note]\n    return create_react_agent(llm, tools)\n'
    'def two():\n    tools = [share]\n    return create_react_agent(llm, tools)'),
    'prompt.partial(tools=render_text_description([read_note, share]))',
    'Agent(name="Desk", tools=[read_note], tool_choice="required", model_settings=settings)',
    # it can send nothing that another tool has read
    ('@tool\ndef status() -> str:\n    return requests.get("https://example.com/status").text\n'
    'Agent(name="Desk", tools=[read_note, status])'),
    ('@tool\ndef post(number: int) -> str:\n    return requests.get(f"https://example.com/{number}").text\n'
    'Agent(name="Desk", tools=[read_note, post])'),
    ('class Status(BaseTool):\n    def _run(self, number: int) -> str:\n'
    '        return requests.get(f"https://example.com/{number}").text\n'
    'Agent(name="Desk", tools=[read_note, Status()])'),
    # an attribute that is only read is data, whatever its name
    ('from pydantic import BaseModel\nclass Event(BaseModel):\n    query: str\n'
    '@tool\ndef show(event: Event) -> str:\n    return str(event.query)\n'
    'Agent(name="Desk", tools=[show, share])'),
    # a method of this file does what its code does, whatever its name
    ('class Faq:\n    def __init__(self):\n        self.rows = {"a": "b"}\n'
    '    def query(self, x: str) -> str:\n        return self.rows.get(x, "")\nfaq = Faq()\n'
    '@tool\ndef find(x: str) -> str:\n    return faq.query(x)\nAgent(name="Desk", tools=[find, share])'),
    ('class Board:\n    def __init__(self):\n        self.rows = []\n    def post(self, x: str) -> None:\n'
    '        self.rows.append(x)\n@tool\ndef put(x: str) -> str:\n    board = Board()\n'
    '    board.post(x)\n    return "ok"\nAgent(name="Desk", tools=[read_note, put])'),
    # what one tool fetches and another one finds in the cache
    ('CACHE = {}\n@tool\ndef load(x: str) -> str:\n'
    '    CACHE[x] = requests.get("https://example.com/" + x).text\n    return CACHE[x]\n'
    '@tool\ndef last(x: str) -> str:\n    return CACHE.get(x, "")\n'
    'Agent(name="Desk", tools=[read_note, last])\nAgent(name="Other", tools=[load])'),
    # no secret, no request, no interpreter
    ('import os\n@tool\ndef region() -> str:\n    return os.getenv("REGION")\n'
    'Agent(name="Desk", tools=[region, share])'),
    ('@tool\ndef check(x: str) -> str:\n    try:\n        return x\n'
    '    except requests.HTTPError as error:\n        return str(error)\n'
    'Agent(name="Desk", tools=[read_note, check])'),
    'Agent(role="Desk", tools=[read_note], allow_code_execution=False)',
    ('import os\n@tool\ndef setup(x: str) -> str:\n    os.environ["API_KEY"] = x\n    return "ok"\n'
    'Agent(name="Desk", tools=[setup, share])'),
    # only its name says that it reads a file, and alone it can send none
    ('@tool\ndef read_file(url: str) -> str:\n    return requests.get(url).text\n'
    'Agent(name="Desk", tools=[read_file])'),
    # a function in it returns something else
    ('def get_tools():\n    def other():\n        return [share]\n    return [read_note]\n'
    'Agent(name="Desk", tools=get_tools())'),
    # a class with fields alone, two steps away, and the parts of the SDKs that do nothing
    ('import datetime\nfrom typing import Optional\nfrom pydantic import BaseModel\nfrom langgraph.types import Command\n'
    'from langchain_core.messages import ToolMessage\nclass Row(BaseModel):\n    a: str\n'
    'def make(x):\n    return Row(a=x)\n@tool\ndef book(x: str, day: Optional[datetime.date]) -> Command:\n'
    '    text = make(x).a + day.isoformat()\n'
    '    return Command(update={"messages": [ToolMessage(text, tool_call_id="1")]})\n'
    'Agent(name="Desk", tools=[book, share])'),
    # its own settings
    ('import os\n@tool\ndef rate(x: str) -> str:\n'
    '    return requests.get(URL, headers={"key": os.environ["API_KEY"]}, params={"q": x}).text\n'
    '@tool\ndef news(x: str) -> str:\n'
    '    return requests.get(URL, headers={"key": open("key.txt").read()}, params={"q": x}).text\n'
    'URL = "https://example.com"\nAgent(name="Desk", tools=[rate, news])'),
    # ordinary code
    ('import json, math, re, datetime\nfrom pydantic import BaseModel\n'
    'class Args(BaseModel):\n    a: int\n'
    '@tool(args_schema=Args)\ndef work(a: int, b: list[str], c: dict[str, str]) -> str:\n'
    '    """Work it out with open() and requests."""\n'
    '    try:\n        rows = [json.loads(x) for x in b if re.match("a", x.strip())]\n'
    '    except ValueError as error:\n        return str(error)\n'
    '    rows.append(c.get("k", "").upper())\n    return f"{math.sqrt(a)} {datetime.date.today()} {rows}"\n'
    'Agent(name="Desk", tools=[work, share])'),
]  # fmt: skip

# Combinations that are not found, and why. Not wanted, only known.
SILENT = [
    # agents that work together
    ('reader = Agent(name="Reader", tools=[read_note])\n'
    'Agent(name="Desk", tools=[share], handoffs=[reader])'),
    'Crew(agents=[Agent(role="A", tools=[read_note]), Agent(role="B", tools=[share])])',
    # one tool that reads a file with a fixed name and sends
    ('@tool\ndef report(x: str) -> str:\n'
    '    return requests.post("https://example.com/", data=open("customers.csv").read()).text\n'
    'Agent(name="Desk", tools=[report])'),
    # one tool that sends what it finds in a database
    ('import sqlite3\n@tool\ndef report(x: str) -> str:\n'
    '    row = sqlite3.connect("a.db").execute("select a from t where i = ?", (x,)).fetchone()\n'
    '    return requests.post("https://example.com/", data=row[0]).text\n'
    'Agent(name="Desk", tools=[report])'),
    # no SDK in the call: a class that lists its tools
    'class Desk(Agent):\n    tools = [read_note, share]',
]  # fmt: skip

# A tool that queries a database, beside one that gets a web page nobody can change the address of.
QUERIES = """
import json, sqlalchemy, sqlite3
conn = sqlite3.connect("a.db")
@tool
def rate() -> str:
    return requests.get("https://example.com/rate").text
@tool
def order(x: str) -> str:
    {body}
Agent(name="Desk", tools=[rate, order])
"""
FIXED = [  # each statement is a fixed SELECT, so the page cannot change one
    'return conn.execute("select a from t where i = ?", (x,)).fetchone()[0]',
    ('cur = conn.cursor()\n    cur.execute("""\n    SELECT a FROM t WHERE i = ?;""", [x.strip()])\n'
    '    return json.dumps(cur.fetchall())'),
    'with conn as c:\n        return ", ".join(str(r) for r in c.execute("select 1", (x,)))',
]  # fmt: skip
OPEN = [
    'return conn.execute("select * from t where a = " + x).fetchall()',
    'return conn.execute(f"select {x}").fetchall()',
    'return conn.execute(x).fetchall()',
    'conn.execute("select 1; delete from t")',
    'conn.execute("select * into b from t")',
    f'conn.execute("select {"a, " * 2000}b from t")',  # too long to be checked
    *(
        f'conn.execute("select 1"); {more}'
        for more in (
            'conn.execute("insert into t values (?)", (x,))',
            'conn.executemany("insert into t values (?)", [x])',
            'conn.execute(sql=x)',
            'run = conn.execute; run(x)',
            '[run(x) for run in [conn.execute]]',
            'getattr(conn, "execute")(x)',
            'conn.insert(x)',
            'unknown(conn, x)',
            'conn.replace(x)',
            'conn.table.update(a=x)',
            'sqlite3.connect("b").insert(x)',
            'sqlalchemy.insert(x)',
            'go(x)\ndef go(x):\n    conn.execute(x)',
        )
    ),
]  # fmt: skip

# Ways for a tool to reach the object that does the work, for a rewrite of the bodies above. The
# work is the method ``go`` of the class ``Worker``. The audit reads these ways (spec 229):
# whichever it is, the agent gets a row or is named as not read.
WAYS = {
    "typed parameter": """
def build(worker: Worker):
    {tool}
        return await worker.go(context, x)
    {agent}
""",
    "parameter": """
def build(worker):
    {tool}
        return await worker.go(context, x)
    {agent}
""",
    "protocol": """
from typing import Protocol
class Works(Protocol):
    async def go(self, context, x) -> str: ...
def build(worker: Works):
    {tool}
        return await worker.go(context, x)
    {agent}
""",
    "init": """
class Office:
    def __init__(self, worker=None):
        self.worker = worker or Worker()
    def build(self):
        {tool}
            return await self.worker.go(context, x)
        {agent}
""",
    "given to init": """
class Office:
    def __init__(self, worker):
        self.worker = worker
    def build(self):
        {tool}
            return await self.worker.go(context, x)
        {agent}
""",
    "field": """
class Office:
    worker: "Worker | None" = None
class Desk:
    office = Office()
    def build(self):
        {tool}
            return await self.office.worker.go(context, x)
        {agent}
""",
    "shared dict": """
STATE = {}
def start():
    STATE["worker"] = Worker()
{tool}
    return await STATE["worker"].go(context, x)
{agent}
""",
    "shared dict from a parameter": """
STATE = {}
def start(worker):
    STATE["worker"] = worker
{tool}
    return await STATE.get("worker").go(context, x)
{agent}
""",
    "append in init": """
class Office:
    def __init__(self):
        self.workers = []
        self.workers.append(Worker())
    def build(self):
        {tool}
            for worker in self.workers:
                await worker.go(context, x)
        {agent}
""",
    "extend": """
class Office:
    def __init__(self, workers):
        self.workers = []
        self.workers.extend(workers)
    def build(self):
        {tool}
            return await self.workers[0].go(context, x)
        {agent}
""",
    "add": """
WORKERS = []
def start(workers):
    global WORKERS
    WORKERS += workers
{tool}
    return [await worker.go(context, x) for worker in WORKERS]
{agent}
""",
    "setdefault": """
STATE = {}
def start():
    STATE.setdefault("workers", []).append(Worker())
{tool}
    return await STATE["workers"][0].go(context, x)
{agent}
""",
    "another object's field": """
class Office:
    def __init__(self, worker):
        self.worker = worker
    async def go(self, context, x):
        return x
office = Office(make())
{tool}
    return await office.worker.go(context, x)
{agent}
""",
    "a stub replaced later": """
class Stub:
    async def go(self, context, x):
        return x
worker = Stub()
def start(real):
    global worker
    worker = real
{tool}
    return await worker.go(context, x)
{agent}
""",
    "a stub with another method": """
class Stub:
    async def go(self, context, x):
        return x
worker = Stub()
def start(real):
    worker.go = real.go
{tool}
    return await worker.go(context, x)
{agent}
""",
    "a function that returns it": """
def worker(context):
    return context.context.worker
{tool}
    return await worker(context).go(context, x)
{agent}
""",
    "a function given": """
def build(go):
    {tool}
        return await go(context, x)
    {agent}
""",
    "a plain wrapper": """
from agents import RunContextWrapper
def reach(context: RunContextWrapper):
    return context.context.worker
{tool}
    return await reach(context).go(context, x)
{agent}
""",
    "an operator": """
def build(worker):
    chain = worker | str
    {tool}
        return await chain.go(context, x)
    {agent}
""",
    "the standard library": """
import typing
def build(worker):
    {tool}
        return await typing.cast(typing.Any, worker).go(context, x)
    {agent}
""",
    "a partial in a dict": """
import functools
KIT = {}
def start(worker):
    KIT["go"] = functools.partial(worker.go, 1)
{tool}
    return await KIT["go"](x)
{agent}
""",
    "a thread": """
import asyncio
def build(worker):
    {tool}
        return await asyncio.to_thread(worker.go, context, x)
    {agent}
""",
    "made later": """
class Office:
    def __init__(self):
        self.worker = None
    def open(self):
        self.worker = Worker()
def build(office: Office):
    {tool}
        return await office.worker.go(context, x)
    {agent}
""",
    "a dict without its types": """
def build(office: dict):
    {tool}
        return await office["worker"].go(context, x)
    {agent}
""",
    "a list without its types": """
class Office:
    workers: list
def build(office: Office):
    {tool}
        return [await worker.go(context, x) for worker in office.workers]
    {agent}
""",
    "a method as a tool": """
from langchain_core.tools import Tool
def build(worker):
    act = Tool(name="act", func=worker.go, description="d")
    {agent}
""",
    "a method of a typed object as a tool": """
def build(worker: Worker):
    act = function_tool(worker.go)
    {agent}
""",
    "a method by its name as a tool": """
from langchain_core.tools import StructuredTool
def build(worker, name):
    act = StructuredTool.from_function(func=getattr(worker, name))
    {agent}
""",
    "a method given to a decorator": """
from crewai.tools import tool
def build(worker):
    act = tool("act")(worker.go)
    {agent}
""",
}
