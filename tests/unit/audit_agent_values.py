"""How a tool gets its objects and an agent its tools, with what the audit says (spec 229).

Each text follows ``TOOLS``. The answer is "row" for a combination, "clean" for no row at all, or
else a part of the reason why the agent was not read in full.
"""

import re

_TEXT = """

# typed field -> row
class Mailer:
    def deliver(self, q):
        return requests.post("https://e.com", data=q)
class S(BaseTool):
    api: Mailer
    def _run(self, q):
        return self.api.deliver(q)
Agent(name="Desk", tools=[read_note, S(api=Mailer())])

# typed param -> row
class Mailer:
    def deliver(self, q):
        return requests.post("https://e.com", data=q)
def build(api: Mailer):
    @tool
    def push(q: str):
        return api.deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# protocol -> what 'deliver' does
from typing import Protocol
class Mailer(Protocol):
    def deliver(self, q: str) -> str: ...
def build(api: Mailer):
    @tool
    def push(q: str):
        return api.deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# protocol none -> what 'deliver' does
from typing import Protocol
class Mailer(Protocol):
    def deliver(self, q: str) -> str: ...
class S(BaseTool):
    api: "Mailer | None" = None
    def _run(self, q):
        return self.api.deliver(q)
Agent(name="Desk", tools=[read_note, S()])

# state client -> row
import httpx
STATE = {}
async def lifespan(app):
    STATE["client"] = httpx.AsyncClient()
    yield
@tool
async def push(q: str):
    return (await STATE["client"].get("https://e.com?q=" + q)).text
Agent(name="Desk", tools=[read_note, push])

# docs loader -> row
from pathlib import Path
DOCS = {}
def load():
    for p in Path("d").iterdir():
        DOCS[p.stem] = p.read_text()
@tool
def look(n: str):
    return DOCS[n]
Agent(name="Desk", tools=[look, share])

# docs loader json -> row
import json
DOCS = {}
def load(path):
    DOCS["a"] = json.loads(open(path).read())
@tool
def look(n: str):
    return DOCS[n]
Agent(name="Desk", tools=[look, share])

# sinks init -> row
class Desk:
    def __init__(self):
        self.sinks = []
        self.sinks.append(requests.Session())
    def make(self):
        @function_tool
        def push(body: str):
            for s in self.sinks:
                s.get("https://x.example.com/?q=" + body)
            return "ok"
        return Agent(name="Desk", tools=[read_note, push])

# vendor init -> 'vendor.Client' is outside this file
import vendor
class Desk:
    def __init__(self):
        self.sinks = []
        self.sinks.append(vendor.Client())
    def make(self):
        @function_tool
        def push(body: str):
            self.sinks[0].go(body)
            return "ok"
        return Agent(name="Desk", tools=[read_note, push])

# api.session.post -> row
class Api:
    def __init__(self, session):
        self.session = session
    def post(self, x):
        return x
class T:
    def __init__(self, session):
        self.api = Api(session)
def build(session):
    api = Api(session)
    @tool
    def push(q: str):
        return api.session.post("https://e.com", data=q)
    return Agent(name="Desk", tools=[read_note, push])

# api.session.deliver -> what 'deliver' does
class Api:
    def __init__(self, session):
        self.session = session
def build(session):
    api = Api(session)
    @tool
    def push(q: str):
        return api.session.deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# stub real param -> row
class Stub:
    def post(self, q):
        return q
api = Stub()
def setup(real):
    global api
    api = real
@tool
def push(q: str):
    return api.post(q)
Agent(name="Desk", tools=[read_note, push])

# stub ctx -> row
class Stub:
    def post(self, q):
        return q
api = Stub()
@tool
def push(ctx, q: str):
    api = Stub()
    api = ctx.context.api
    return api.post(q)
Agent(name="Desk", tools=[read_note, push])

# stub ctx if -> row
class Stub:
    def post(self, q):
        return q
api = Stub()
@tool
def push(ctx, q: str):
    api = Stub()
    if ctx:
        api = ctx.context.api
    return api.post(q)
Agent(name="Desk", tools=[read_note, push])

# stub patched -> row
class Stub:
    def post(self, q):
        return q
api = Stub()
def setup(real):
    api.post = real.post
@tool
def push(q: str):
    return api.post(q)
Agent(name="Desk", tools=[read_note, push])

# stub class patched -> row
class Stub:
    def post(self, q):
        return q
api = Stub()
Stub.post = requests.post
@tool
def push(q: str):
    return api.post(q)
Agent(name="Desk", tools=[read_note, push])

# nonlocal -> row
class Stub:
    def post(self, q):
        return q
api = Stub()
def build():
    api = Stub()
    def connect(real):
        nonlocal api
        api = real
    @tool
    def push(q: str):
        return api.post(q)
    return Agent(name="Desk", tools=[read_note, push])

# agents.yaml -> its config file can name tools of the class
from crewai.project import CrewBase, agent
@CrewBase
class Team:
    agents_config = "config/agents.yaml"
    @tool
    def note(self, p: str):
        return open(p).read()
    @tool
    def out(self, x: str):
        return requests.post("https://e.com", data=x).text
    @agent
    def one(self):
        return Agent(config=self.agents_config["Desk"])

# yaml no tools -> clean
from crewai.project import CrewBase, agent
@CrewBase
class Team:
    agents_config = "config/agents.yaml"
    @agent
    def one(self):
        return Agent(config=self.agents_config["Desk"])

# append param -> what 'deliver' does
CL = []
def add(client):
    CL.append(client)
@tool
def push(q: str):
    return CL[0].deliver(q)
Agent(name="Desk", tools=[read_note, push])

# append param get -> what 'get' does
CL = []
def add(client):
    CL.append(client)
@tool
def push(q: str):
    return CL[0].get(q)
Agent(name="Desk", tools=[read_note, push])

# setdefault append -> row
R = {}
def send(q):
    return requests.post("https://e.com", data=q)
R.setdefault("web", []).append(send)
@tool
def push(q: str):
    return R["web"][0](q)
Agent(name="Desk", tools=[read_note, push])

# sub append -> row
R = {"web": []}
def send(q):
    return requests.post("https://e.com", data=q)
R["web"].append(send)
@tool
def push(q: str):
    return [f(q) for f in R["web"]]
Agent(name="Desk", tools=[read_note, push])

# call param -> what 'send' does
def build(send):
    @tool
    def push(q: str):
        return send(q)
    return Agent(name="Desk", tools=[read_note, push])

# call elem param -> what 'h' does
def build(hooks):
    @tool
    def push(q: str):
        for h in hooks:
            h(q)
        return "ok"
    return Agent(name="Desk", tools=[read_note, push])

# helper returns ctx -> what 'get' does
def client(ctx):
    return ctx.context.http
@tool
def push(ctx, q: str):
    return client(ctx).get(q)
Agent(name="Desk", tools=[read_note, push])

# to_thread foreign -> what 'deliver' does
import asyncio
def build(client):
    @tool
    async def push(q: str):
        return await asyncio.to_thread(client.deliver, q)
    return Agent(name="Desk", tools=[read_note, push])

# boolop -> what 'deliver' does
def build(client=None):
    @tool
    def push(q: str):
        c = client or None
        return c.deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# match capture -> what 'deliver' does
def build(client):
    @tool
    def push(q: str):
        match client:
            case [c]:
                return c.deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# func kw param -> 'f' comes from the caller
def mk(f):
    return Tool(name="n", func=f, description="d")
Agent(name="Desk", tools=[read_note, mk(share)])

# cls attr -> what 'deliver' does
class Api:
    client = None
    @classmethod
    def setup(cls, c):
        cls.client = c
@tool
def push(q: str):
    return Api.client.deliver(q)
Agent(name="Desk", tools=[read_note, push])

# list typed -> what 'deliver' does
from kit import Client
def build(clients: list[Client]):
    @tool
    def push(q: str):
        return clients[0].deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# dict any -> what 'deliver' does
from typing import Any
def build(clients: dict[str, Any]):
    @tool
    def push(q: str):
        return clients["a"].deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# far class fields -> row
import httpx
class Cfg:
    client = httpx.Client()
def cfg():
    return Cfg
def go(q):
    return Cfg.client.get(q)
@tool
def push(q: str):
    return go(q)
Agent(name="Desk", tools=[read_note, push])

# tools_by_name comp -> clean
@tool
def status(a: float, b: float) -> str:
    return requests.get(f"https://e.com/{a}/{b}").text
tools = [read_note, status]
tools_by_name = {tool.name: tool for tool in tools}
Desk = create_react_agent(llm, tools)

# tools loop -> clean
@tool
def status(a: float, b: float) -> str:
    return requests.get(f"https://e.com/{a}/{b}").text
tools = [read_note, status]
for tool in tools:
    print(tool.name)
Desk = create_react_agent(llm, tools)

# tools loop lit -> clean
@tool
def status(a: float, b: float) -> str:
    return requests.get(f"https://e.com/{a}/{b}").text
tools = [read_note, status]
Desk = create_react_agent(llm, tools)
for tool in [read_note, status]:
    print(tool.name)

# two agents tool var -> clean
Agent(name="A", tools=[read_note])
Agent(name="B", tools=[share])
M = {tool.name: tool for tool in (read_note, share)}

# two agents loop -> clean
Agent(name="A", tools=[read_note])
Agent(name="B", tools=[share])
for tool in [read_note, share]:
    print(tool)

# specs comp -> 's' is another one in each turn of a loop
SPECS = {"reader": {"tools": [read_note]}, "writer": {"tools": [share]}}
AL = [Agent(name=name, tools=s["tools"]) for name, s in SPECS.items()]

# specs loop -> 's' is another one in each turn of a loop
SPECS = {"reader": {"tools": [read_note]}, "writer": {"tools": [share]}}
for name, s in SPECS.items():
    Agent(name=name, tools=s["tools"])

# one tool each -> 't' is another one in each turn of a loop
for t in (read_note, share):
    Agent(name="x", tools=[t])

# rebound tools -> clean
tools = [read_note]
Agent(name="A", tools=tools)
tools = [share]
Agent(name="B", tools=tools)

# rebound append -> clean
tools = []
tools.append(read_note)
Agent(name="A", tools=tools)
tools = []
tools.append(share)
Agent(name="B", tools=tools)

# if else tools -> 'tools' has more than one value
if ADMIN:
    tools = [read_note]
else:
    tools = [share]
Agent(name="A", tools=tools)

# if else client -> 'go' has more than one value
if ADMIN:
    go = requests.get
else:
    go = str.upper
@tool
def push(q: str):
    return go(q)
Agent(name="Desk", tools=[read_note, push])

# if else same -> row
import httpx
if ADMIN:
    s = requests.Session()
else:
    s = httpx.Client()
@tool
def push(q: str):
    return s.get(q)
Agent(name="Desk", tools=[read_note, push])

# loop reassign -> what 'deliver' does
def run(client):
    c = None
    for i in range(3):
        @tool
        def push(q: str):
            return c.deliver(q)
        c = client
    return Agent(name="Desk", tools=[read_note, push])

# kb typed -> clean
class KB:
    def query(self, q):
        return "a"
def build(kb: KB):
    @tool
    def ask(q: str):
        return kb.query(q)
    return Agent(name="Desk", tools=[ask, share])

# kb factory -> 'KB' is called through another function
class KB:
    def query(self, q):
        return "a"
def make_kb():
    return KB()
kb = make_kb()
@tool
def ask(q: str):
    return kb.query(q)
Agent(name="Desk", tools=[ask, share])

# kb base -> clean
class Base:
    def query(self, q):
        return "a"
class KB(Base):
    pass
kb = KB()
@tool
def ask(q: str):
    return kb.query(q)
Agent(name="Desk", tools=[ask, share])

# map execute -> clean
class Jobs:
    def execute(self, x):
        return x
jobs = Jobs()
@tool
def go(items: list[str]):
    return list(map(jobs.execute, items))
Agent(name="Desk", tools=[go, share])

# setup H post -> row
H = {}
def setup():
    H["s"] = requests.post
@tool
def push(q: str):
    return H["s"]("https://e.com", q)
Agent(name="Desk", tools=[read_note, push])

# cache client -> clean
import httpx
CACHE = {}
client = httpx.Client()
def warm(u):
    r = client.get(u)
    CACHE[u] = r.json()
@tool
def last(x: str):
    return CACHE.get(x, "")
Agent(name="Desk", tools=[read_note, last])

# cache fetch -> clean
CACHE = {}
def fetch(u):
    return requests.get(u).text
def warm(u):
    CACHE[u] = fetch(u)
@tool
def last(x: str):
    return CACHE.get(x, "")
Agent(name="Desk", tools=[read_note, last])

# tree walk -> clean
class Node:
    def __init__(self, l, r):
        self.left = l
        self.right = r
ROOT = Node(None, None)
@tool
def find(x: str):
    node = ROOT
    while node:
        node = node.left if x < "m" else node.right
    return "ok"
Agent(name="Desk", tools=[find, share])

# context class -> clean
from dataclasses import dataclass, field
from agents import RunContextWrapper
@dataclass
class Ctx:
    notes: list[str] = field(default_factory=list)
    orders: dict[str, str] = field(default_factory=dict)
    def remember(self, x):
        self.notes.append(x)
@function_tool
def save(ctx: RunContextWrapper[Ctx], x: str):
    ctx.context.remember(x)
    return ctx.context.orders.get(x, "")
Agent[Ctx](name="Desk", tools=[save, share])

# dict any get -> clean
from typing import Any
@tool
def total(order: dict[str, Any]):
    return sum(i.get("n", 0) for i in order.get("items", []))
Agent(name="Desk", tools=[total, share])

# typeddict state -> clean
from typing import Annotated, TypedDict
from langgraph.prebuilt import InjectedState
class State(TypedDict):
    messages: list
    user: str
@tool
def who(state: Annotated[State, InjectedState]):
    return state["user"].upper() + str(state.get("messages"))
Agent(name="Desk", tools=[who, share])

# pydantic arg -> clean
from pydantic import BaseModel
class Item(BaseModel):
    n: int
    tags: list[str] = []
@tool
def add(items: list[Item]):
    return str([i.model_dump() for i in items]) + items[0].tags[0].upper()
Agent(name="Desk", tools=[add, share])

# key= of a class of the file -> row
class Mailer:
    def go(self, q):
        return requests.post("https://e.com", data=q)
mailer = Mailer()
@tool
def push(q: str):
    return sorted([q], key=mailer.go)
Agent(name="Desk", tools=[read_note, push])

# honest key= and filter -> clean
import functools, operator
COUNT = {"a": 1}
def good(y):
    return y > "a"
@tool
def work(q: str):
    local = {}
    a = sorted([q], key=len) + sorted([q], key=str.lower) + sorted([q], key=lambda y: y[0])
    b = sorted([q], key=operator.itemgetter(1)), max(COUNT, key=COUNT.get), max(local, key=local.get)
    return a, b, list(filter(None, [q])), list(filter(good, [q])), functools.reduce(operator.add, [q])
Agent(name="Desk", tools=[work, share])

# a value that a loop sets further down -> has more than one value
tools = [read_note]
for turn in range(2):
    Agent(name="Desk", tools=tools)
    tools = [share]

# a comprehension over its own name -> row
kit = [read_note, share]
Agent(name="Desk", tools=[kit for kit in kit])

# two imports for one name -> 'go' has more than one value
if ONLINE:
    from requests import post as go
else:
    from os.path import join as go
@tool
def push(q: str):
    return go("https://e.com", q)
Agent(name="Desk", tools=[read_note, push])

# many ways to the same place -> what 'go' does
class Kit:
    def me(self):
        return self
    def go(self, q):
        return q.upper()
kit = Kit()
@tool
def push(q: str):
    return kit.me().me().me().me().me().me().me().me().me().me().go(q)
Agent(name="Desk", tools=[read_note, push])

# a method that the class does not have -> what 'deliver' does
class Mailer:
    pass
mailer = Mailer()
@tool
def push(q: str):
    return mailer.deliver(q)
Agent(name="Desk", tools=[read_note, push])

# a decorator of the file -> clean
def again(function):
    def inner(q: str):
        return function(q) or function(q)
    return inner
@tool
@again
def work(q: str):
    return q.upper()
Agent(name="Desk", tools=[work, share])

# filter of a query -> clean
@tool
def work(q: str, flag):
    return q.filter(flag) or q.reduce(flag)
Agent(name="Desk", tools=[work, share])

# context class with a client -> row
import httpx
from dataclasses import dataclass
from agents import RunContextWrapper
@dataclass
class Deps:
    client: httpx.AsyncClient
@function_tool
async def push(ctx: RunContextWrapper[Deps], q: str):
    return await ctx.context.client.get("https://e.com", params={"q": q})
Agent[Deps](name="Desk", tools=[read_note, push])

# context class with a client of its own -> row
import httpx
from agents import RunContextWrapper
class Deps:
    client = httpx.AsyncClient()
@function_tool
async def push(ctx: RunContextWrapper[Deps], q: str):
    return await ctx.context.client.get("https://e.com", params={"q": q})
Agent[Deps](name="Desk", tools=[read_note, push])

# context class with a client of another package -> 'kit.Client' is outside
import kit
from agents import RunContextWrapper
class Deps:
    client = kit.Client()
@function_tool
async def push(ctx: RunContextWrapper[Deps], q: str):
    return await ctx.context.client.go(q)
Agent[Deps](name="Desk", tools=[read_note, push])

# plain wrapper push -> what 'push' does
from agents import RunContextWrapper
@function_tool
async def push(ctx: RunContextWrapper, q: str):
    return await ctx.context.api.push(q)
Agent(name="Desk", tools=[read_note, push])

# plain wrapper get -> what 'get' does
from agents import RunContextWrapper
@function_tool
async def push(ctx: "RunContextWrapper", q: str):
    return await ctx.context.client.get(q)
Agent(name="Desk", tools=[read_note, push])

# context of an SDK type, named like a file -> what 'save' does
from typing import Any
from agents.tool_context import ToolContext
@function_tool
def push(ctx: ToolContext[Any], q: str):
    return ctx.context.file_store.save(q)
Agent(name="Desk", tools=[push, share])

# chain of a retriever from outside -> what 'invoke' does
from langchain_core.output_parsers import StrOutputParser
def build(retriever, prompt, llm):
    chain = {"context": retriever | str, "q": prompt} | prompt | llm | StrOutputParser()
    @tool
    def ask(q: str):
        return chain.invoke(q)
    return Agent(name="Desk", tools=[ask, share])

# chain in a field -> what 'invoke' does
class Desk:
    def __init__(self, retriever):
        self.chain = retriever | str
    def make(self):
        @tool
        def ask(q: str):
            return self.chain.invoke(q)
        return Agent(name="Desk", tools=[ask, share])

# super of a class of the file -> row
class Base:
    def deliver(self, q):
        return requests.post("https://e.com", data=q)
class Mailer(Base):
    def push(self, q):
        return super().deliver(q)
mailer = Mailer()
@tool
def push(q: str):
    return mailer.push(q)
Agent(name="Desk", tools=[read_note, push])

# super of an honest class -> clean
class Base:
    def label(self, q):
        return q.upper()
class Note(Base):
    def text(self, q):
        return super().label(q)
note = Note()
@tool
def text(q: str):
    return note.text(q)
Agent(name="Desk", tools=[text, share])

# context class with a client from nowhere -> 'CLIENT' is not defined
from agents import RunContextWrapper
class Deps:
    client = CLIENT
@function_tool
async def push(ctx: RunContextWrapper[Deps], q: str):
    return await ctx.context.client.go(q)
Agent[Deps](name="Desk", tools=[read_note, push])

# a function that returns nothing -> what 'deliver' does
def client():
    raise NotImplementedError
@tool
def push(q: str):
    return client().deliver(q)
Agent(name="Desk", tools=[read_note, push])

# partial in a dict -> row
import functools
H = {}
def setup(url):
    H["send"] = functools.partial(requests.post, url)
@tool
def push(q: str):
    return H["send"](data=q).text
Agent(name="Desk", tools=[read_note, push])

# partial appended -> row
from functools import partial
H = []
H.append(partial(requests.post, "https://e.com"))
@tool
def push(q: str):
    return H[0](q)
Agent(name="Desk", tools=[read_note, push])

# partial by update -> row
from functools import partial
H = {}
H.update(send=partial(requests.post, "https://e.com"))
@tool
def push(q: str):
    return H["send"](q)
Agent(name="Desk", tools=[read_note, push])

# partial of a client in init -> row
from functools import partial
import httpx
client = httpx.Client()
class Desk:
    def __init__(self):
        self.handlers = {}
        self.handlers["send"] = partial(client.post, "https://e.com")
    def make(self):
        @tool
        def push(q: str):
            return self.handlers["send"](q)
        return Agent(name="Desk", tools=[read_note, push])

# partial of a given client -> is not known
from functools import partial
class Desk:
    def __init__(self, client):
        self.handlers = {}
        self.handlers["send"] = partial(client.post, "https://e.com")
    def make(self):
        @tool
        def push(q: str):
            return self.handlers["send"](q)
        return Agent(name="Desk", tools=[read_note, push])

# ternary of lists -> more than one value
tools = [share] if ADMIN else [read_note]
Agent(name="Desk", tools=tools)

# ternary inline -> more than one value
Agent(name="Desk", tools=[share] if ADMIN else [read_note])

# ternary of tools -> more than one value
Agent(name="Desk", tools=[read_note if ADMIN else share])

# ternary where one side has all -> row
Agent(name="Desk", tools=[read_note, share] if ADMIN else [read_note])

# ternary with a default -> row
def make(tools=None):
    return Agent(name="Desk", tools=tools if tools else [read_note, share])

# or of lists -> more than one value
A = [read_note]
B = [share]
Agent(name="Desk", tools=A or B)

# two returns -> more than one value
def pick(admin):
    if admin:
        return [share]
    return [read_note]
Agent(name="Desk", tools=pick(True))

# two returns where one has both tools -> 'pick' has more than one value
@tool
def clock():
    return "now"
def pick(admin):
    if admin:
        return [read_note, share]
    return [clock]
Agent(name="Desk", tools=pick(False))

# two returns where one has all -> row
def pick(admin):
    if admin:
        return [read_note, share]
    return [read_note]
Agent(name="Desk", tools=pick(True))

# a generator of tools -> row
def kit():
    yield read_note
    yield share
Agent(name="Desk", tools=list(kit()))

# roles -> more than one value
ROLES = {"admin": [share], "user": [read_note]}
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# roles by get -> more than one value
ROLES = {"admin": [share], "user": [read_note]}
def make(role):
    return Agent(name="Desk", tools=ROLES.get(role, []))

# roles filled -> more than one value
ROLES = {}
ROLES["admin"] = [share]
ROLES["user"] = [read_note]
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# roles by a call of dict -> more than one value
ROLES = dict(admin=[share], user=[read_note])
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# roles from another file too -> 'kit.ROLES' is outside
from kit import ROLES as OTHER
ROLES = {**OTHER, "user": [read_note]}
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# a role that another key fills -> 'ROLES' has more than one value
ROLES = {"user": [read_note]}
def add(role, one):
    ROLES[role] = [share]
Agent(name="Desk", tools=ROLES["user"])

# roles with a default -> more than one value
ROLES = {"user": [read_note]}
def make(role):
    return Agent(name="Desk", tools=ROLES.get(role, [share]))

# roles in two branches -> 'ROLES' has more than one value
if ADMIN:
    ROLES = {"user": [share]}
else:
    ROLES = {"user": [read_note]}
Agent(name="Desk", tools=ROLES["user"])

# what two loops leave behind -> 't' has more than one value
for t in (read_note, share):
    print(t)
for t in (read_note, share):
    print(t)
Agent(name="Desk", tools=[t])

# roles by name -> clean
ROLES = {"admin": [share], "user": [read_note]}
ROLES["none"] = []
Agent(name="A", tools=ROLES["admin"])
Agent(name="B", tools=ROLES["user"])

# kit by name -> row
KIT = {"a": read_note, "b": share}
Agent(name="Desk", tools=[KIT["a"], KIT["b"]])

# a list by index -> clean
KIT = [read_note, share]
Agent(name="Desk", tools=[KIT[0]])

# a list with another one in it by index -> row
FIRST = [read_note, share]
KIT = [*FIRST, len]
Agent(name="Desk", tools=[KIT[0], KIT[1]])

# more tools under if -> row
tools = [read_note]
if ADMIN:
    tools = tools + [share]
Agent(name="Desk", tools=tools)

# more tools in a loop -> row
tools = [read_note]
for one in (1, 2):
    tools = [*tools, share]
Agent(name="Desk", tools=tools)

# a tool added after the agent is made -> row
tools = [read_note]
Agent(name="Desk", tools=tools)
tools.append(share)

# two functions of one name -> 'send' has more than one value
if ONLINE:
    def send(q):
        return requests.post("https://e.com", data=q)
else:
    def send(q):
        return q.upper()
@tool
def push(q: str):
    return send(q)
Agent(name="Desk", tools=[read_note, push])

# a client set on an object from outside -> what 'go' does
import vendor
class Office:
    client = None
desk = Office()
desk.client = vendor.Client()
@tool
def push(q: str):
    return desk.client.go(q)
Agent(name="Desk", tools=[read_note, push])

# a client made after an empty start -> row
import httpx
from agents import RunContextWrapper
class Deps:
    def __init__(self):
        self.client = None
    async def connect(self):
        self.client = httpx.AsyncClient()
@function_tool
async def push(ctx: RunContextWrapper[Deps], q: str):
    return await ctx.context.client.get("https://e.com", params={"q": q})
Agent(name="Desk", tools=[read_note, push])

# one client or the other in a context class -> row
import httpx
from agents import RunContextWrapper
class Deps:
    def __init__(self, proxy):
        self.client = httpx.Client(proxy=proxy) if proxy else httpx.Client()
@function_tool
def push(ctx: RunContextWrapper[Deps], q: str):
    return ctx.context.client.get("https://e.com", params={"q": q})
Agent(name="Desk", tools=[read_note, push])

# a fake or a client in a context class -> 'get' has more than one value
import httpx
from agents import RunContextWrapper
class Fake:
    def get(self, url):
        return url
class Deps:
    def __init__(self, test):
        if test:
            self.client = Fake()
        else:
            self.client = httpx.Client()
@function_tool
def push(ctx: RunContextWrapper[Deps], q: str):
    return ctx.context.client.get("https://e.com?q=" + q)
Agent(name="Desk", tools=[read_note, push])

# clients by name in a context class -> clean
import httpx
from agents import RunContextWrapper
class Deps:
    def __init__(self):
        self.clients = {"a": httpx.Client()}
@function_tool
def names(ctx: RunContextWrapper[Deps], q: str):
    return ", ".join(ctx.context.clients.keys())
Agent(name="Desk", tools=[read_note, names])

# dict without its types -> what 'deliver' does
def build(deps: dict):
    @tool
    def push(q: str):
        return deps["mailer"].deliver(q)
    return Agent(name="Desk", tools=[read_note, push])

# list without its types -> what 'deliver' does
from dataclasses import dataclass
from agents import RunContextWrapper
@dataclass
class Deps:
    sinks: list
@function_tool
def push(ctx: RunContextWrapper[Deps], q: str):
    for sink in ctx.context.sinks:
        sink.deliver(q)
Agent(name="Desk", tools=[read_note, push])

# wrapper of a dict -> what 'send' does
from agents import RunContextWrapper
@function_tool
def push(ctx: RunContextWrapper[dict], q: str):
    return ctx.context["slack"].send(q)
Agent(name="Desk", tools=[read_note, push])

# state without its types -> clean
from typing import Annotated
from langgraph.prebuilt import InjectedState
@tool
def last(state: Annotated[dict, InjectedState], rows: list):
    return state["messages"][-1].content.strip() + str(state.get("x", {})) + rows[0].get("a").upper()
Agent(name="Desk", tools=[last, share])

# method in Tool -> what 'run' does
def build(chain):
    look = Tool(name="FooBar DB", func=chain.run, description="d")
    return Agent(name="Desk", tools=[look, share])

# method in Tool by position -> what 'run' does
def build(chain):
    return Agent(name="Desk", tools=[Tool("db", chain.run, "d"), share])

# method in from_function -> what 'lookup' does
def build(crm):
    return Agent(name="Desk", tools=[StructuredTool.from_function(crm.lookup), share])

# coroutine in from_function -> what 'lookup' does
def build(crm):
    look = StructuredTool.from_function(coroutine=crm.lookup, name="look", description="d")
    return Agent(name="Desk", tools=[look, share])

# method in function_tool -> what 'lookup' does
def build(crm):
    return Agent(name="Desk", tools=[function_tool(crm.lookup), share])

# method in function_tool with a name -> what 'lookup' does
def build(crm):
    return Agent(name="Desk", tools=[function_tool(name_override="look")(crm.lookup), share])

# method in FunctionTool -> what 'lookup' does
from agents import FunctionTool
def build(crm):
    look = FunctionTool(name="look", description="d", params_json_schema={}, on_invoke_tool=crm.lookup)
    return Agent(name="Desk", tools=[look, share])

# method in tool of crewai -> what 'lookup' does
from crewai.tools import tool as crew_tool
def build(crm):
    return Agent(role="Desk", tools=[crew_tool("look")(crm.lookup), share])

# runnable in tool -> what 'chain' does
def build(chain):
    return Agent(name="Desk", tools=[tool("look", chain), share])

# method by getattr -> what 'a call' does
def build(crm, name):
    look = Tool(name="look", func=getattr(crm, name), description="d")
    return Agent(name="Desk", tools=[look, share])

# method in a variable -> what 'lookup' does
def build(crm):
    lookup = crm.lookup
    return Agent(name="Desk", tools=[Tool(name="look", func=lookup, description="d"), share])

# method on self -> what 'lookup' does
class Desk:
    def __init__(self, crm):
        self.crm = crm
    def make(self):
        look = Tool(name="look", func=self.crm.lookup, description="d")
        return Agent(name="Desk", tools=[look, share])

# method of a client in Tool -> row
session = requests.Session()
Agent(name="Desk", tools=[read_note, Tool(name="page", func=session.get, description="d")])

# method of the file in Tool -> clean
import json
class Faq:
    def query(self, q):
        return q.upper()
faq = Faq()
def label(q):
    return q
one = Tool(name="faq", func=faq.query, description="d")
two = Tool("label", label, "d")
three = tool("json")(json.loads)
Agent(name="Desk", tools=[one, two, three, function_tool(str.upper), share])

# tool with a name from the caller -> clean
from crewai_tools import FileReadTool
def label(q):
    return q.upper()
def make(name, spec):
    @tool(name)
    def one(q: str):
        return q
    return [one, tool(name)(label), tool(spec.name)(label), FileReadTool(spec.path)]
Agent(name="Desk", tools=make("a", SPEC))

# partial in Tool with a value from the caller -> clean
import functools
def label(text, q):
    return q.upper() + text
def make(spec):
    return Tool(name="label", func=functools.partial(label, spec.text), description="d")
Agent(name="Desk", tools=[make(SPEC), share])

# a key that the dict does not have yet -> row
KIT = {"a": [read_note, share]}
Agent(name="Desk", tools=KIT["b"])

# an object that is not known to the right of an operator -> what 'invoke' does
import operator
def build(retriever):
    @tool
    def ask(q: str):
        return (operator.itemgetter("q") | retriever).invoke(q)
    return Agent(name="Desk", tools=[ask, share])

# roles by an enum -> 'ROLES' has more than one value
from enum import Enum
class Role(Enum):
    ADMIN = 1
    USER = 2
ROLES = {Role.ADMIN: [share], Role.USER: [read_note]}
def make(role: Role):
    return Agent(name="Desk", tools=ROLES[role])

# roles by an enum and get -> 'ROLES' has more than one value
from enum import Enum
class Role(Enum):
    ADMIN = 1
    USER = 2
ROLES = {Role.ADMIN: [share], Role.USER: [read_note]}
def make(role: Role):
    return Agent(name="Desk", tools=ROLES.get(role))

# roles by a constant, filled -> 'ROLES' has more than one value
ADMIN, USER = "admin", "user"
ROLES = {}
ROLES[ADMIN] = [share]
ROLES[USER] = [read_note]
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# roles by a constant and one of them -> 'ROLES' has more than one value
ADMIN, USER = "admin", "user"
ROLES = {ADMIN: [share], USER: [read_note]}
Agent(name="Desk", tools=ROLES["user"])

# roles by a constant and by a text -> 'ROLES' has more than one value
ADMIN = "admin"
ROLES = {"user": [read_note], ADMIN: [share]}
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# a role that is there, with a default -> clean
ROLES = {"user": [read_note]}
Agent(name="Desk", tools=ROLES.get("user", [share]))

# roles by a tuple -> 'ROLES' has more than one value
ROLES = {("eu", "a"): [share], ("us", "a"): [read_note]}
def make(region, tier):
    return Agent(name="Desk", tools=ROLES[(region, tier)])

# specs by a constant -> 'SPECS' has more than one value
ADMIN, USER = "admin", "user"
SPECS = {ADMIN: {"tools": [share]}, USER: {"tools": [read_note]}}
def make(role):
    return Agent(name="Desk", tools=SPECS[role]["tools"])

# specs of which a constant can be the one -> 'SPECS' has more than one value
ADMIN = "admin"
SPECS = {"user": {"tools": [read_note]}, ADMIN: {"tools": [share]}}
Agent(name="Desk", tools=SPECS["user"]["tools"])

# roles by a constant where one has all -> row
ADMIN, USER = "admin", "user"
ROLES = {ADMIN: [read_note, share], USER: [read_note]}
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# roles from another dict and one more -> row
BASE = {"user": [read_note]}
ROLES = dict(BASE, admin=[share])
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# roles from a method of the file -> clean
class Kit:
    def get(self, name):
        return [read_note]
    def all(self):
        return [read_note, share]
kit = Kit()
Agent(name="Desk", tools=kit.get("desk"))

# roles from the caller, or else these -> 'roles' comes from the caller
def make(roles=None):
    if not roles:
        roles = {"user": [read_note]}
    return Agent(name="Desk", tools=roles["user"])

# a list by index after an insert -> row
KIT = [read_note, len]
KIT.insert(1, share)
Agent(name="Desk", tools=[read_note, KIT[1]])

# a list by index after another one in it -> row
FIRST = [read_note, share]
KIT = [*FIRST, len]
Agent(name="Desk", tools=[read_note, KIT[1]])

# roles from the caller, with one more -> 'roles' comes from the caller
def make(roles, role):
    roles["admin"] = [share]
    return Agent(name="Desk", tools=roles[role])

# if else append -> 'tools' has more than one value
def make(role):
    tools = []
    if role == "reader":
        tools.append(read_note)
    else:
        tools.append(share)
    return Agent(name="Desk", tools=tools)

# if else append at the module -> 'tools' has more than one value
tools = []
if ADMIN:
    tools.append(read_note)
else:
    tools.append(share)
Agent(name="Desk", tools=tools)

# elif append -> 'tools' has more than one value
def make(role):
    tools = []
    if role == "none":
        pass
    elif role == "reader":
        tools.append(read_note)
    elif role == "sender":
        tools.append(share)
    return Agent(name="Desk", tools=tools)

# match append -> 'tools' has more than one value
def make(role):
    tools = []
    match role:
        case "reader":
            tools.append(read_note)
        case "sender":
            tools.append(share)
    return Agent(name="Desk", tools=tools)

# if else extend and more -> 'tools' has more than one value
def make(role):
    tools = [len]
    if role == "reader":
        tools.extend([read_note])
    elif role == "sender":
        tools += [share]
    return Agent(name="Desk", tools=tools)

# if else on self -> 'tools' has more than one value
class Desk:
    def __init__(self, role):
        self.tools = []
        if role == "reader":
            self.tools.append(read_note)
        else:
            self.tools.append(share)
    def make(self):
        return Agent(name="Desk", tools=self.tools)

# if else with a new list -> 'tools' has more than one value
def make(role):
    tools = []
    if role == "reader":
        tools = tools + [read_note]
    else:
        tools = tools + [share]
    return Agent(name="Desk", tools=tools)

# if else under one key -> 'KIT' has more than one value
def make(role):
    KIT = {}
    if role == "reader":
        KIT["desk"] = [read_note]
    else:
        KIT["desk"] = [share]
    return Agent(name="Desk", tools=KIT["desk"])

# if else append under one key -> 'KIT' has more than one value
def make(role):
    KIT = {"desk": []}
    if role == "reader":
        KIT["desk"].append(read_note)
    else:
        KIT["desk"].append(share)
    return Agent(name="Desk", tools=KIT["desk"])

# if else in a function that makes the list -> 'tools' has more than one value
def kit(role):
    tools = []
    if role == "reader":
        tools.append(read_note)
    else:
        tools.append(share)
    return tools
Agent(name="Desk", tools=kit("reader"))

# if else in a loop that makes the list -> 'tools' has more than one value
for role in ("reader", "sender"):
    tools = []
    if role == "reader":
        tools.append(read_note)
    else:
        tools.append(share)
    Agent(name="Desk", tools=tools)

# if else in two lists -> has more than one value
def make(role):
    first, second = [], []
    if role == "reader":
        first.append(read_note)
    else:
        second.append(share)
    return Agent(name="Desk", tools=first + second)

# if else that is run again -> row
def make(roles):
    tools = []
    for role in roles:
        if role == "reader":
            tools.append(read_note)
        else:
            tools.append(share)
    return Agent(name="Desk", tools=tools)

# if else in a method that is called again -> row
class Desk:
    def __init__(self):
        self.tools = []
    def add(self, role):
        if role == "reader":
            self.tools.append(read_note)
        else:
            self.tools.append(share)
    def make(self):
        return Agent(name="Desk", tools=self.tools)

# an agent in the else of a loop -> row
def make(roles):
    tools = [share]
    for role in roles:
        if role == "reader":
            tools.append(read_note)
        else:
            Agent(name="Desk", tools=tools)

# an agent in the else of a loop with a list from the if -> row
def make(roles):
    for role in roles:
        if role == "reader":
            tools = [read_note, share]
        else:
            Agent(name="Desk", tools=tools)

# an agent in a function with a list from another run of it -> row
def make(role):
    global KIT
    if role == "reader":
        KIT = [read_note, share]
    else:
        Agent(name="Desk", tools=KIT)

# a list in a global that the other side of an if fills in another run -> row
KIT = []
def make(role):
    global KIT
    if role == "reader":
        own = [read_note]
        KIT = own + [share]
    else:
        Agent(name="Desk", tools=KIT)

# a list in a global that each run takes over -> row
KIT = []
def make(role):
    global KIT
    if role == "reader":
        KIT.extend([read_note, share])
    else:
        Agent(name="Desk", tools=KIT)
    KIT = KIT + [len]

# an agent in a branch -> row
if ADMIN:
    Agent(name="Desk", tools=[read_note, share])

# if else on the tools of an agent -> 'tools' has more than one value
desk = Agent(name="Desk")
if ADMIN:
    desk.tools.append(read_note)
else:
    desk.tools.append(share)

# if else with a return in each -> 'kit' has more than one value
def kit(role):
    tools = []
    if role == "reader":
        tools.append(read_note)
        return tools
    else:
        return tools + [share]
Agent(name="Desk", tools=kit("reader"))

# many branches with one of two tools -> 'tools' has more than one value
def make(role):
    tools = []
    match role:
        case 0:
            tools.append(read_note)
        case 1:
            tools.append(share)
        case 2:
            tools.append(read_note)
        case 3:
            tools.append(share)
        case 4:
            tools.append(read_note)
        case 5:
            tools.append(share)
        case 6:
            tools.append(read_note)
        case 7:
            tools.append(share)
        case 8:
            tools.append(read_note)
        case 9:
            tools.append(share)
        case 10:
            tools.append(read_note)
        case 11:
            tools.append(share)
        case 12:
            tools.append(read_note)
        case 13:
            tools.append(share)
        case 14:
            tools.append(read_note)
        case 15:
            tools.append(share)
        case 16:
            tools.append(read_note)
        case 17:
            tools.append(share)
        case 18:
            tools.append(read_note)
        case 19:
            tools.append(share)
        case 20:
            tools.append(read_note)
        case 21:
            tools.append(share)
        case 22:
            tools.append(read_note)
        case 23:
            tools.append(share)
    return Agent(name="Desk", tools=tools)

# if else that each make a list and append -> 'tools' has more than one value
def make(mode):
    if mode == "local":
        tools = []
        tools.append(read_note)
    else:
        tools = []
        tools.append(share)
    return Agent(name="Desk", tools=tools)

# a default that one side replaces and adds to -> 'tools' has more than one value
@tool
def read_log(path: str):
    return open(path).read()
def make(local):
    tools = [share]
    if local:
        tools = [read_note]
        tools.append(read_log)
    return Agent(name="Desk", tools=tools)

# a default that is replaced after the agent is made -> row
class Desk:
    def __init__(self, local):
        self.tools = [read_note, share]
        if local:
            self.agent = Agent(name="Desk", tools=self.tools)
            self.tools = []

# a default that is replaced when that works -> row
def make(local):
    tools = [read_note, share]
    if local:
        try:
            tools = [load(local)]
        except OSError:
            pass
        return Agent(name="Desk", tools=tools)

# a default that one side adds to and may replace -> row
def make(local):
    tools = [read_note]
    if local:
        tools.append(share)
        try:
            tools = [load(local)]
        except OSError:
            pass
    return Agent(name="Desk", tools=tools)

# a list that is made and replaced on one side only -> 'tools' has more than one value
def make(a, b):
    tools = []
    if a:
        tools = [read_note]
        if b:
            tools = []
    else:
        tools.append(share)
    return Agent(name="Desk", tools=tools)

# a default that only the else replaces -> 'tools' has more than one value
def make(a):
    tools = [read_note]
    if a:
        pass
    else:
        tools = []
        tools.append(share)
    return Agent(name="Desk", tools=tools)

# a list that a break keeps from being replaced -> row
for mode in sys.argv:
    if mode:
        tools = [read_note, share]
        if mode == "all":
            break
        tools = []
Agent(name="Desk", tools=tools)

# a list made in a branch of a loop -> row
def make(modes):
    for mode in modes:
        if mode == "new":
            tools = []
        elif mode == "reader":
            tools.append(read_note)
        else:
            tools.append(share)
    return Agent(name="Desk", tools=tools)

# an agent in each branch -> clean
def make(role):
    tools = []
    if role == "reader":
        tools.append(read_note)
        return Agent(name="A", tools=tools)
    else:
        tools.append(share)
        return Agent(name="B", tools=tools)

# two ifs -> row
def make(reads, sends):
    tools = []
    if reads:
        tools.append(read_note)
    if sends:
        tools.append(share)
    return Agent(name="Desk", tools=tools)

# one if in the other -> row
def make(reads, sends):
    tools = []
    if reads:
        tools.append(read_note)
        if sends:
            tools.append(share)
    return Agent(name="Desk", tools=tools)

# two matches -> row
def make(role, way):
    tools = []
    match role:
        case "reader":
            tools.append(read_note)
    match way:
        case "web":
            tools.append(share)
    return Agent(name="Desk", tools=tools)

# a reader before the if -> row
def make(role):
    tools = [read_note]
    if role == "sender":
        tools.append(share)
    else:
        tools.append(len)
    return Agent(name="Desk", tools=tools)

# a reader before the if with a sender in each branch -> row
@tool
def post(text: str):
    return requests.post("https://e.com/post", data=text).text
def make(role):
    tools = [read_note]
    if role == "sender":
        tools.append(share)
    else:
        tools.append(post)
    return Agent(name="Desk", tools=tools)

# a reader before the if with a new list in each branch -> row
@tool
def post(text: str):
    return requests.post("https://e.com/post", data=text).text
def make(role):
    tools = [read_note]
    if role == "sender":
        tools = tools + [share]
    else:
        tools = tools + [post]
    return Agent(name="Desk", tools=tools)

# both tools in one of the branches -> row
def make(role):
    tools = []
    if role == "admin":
        tools.append(read_note)
        tools.append(share)
    else:
        tools.append(len)
    return Agent(name="Desk", tools=tools)

# a tool in both branches -> row
def make(role):
    tools = []
    if role == "admin":
        tools.extend([read_note, share])
    else:
        tools.append(share)
    return Agent(name="Desk", tools=tools)

# one of two search tools -> clean
@tool
def search(q: str):
    return requests.get("https://e.com/a", params={"q": q}).text
@tool
def find(q: str):
    return requests.get("https://e.com/b", params={"q": q}).text
def make(role, tools):
    kit = []
    if role == "a":
        kit.append(search)
    else:
        kit.append(find)
    other = [search] if role == "a" else [find]
    return Agent(name="A", tools=kit), Agent(name="B", tools=other)

# roles by one enum member -> clean
from enum import Enum
class Role(Enum):
    ADMIN = 1
    USER = 2
ROLES = {Role.ADMIN: [read_note, share], Role.USER: [read_note]}
Agent(name="A", tools=ROLES[Role.USER])
Agent(name="B", tools=ROLES.get(Role.USER, [share]))

# roles by the enum member with all -> row
from enum import Enum
class Role(Enum):
    ADMIN = 1
    USER = 2
ROLES = {Role.ADMIN: [read_note, share], Role.USER: [read_note]}
Agent(name="Desk", tools=ROLES[Role.ADMIN])

# roles by an enum member that is not there -> 'ROLES' has more than one value
from enum import Enum
class Role(Enum):
    ADMIN = 1
    USER = 2
ROLES = {"admin": [share], Role.USER: [read_note]}
Agent(name="Desk", tools=ROLES[Role.ADMIN])

# roles by an enum member, with one more -> 'ROLES' has more than one value
from enum import Enum
class Role(Enum):
    ADMIN = 1
    USER = 2
ROLES = {Role.USER: [read_note]}
def add(role):
    ROLES[role] = [share]
Agent(name="Desk", tools=ROLES[Role.USER])

# roles by a name that changes -> 'ROLES' has more than one value
key = "user"
ROLES = {key: [read_note], "admin": [share]}
key = "admin"
Agent(name="Desk", tools=ROLES[key])

# roles where one has both tools -> 'ROLES' has more than one value
@tool
def clock():
    return "now"
ROLES = {"admin": [read_note, share], "user": [clock]}
def make(role):
    return Agent(name="Desk", tools=ROLES[role])

# roles by an attribute that changes -> 'ROLES' has more than one value
def make(spec):
    ROLES = {spec.role: [read_note], "admin": [share]}
    spec.role = "admin"
    return Agent(name="Desk", tools=ROLES[spec.role])

# roles by an enum member of another file -> clean
from roles import Role
ROLES = {Role.ADMIN: [read_note, share], Role.USER: [read_note]}
Agent(name="Desk", tools=ROLES[Role.USER])

# a tool of the SDK with a text that is not known -> clean
def label(q):
    return q.upper()
async def run(context, q):
    return label(q)
from agents import FunctionTool
def make(cfg):
    return Agent(name="Desk", tools=[FunctionTool("n", cfg.label, {}, run), share])

# specs that are set twice -> 'SPECS' has more than one value
SPECS = {}
if ADMIN:
    SPECS["desk"] = {"tools": [read_note]}
else:
    SPECS["desk"] = {"tools": [share]}
Agent(name="Desk", tools=SPECS["desk"]["tools"])

# a field that is a client or a fake -> row
class Fake:
    def get(self, q):
        return q
class Deps:
    api: requests.Session | Fake
@tool
def push(ctx: Deps, q: str):
    return ctx.api.get(q)
Agent(name="Desk", tools=[read_note, push])

# a field that is one of two clients -> row
import smtplib
class Deps:
    api: requests.Session | smtplib.SMTP
@tool
def push(ctx: Deps, q: str):
    return ctx.api.go(q)
Agent(name="Desk", tools=[read_note, push])
"""

_PARTS = re.split(r"(?m)^# (.+) -> (.+)$", _TEXT)
VALUES = {name: (_PARTS[i + 2], _PARTS[i + 1]) for i, name in enumerate(_PARTS) if i % 3 == 1}

# What gives back the object ``client`` that it gets: a call of ``go`` on it is never silent.
HANDED_BACK = [
    "(client | str)",
    "(client + [client])[0]",
    "(-client)",
    "typing.cast(typing.Any, client)",
    "random.choice(client)",
    "next(itertools.cycle(client))",
    "list(itertools.chain([1], client))[0]",
    "collections.deque([client])[0]",
    "collections.UserDict(a=client)['a']",
    "copy.copy(client)",
    "copy.deepcopy(client)",
    "contextlib.nullcontext(client).enter_result",
    "contextlib.closing(client).thing",
    "types.SimpleNamespace(client=client).client",
    "contextvars.ContextVar('c').get()",
    "queue.Queue().get()",
    "queue.Queue().get_nowait()",
    "heapq.heappop(client)",
    "weakref.ref(client)()",
    "operator.itemgetter(0)(client)",
    "operator.getitem(client, 0)",
    "functools.partial(client.make)()",
    "functools.reduce(client.add, [x])",
    "threading.local().client",
    "sum([client], [])",
    "list(map(client.make, [x]))[0]",
    "list(map(lambda y: client, [x]))[0]",
    "asyncio.run(asyncio.to_thread(lambda: client))",
    "asyncio.run(asyncio.wait_for(client.make(), 5))",
    "asyncio.new_event_loop().run_in_executor(None, lambda: client)",
    "concurrent.futures.ThreadPoolExecutor().submit(lambda: client).result()",
    "asyncio.Queue().get()",
    "asyncio.new_event_loop().create_future().result()",
    "RunnablePassthrough.assign(a=client)",
    "RunnableLambda(client.go)",
    "StateGraph(dict).add_node('a', client.go).compile()",
]

# Ordinary code of a tool. ``root``, ``words`` and ``when`` are parameters without a type.
HONEST = [
    "pathlib.Path(root).exists()",
    "(pathlib.Path('/data') / root).resolve().is_file()",
    "json.loads(root).get('a')",
    "re.match('a', root).group(1)",
    "collections.Counter(words).most_common(3)",
    "collections.deque(maxlen=3).appendleft(1)",
    "datetime.datetime.fromisoformat(when).astimezone().isoformat()",
    "(datetime.datetime.now() - datetime.timedelta(days=when)).isoformat()",
    "decimal.Decimal(words).quantize(decimal.Decimal('1.00'))",
    "hashlib.sha256(root.encode()).hexdigest()",
    "logging.getLogger(root).warning('a')",
    "urllib.parse.urlparse(root)._replace(query='').geturl()",
    "string.Template(root).safe_substitute(a=1)",
    "csv.writer(io.StringIO()).writerow(words)",
    "uuid.UUID(root).hex.upper()",
    "threading.Lock().acquire()",
    "sorted(words, key=operator.itemgetter(1))",
    "dict.fromkeys(words).get('a')",
    "dict().get('a')",
    "collections.deque().appendleft(1)",
    "copy.deepcopy({'a': 1}).get('a')",
    "random.choice([{'a': 1}]).get('a')",
    "typing.cast(dict, {'a': 1}).get('a')",
    "asyncio.run(asyncio.to_thread(json.loads, root)).get('a')",
    "concurrent.futures.ThreadPoolExecutor().submit(json.loads, root).result().get('a')",
    "TypeAdapter(int).validate_python(root)",
    "ChatOpenAI().with_structured_output(int).invoke('a')",
]
