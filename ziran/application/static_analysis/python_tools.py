"""What the tools of a Python agent read and send, from the syntax tree (spec 229).

The tables below say what a library or a method does. Python's own library does nothing with the
outside unless a table names it. A name that no table knows is a gap: a tool with a gap was not
read in full, and the audit says so.
"""

from __future__ import annotations

import ast
import builtins
import re
import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ziran.application.static_analysis.python_names import _dotted
from ziran.application.static_analysis.python_scopes import (
    DATA_METHODS,
    MAX_NAME,
    Bound,
    Function,
)
from ziran.domain.tool_words import tokens

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.static_analysis.python_agents import SourceFile

SDK = re.compile(r"(?:langchain|langgraph|crewai)\w*|deepagents|agents")


def _table(rows: dict[str, str]) -> list[tuple[str, re.Pattern[str]]]:
    return [(keyword, re.compile(pattern, re.VERBOSE)) for keyword, pattern in rows.items()]


# The full name of what is used -> the keyword the chain patterns know. The first match wins.
_LIBRARIES = _table(
    {
        "execute_code": r"""(?:eval|exec|compile|__import__)$ | importlib(?!\.(?:metadata|resources))
            | (?:runpy|code|codeop|ctypes|pickle|marshal|shelve|dill|cloudpickle|joblib|timeit
            |cProfile|profile|pdb|trace)\b""",
        "shell_execute": r"""(?:subprocess|pty|paramiko|asyncssh|fabric|pexpect|plumbum|docker)\b
            | os\.(?:system|popen|exec|spawn|posix_spawn|startfile|fork)
            | asyncio\.(?:subprocess|create_subprocess)""",
        "send_email": r"""(?:smtplib|aiosmtplib|sendgrid|resend|mailgun|yagmail|slack_sdk|slack_bolt
            |twilio|telegram|discord|exchangelib)\b""",
        "read_email": r"(?:imaplib|poplib|mailbox|imap_tools|aioimaplib)\b",
        "database_query": r"""(?:sqlite3|aiosqlite|psycopg\w*|asyncpg|pymysql|aiomysql|MySQLdb|mysql
            |sqlalchemy|sqlmodel|pymongo|motor|redis|duckdb|oracledb|cx_Oracle|pyodbc|clickhouse\w*
            |snowflake|peewee|elasticsearch|opensearchpy|dbm)\b""",
        "http_request": r"""(?:requests|httpx|aiohttp|urllib3|urllib\.request|http\.client|httplib2
            |pycurl|socket|websockets?|ftplib|telnetlib|nntplib|xmlrpc|webbrowser|grpc
            |logging\.handlers|multiprocessing\.connection)\b | asyncio\.open_\w*connection""",
        "write_file": r"""shutil\.(?:copy|move|rmtree|make_archive|unpack_archive)
            | os\.(?:remove|unlink|rename|replace|rmdir|mkdir|makedirs|truncate|write|link|symlink
            |chmod|chown)""",
        "read_file": r"""(?:glob|fileinput|linecache|mmap|zipfile|tarfile|gzip|bz2|lzma|netrc
            |configparser|importlib\.resources)\b | (?:pandas|polars)\.read_ | xml\..*parse$
            | os\.(?:listdir|scandir|walk|fwalk|open|read|fdopen)""",
    }
)
# The tools an SDK ships, by the words of their full name.
_SHIPPED = _table(
    {
        "execute_code": "repl|code_interpreter",
        "shell_execute": "shell|bash",
        "send_email": "gmail_send|send_(?:message|mail|email)",
        "database_query": "sql|pg_search|mongo",
        "http_request": "scrap|website|web_base|requests|browser|url",
        "write_file": "(?:write|delete|move|copy)_file|file_writer|apply_patch",
        # the first of the words decides, or a long name would be searched again for each
        "read_file": "file|directory|loader|^(?>.*?(?:pdf|csv|json|docx|txt|mdx|xml|rag)_).*search",
        "vector_store_read": "vector_?store|retriever",
        "browse_url": "search|serp|wikipedia|arxiv",
    }
)
# requests.HTTPError and httpx.Timeout send nothing.
_NO_EFFECT = re.compile(r".*\.(?:exceptions|(?:[A-Z]\w*)?(?:Error|Exception|Timeout|Warning))$")
# Parts of the SDKs that describe a tool, carry its result or ask the provider of a model.
_PLAIN_SDK = re.compile(
    r"""langchain_core\b(?!\.(?:vectorstores|document_loaders|retrievers|stores)\b)
    | (?:langchain|crewai)\.(?:tools|messages|agents\.middleware)\b
    | langchain_\w+\.(?:Chat\w+|\w*Embeddings)$ | langgraph\.(?:types|config(?!\.get_store)|graph|checkpoint)\b
    | langgraph\.prebuilt\.(?:Injected\w*|ToolRuntime)$ | (?:pydantic|typing_extensions)\b
    | crewai\.project\b
    | agents\.(?:function_tool|FunctionTool|\w*Context\w*|\w*Output\w*|trace|\w+_span)$""",
    re.VERBOSE,
)
# What a method does when the tree does not tell on what it is called.
_METHODS = _table(
    {
        "database_query": "(?:execute(?:many|script)?|fetch(?:all|one|row|val)|query|find_one|cursor)$",
        "send_email": "(?:send_?(?:e?mail|message)|chat_postMessage)$",
        "http_request": "(?:post|patch|request|urlopen)$",
        "write_file": "(?:write_text|write_bytes|unlink|rmtree|rmdir)$",
        "read_file": "(?:read_text|read_bytes|iterdir|rglob)$",
        "shell_execute": "(?:exec_command|create_process|popen|run_command|check_output)$",
    }
)
# Methods that are ordinary words, so that the attribute alone may be data: message.query
_WORDS = ("query", "post", "patch", "request", "cursor", "open")
_OF_A_MODEL = re.compile("model_|json$|parse_|construct$")  # what pydantic adds to a class
_SELECT = re.compile(r"(?is)\s*select\b(?!.*\binto\b)[^;]*+;?\s*")
# Methods that put nothing into a database. str.replace is left out: some ORMs have one that does.
_READS_ONLY = {
    *(m for m in dir(str) if m != "replace"),
    *("get", "keys", "values", "items", "connect", "cursor", "execute", "close"),
    *("fetchone", "fetchall", "fetchmany"),
}
_SECRET = re.compile(r"(?i)key|token|secret|pass|pwd|cred|auth|dsn")
_USES_SETTINGS = {"http_request", "send_email", "database_query", "shell_execute"}
_MAX_GAPS = 5  # reasons kept for one tool
_MAX_TEXT = 5_000  # characters of a statement
# Calls that run what they are given, by position and keyword: to_thread(client.send, x)
_RUNS = {
    **dict.fromkeys(("to_thread", "partial", "run_sync", "map"), (0, "func")),
    **dict.fromkeys(("reduce", "filter", "starmap"), (0, "function")),
    **dict.fromkeys(("call_soon", "call_soon_threadsafe"), (0, "callback")),
    **dict.fromkeys(("call_later", "call_at"), (1, "callback")),
    **dict.fromkeys(("sorted", "min", "max", "sort", "nlargest", "nsmallest"), (99, "key")),
    **{"submit": (0, "fn"), "add_done_callback": (0, "fn")},
    **{"run_in_executor": (1, "func"), "Timer": (1, "function"), "groupby": (1, "key")},
}
# What makes a tool from a function that it is given: Tool("x", crm.lookup, "...")
_MAKES_TOOL = re.compile("(?:Structured|Function)?Tool|(?:function_)?tool")
TAKES_CODE = ("func", "function", "fn", "coroutine", "on_invoke_tool")
# What the library and the SDKs give that has methods of its own and only handles data, in full with
# what is done with it. The result of any other call is not known: it can be an object that was put
# in before, as in ``queue.get()``. A text, a number or a list needs no row, see DATA_METHODS.
_GIVES_DATA = re.compile(
    r"""(?:builtins\.)?(?:json|tomllib|ast|re|string|csv|io|struct|array|datetime|zoneinfo|calendar|decimal|fractions
    |uuid|hashlib|hmac|pathlib|os|shutil|tempfile|logging|email|xml|html|http|urllib\.parse|ipaddress
    |mimetypes|difflib|shlex|argparse|platform|traceback|inspect\.signature|dotenv|aiofiles\.open
    |open|map|memoryview|dict\.fromkeys|operator\.\w+getter(?=\.\(\)$))\..*
    | (?:asyncio|concurrent\.futures)\.(?!.*\.(?:get|get_nowait|create_future\.\(\)\.result)\.\(\)).*
    | (?:langchain\w*|langgraph|crewai|agents|pydantic|typing_extensions)\.(?!.*\.compile\.\(\)).*
    | (?:[\w.]+\.)?[A-Z]\w*\.\(\)  # Lock(), Queue() and ValueError(), not what comes out of them
    """,
    re.VERBOSE,
)
# The answer to one request is data, whoever finds it in a cache. A client is not.
_ANSWER = re.compile(r"\.(?:get|post|put|patch|delete|head|request|urlopen|run|check_output)\.\(\)")
_PRIVATE = ("read_file", "read_env", "read_email", "database_query", "vector_store_read")


@dataclass
class PythonTool:
    name: str
    line: int | str  # with the name of its file when that is not the one of the agent
    #: the keyword of each thing its code does, with the line
    effects: dict[str, int | str] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)
    #: no argument of it can carry text, and it uses no value that another tool may change
    closed: bool = False
    #: each statement it gives a database is a fixed SELECT, so nothing can be put into one
    selects: bool = False
    too_large: bool = False
    #: its name in the answers file: one that was read in the code, never one of our own
    place: str | None = None
    #: the expressions behind a gap, since two on one line give the same text
    unread: dict[str, set[int]] = field(default_factory=dict)


def read_tool(tool: PythonTool, node: ast.AST, file: SourceFile) -> None:
    """Fill *tool* from *node*: its definition, the call that makes it, or an imported name."""
    reading = _Reading(tool, file)
    try:
        reading.read(node)
    except Exception:  # whatever a hostile file provokes, the other tools are still read
        tool.gaps.append("it is too large to read in full")
        tool.too_large = True
    if file.cut:
        tool.gaps.append("a name in it is too long to read")
        tool.too_large = True
    # A key for its own requests is no secret that the tool gives to the model.
    if tool.effects.keys().isdisjoint(_USES_SETTINGS):
        for keyword, line in reading.fixed.items():
            if keyword == "read_file" or not tool.gaps:
                tool.effects.setdefault(keyword, line)
    tool.selects = reading.selects > 0 and not reading.other and not tool.gaps
    run = node
    if isinstance(node, ast.ClassDef):
        run = next((b.node for b in file.member(node, "_run")), node)
    alone = {*tool.effects, *reading.fixed} <= {"http_request", "read_env"} and not tool.gaps
    if isinstance(run, Function) and alone and not reading.keeps_state:
        given = run.args
        tool.closed = not (given.vararg or given.kwarg) and all(
            a.arg in ("self", "cls")
            or (isinstance(a.annotation, ast.Name) and a.annotation.id in ("int", "float", "bool"))
            for a in (*given.posonlyargs, *given.args, *given.kwonlyargs)
        )


class _Reading:
    """One pass over the code of a tool, one step into the functions of its file."""

    def __init__(self, tool: PythonTool, file: SourceFile) -> None:
        self.tool = tool
        self.fixed: dict[str, int | str] = {}  # what it reads under a name that no argument changes
        self.keeps_state = False
        self.selects = 0  # calls of execute with a fixed SELECT
        self.other = False  # any other use of something that a database may have
        self._file = file
        self._seen: set[int] = set()  # values and definitions, read or about to be
        self._read: set[int] = set()  # definitions
        self._stack: list[ast.AST] = []
        self._used: list[Function | ast.ClassDef] = []  # definitions of the file, one step away
        self._wrapped: set[int] = set()  # the parameters of decorators
        self._wraps: set[int] = set()  # tool(name) in @tool(name) and tool(name)(find)
        self._decided: set[tuple[int, ...]] = set()
        self._found = False  # now reading how data came to where the tool finds it
        self._later: list[tuple[str, list[Bound]]] = []  # decided once all of its code is read

    def read(self, node: ast.AST) -> None:
        # the call that wraps a function as a tool is no step of its own
        steps = 3 if isinstance(node, ast.expr) and not isinstance(node, ast.Lambda) else 2
        far = self._steps([node], steps)
        far += self._decide()
        fields = [
            n
            for n in far
            if isinstance(n, ast.ClassDef) and not any(isinstance(m, Function) for m in n.body)
        ]
        for one in far + self._steps(fields, 1):  # a class with fields alone is no step
            if id(one) not in self._read:
                self._gap(f"'{self._file.name(one.name)}' is called through another function")

    def _steps(self, nodes: Sequence[ast.AST], steps: int) -> list[Function | ast.ClassDef]:
        """Read *nodes* and the definitions they use; give the ones that are too far away."""
        self._stack = list(nodes)
        far: list[Function | ast.ClassDef] = []
        for _ in range(steps):
            while self._stack:
                self._file.spend()
                self._visit(self._stack.pop())
            far, self._used = [n for n in self._used if id(n) not in self._read], []
            self._stack = list(far)
        return far

    def _decide(self) -> list[Function | ast.ClassDef]:
        """Read what a name got outside of the code of this tool, or say that it is not known."""
        far = []
        while self._later:
            waiting, self._later = self._later, []
            objects: list[ast.AST] = []
            data: list[ast.AST] = []
            for name, bounds in waiting:
                outside = [b for b in bounds if not self._inside(b.node)]
                origins = [o for b in outside for o in self._file.origins(b.node)]
                does = {_effect(o.path) if o.kind == "import" else None for o in origins}
                acts = any(
                    o.kind == "definition" or (_effect(o.path) and not _ANSWER.search(o.path))
                    for o in origins
                )
                several = len(outside) > 1 and outside[0].kind != "added"
                if several and (len(does) > 1 or None in does):
                    self._gap(f"'{name}' has more than one value")
                else:
                    # STATE["http"] = Client() is an object, CACHE[x] = requests.get(x).text is data
                    (objects if acts else data).extend(b.node for b in outside)
            far += self._steps(objects, 2)
            self._found = True
            far += self._steps(data, 2)
            self._found = False
        return far

    def _visit(self, node: ast.AST) -> None:
        match node:
            case ast.Call():
                self._name(node.func, node)
                self._wraps.add(id(node.func))
                given = [*node.args, *(k.value for k in node.keywords)]
                self._stack += given
                for one in self._run_by(node):
                    self._called(one, None)
                for one in given:  # with_retry(path.read_text)
                    if isinstance(one, ast.Attribute) and one.attr not in _WORDS:
                        self._handed_on(one)
            case ast.Name(ctx=ast.Load()) | ast.Attribute(ctx=ast.Load()):
                self._name(node, None)
            case ast.Subscript(slice=key) if self._file.path(node.value) == "os.environ":
                if isinstance(node.ctx, ast.Load):
                    self._environment(node, key)
                    parts = self._file.names(node.value)[1]
                    for bound in self._file.find(node.value, parts):
                        self._doubt(bound, parts)
            case ast.AnnAssign():
                self._stack += [node.value] if node.value else []
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef() | ast.Lambda():
                if id(node) in self._read:
                    return
                self._read.add(id(node))  # its annotations are left out
                made_by = getattr(node, "decorator_list", [])
                self._stack += made_by
                self._wraps.update(map(id, made_by))
                for made in (o.node for d in made_by for o in self._file.origins(d)):
                    if isinstance(made, Function):  # what it wraps is this function
                        self._wrapped |= {id(a) for a in made.args.args[:1]}
                if isinstance(node, ast.ClassDef):
                    made_from = [o.node for b in node.bases for o in self._file.origins(b)]
                    self._stack += [*(n for n in made_from if isinstance(n, ast.ClassDef))]
                    self._stack += [*node.bases, *node.body]
                else:
                    self._stack += [d for d in (*node.args.defaults, *node.args.kw_defaults) if d]
                    self._stack += node.body if isinstance(node.body, list) else [node.body]
            case ast.Import() | ast.ImportFrom():
                pass
            case ast.Module():
                self._gap("a module is handed on as a whole")
            case _:
                self._stack += ast.iter_child_nodes(node)

    def _name(self, node: ast.AST, call: ast.Call | None) -> None:
        """A name that is used or, with *call*, called."""
        base, parts = self._file.names(node)
        whole = call or node
        bound = self._file.find(node, parts) if base is None else []
        paths = [self._file.full(b, parts) for b in bound if b.kind == "import"]
        if not paths or "database_query" in map(_effect, paths):
            self._statement(parts if base else parts[1:], call)
        if base is not None:
            self._stack.append(base)
        elif not bound:
            self._unbound(whole, parts[0], call)
        if len({_effect(path) for path in paths}) > 1:
            self._gap(f"'{parts[0]}' has more than one value")
            bound = [b for b in bound if b.kind != "import"]
        several = [b for b in bound if b.kind in ("value", "definition") and _acts(b.node)]
        filled = [b for b in bound if b.kind == "added" and not self._inside(b.node)]
        waiting: set[int] = set()
        for group in (several if len(several) > 1 else [], filled):
            nodes = tuple(id(b.node) for b in group)
            waiting.update(nodes)
            if nodes and nodes not in self._decided:
                self._decided.add(nodes)
                self._later.append((parts[0], group))
        for one in bound:
            if one.kind == "import":
                self._doubt(one, parts)
                self._import(whole, self._file.full(one, parts), call)
            elif one.kind == "parameter":  # def find(db: sqlite3.Connection)
                typed = getattr(one.node, "annotation", None)
                for part in self._file.nodes(typed) if typed else ():  # Client | None
                    if isinstance(part, ast.Name | ast.Attribute) and (
                        keyword := _effect(self._file.path(part))
                    ):
                        self._add(keyword, whole)
            elif id(one.node) not in waiting and id(one.node) not in self._seen:
                self._seen.add(id(one.node))
                if isinstance(one.node, Function | ast.ClassDef):
                    self._used.append(one.node)
                else:
                    self._stack.append(one.node)
            if one.kind in ("value", "added") and not isinstance(one.node, ast.Constant):
                self.keeps_state |= not self._inside(one.node)
        if call and all(b.kind != "import" for b in bound):
            self._called(call.func, call)

    def _doubt(self, bound: Bound, parts: list[str]) -> None:
        if why := self._file.doubt(bound, parts):
            self._gap(why)

    def _statement(self, attributes: list[str], call: ast.Call | None) -> None:
        text = (string(call.args[0], _MAX_TEXT) if call and call.args else None) or ""
        fixed = attributes[-1:] == ["execute"] and _SELECT.fullmatch(text) is not None
        self.selects += fixed
        self.other |= ("execute" in attributes and not fixed) or not _READS_ONLY.issuperset(
            attributes
        )

    def _unbound(self, node: ast.AST, name: str, call: ast.Call | None) -> None:
        if name in ("self", "cls"):
            self.keeps_state = True
        elif name == "open":
            self._open(node, call.args[1:2] if call else [], call)
        elif keyword := _effect(name):
            self._add(keyword, node)
        elif name == "getattr":
            self.other = True
        elif name in ("globals", "locals", "vars", "__builtins__"):
            self._gap(f"'{name}' can give anything in the file")
        elif not hasattr(builtins, name) and not name.startswith("__"):
            self._gap(f"'{name}' is not defined in this file")

    def _import(self, node: ast.AST, path: str, call: ast.Call | None) -> None:
        path = path.removeprefix("builtins.")
        if path.removeprefix("io.") in (
            "open",
            "aiofiles.open",
            "codecs.open",
            "tokenize.open",
            "FileIO",
        ):
            self._open(node, call.args[1:2] if call else [], call)
        elif path.startswith(("os.environ", "os.getenv", "dotenv.dotenv_values")):
            self._environment(node, call.args[0] if call and call.args else None)
        elif path in ("os", "builtins", "shutil", "importlib"):
            self._gap(f"'{path}' is handed on as a whole")
        elif keyword := _effect(path):
            self._add(keyword, node)
        elif call and path.startswith("pathlib.") and path.count(".") > 1:
            self._called(call.func, call)  # Path.read_text(path)
        elif not _is_library(path):
            self._gap(f"'{path[:100]}' is outside this file")

    def _called(self, func: ast.expr, call: ast.Call | None) -> None:
        """What a call of *func* does, when no import tells: its code is read, or it is a gap."""
        on, method = func, ""
        if isinstance(func, ast.Attribute) and not self._file.is_module(func.value):
            on, method = func.value, self._file.name(func.attr)
        origins = self._file.origins(on)
        if method and self._reads_all(origins, method):
            return
        if method == "open":
            self._open(call or func, call.args[:1] if call else [], call)
        elif method and (keyword := _match(_METHODS, method)):
            self._add(keyword, call or func)
        else:
            # None, before the client is made, has no methods
            real = [o for o in origins if not isinstance(o.node, ast.Constant)]
            does = {_effect(_made_by(o.path)) for o in real}
            # with a list or a dict among them the method can be that of the holder
            held = any(o.kind == "value" for o in real)
            for one in origins:
                made_by = _made_by(one.path)
                keyword = _effect(made_by)
                if keyword and (one.kind == "parameter" or len(does) == 1):
                    self._add(keyword, call or func)
                elif keyword and not held:
                    self._gap(f"'{method or _last(func)}' has more than one value")
                elif one.kind == "import" and not (_is_library(made_by) or _effect(made_by)):
                    self._gap(f"'{made_by[:100]}' is outside this file")
                elif not self._is_unknown(one, method):
                    pass
                elif isinstance(one.node, ast.Name) and one.kind == "parameter":
                    self._gap(f"'{self._file.name(one.node.id)}' is not defined in this file")
                else:
                    what = method or _last(func) or "a call"
                    self._gap(
                        f"what '{what}' does at line {self._file.line(func)} is not known", func
                    )

    def _run_by(self, call: ast.Call) -> list[ast.expr]:
        """What *call* is known to run of the things that it is given."""
        maker = call.func.func if isinstance(call.func, ast.Call) else call.func
        path = self._file.path(maker).removesuffix(".from_function")
        if _MAKES_TOOL.fullmatch(path.rpartition(".")[2]):
            # the name comes first in Tool("x", f, "...") and tool("x", chain)
            second = _last(maker) in ("Tool", "tool") and len(call.args) > 1
            code = call.args[second : second + 1]
            code = [] if id(call) in self._wraps else code
            code += [k.value for k in call.keywords if k.arg in TAKES_CODE]
            # the code of any other call is read where it is made
            return [c for c in code if not isinstance(c, ast.Call) or _last(c.func) == "getattr"]
        func, name = call.func, _last(call.func)
        at, keyword = _RUNS.get(name, (99, "target"))
        if name == "filter":  # query.filter(x) runs nothing
            known = isinstance(func, ast.Name) and not self._file.find(func, [name])
        else:  # nor does numpy.add.reduce(x)
            known = name != "reduce" or self._file.path(func) == "functools.reduce"
        run = call.args[at : at + 1] if known else []
        return run + [k.value for k in call.keywords if known and k.arg == keyword]

    def _reads_all(self, origins: list[Bound], method: str) -> bool:
        """Whether *method* is code of this file for each of *origins*. That code is then read."""
        found: list[Function | ast.ClassDef] = []
        for one in origins:
            if not isinstance(one.node, ast.ClassDef) or one.kind != "definition":
                return False
            held = [b.node for b in self._file.member(one.node, method)]
            code = [n for n in held if isinstance(n, Function) and _acts(n)]
            if not held or code != held:
                return False
            found += code
        self._used += found
        return bool(found) and not any(self._file.is_patched(n, method) for n in found)

    def _is_unknown(self, one: Bound, method: str) -> bool:
        """Whether nothing tells what *method* of *one* does."""
        if isinstance(one.node, ast.ClassDef) and one.kind == "definition" and method:
            self._used.append(one.node)  # with what it is made from, which has the method
            held = self._file.member(one.node, method)
            missing = not held and method not in DATA_METHODS and not _OF_A_MODEL.match(method)
            return (
                missing
                or self._file.is_patched(one.node, method)
                or not all(_acts(b.node) for b in held)
            )
        if id(one.node) in self._wrapped:
            return False
        if one.kind == "import":
            known = "()" not in one.path or bool(_GIVES_DATA.fullmatch(one.path))
        else:
            known = one.kind != "parameter"
        if known or _effect(_made_by(one.path)):
            return False
        return method not in DATA_METHODS or (method == "get" and one.path != "part")

    def _handed_on(self, node: ast.Attribute) -> None:
        if self._file.is_module(node.value):  # a function of another file, which is read
            return
        method = self._file.name(node.attr)
        keyword = _match(_METHODS, method)
        if keyword and not self._reads_all(self._file.origins(node.value), method):
            self._add(keyword, node)

    def _open(self, node: ast.AST, mode: list[ast.expr], call: ast.Call | None) -> None:
        mode += [k.value for k in call.keywords if k.arg == "mode"] if call else []
        text = string(mode[0]) or "+" if mode else "r"
        if re.search(r"[wax+]", text):
            self._add("write_file", node)
        if not re.search(r"[wax]", text):
            self._add("read_file", node)

    def _environment(self, node: ast.AST, key: ast.AST | None) -> None:
        name = string(key)
        if name is None and string(key, None) is None:
            self._add("read_env", node)
        elif name is None or _SECRET.search(name):
            self.fixed.setdefault("read_env", self._file.line(node))

    def _add(self, keyword: str, node: ast.AST) -> None:
        if self._found and keyword not in _PRIVATE:
            return
        where = self.tool.effects
        if keyword == "read_file" and not any(
            isinstance(n, ast.Name)
            and any(b.kind != "import" and self._inside(b.node) for b in self._file.find(n, [n.id]))
            for n in self._file.nodes(node)
        ):
            where = self.fixed
        where.setdefault(keyword, self._file.line(node))

    def _inside(self, node: ast.AST) -> bool:
        """Whether *node* belongs to a function that was read, and not to the file around it."""
        scope = self._file.scope(node)
        while not isinstance(scope, ast.Module):
            if id(scope) in self._read and not isinstance(scope, ast.ClassDef):
                return True
            scope = self._file.scope(scope)
        return False

    def _gap(self, reason: str, node: ast.AST | None = None) -> None:
        self.tool.unread.setdefault(reason, set()).add(id(node))
        if reason not in self.tool.gaps and len(self.tool.gaps) < _MAX_GAPS:
            self.tool.gaps.append(reason)


def string(node: ast.AST | None, limit: int | None = MAX_NAME) -> str | None:
    """The text of *node*. One over the limit is not known, so it is never taken for harmless."""
    text = node.value if isinstance(node, ast.Constant) else None
    return text if isinstance(text, str) and (limit is None or len(text) <= limit) else None


def _last(func: ast.AST) -> str:
    return (_dotted(func)[1] or [""])[-1][:MAX_NAME]


def _body(node: ast.AST) -> list[ast.stmt]:
    return node.body if isinstance(node, ast.ClassDef) else [node]  # type: ignore[list-item]


def _acts(node: ast.AST) -> bool:
    """Whether *node* is more than a constant, an empty list or a function without code."""
    if isinstance(node, Function):
        return not all(
            isinstance(n, ast.Pass | ast.Raise)
            or (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))
            for n in node.body
        )
    if isinstance(node, ast.List | ast.Tuple | ast.Set | ast.Dict):
        return any(isinstance(n, ast.expr) for n in ast.iter_child_nodes(node))
    return not isinstance(node, ast.Constant)


def _is_library(path: str) -> bool:
    """Whether it is a builtin, of Python's library, or a part of an SDK that does nothing."""
    root = path.partition(".")[0]
    known = root in sys.stdlib_module_names or hasattr(builtins, root) or root == "dotenv"
    known |= path == "aiofiles.open"
    return known or bool(_PLAIN_SDK.match(path) or _NO_EFFECT.match(path))


def _made_by(path: str) -> str:
    """``httpx.Client`` for ``httpx.Client.().get``."""
    return path.partition(".()")[0]


def _match(table: list[tuple[str, re.Pattern[str]]], text: str) -> str | None:
    return next((keyword for keyword, pattern in table if pattern.match(text)), None)


def _effect(path: str) -> str | None:
    """The keyword of an imported name; ``SourceFile.full`` limits how long it is."""
    root, _, rest = path.partition(".")
    if _NO_EFFECT.match(path):
        return None
    if not SDK.fullmatch(root) or _PLAIN_SDK.match(path):
        return _match(_LIBRARIES, path)
    words = "_".join(tokens(rest))
    return next((keyword for keyword, pattern in _SHIPPED if pattern.search(words)), None)
