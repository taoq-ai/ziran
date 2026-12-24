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
from ziran.domain.tool_words import tokens

if TYPE_CHECKING:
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
_DATA_METHODS = {m for kind in (str, bytes, list, dict, set, tuple, int, float) for m in dir(kind)}
_PLAIN_TYPE = re.compile(
    "str|bytes|int|float|bool|list|dict|set|tuple|List|Dict|Literal|date|datetime"
)
# Methods that are ordinary words, so that the attribute alone may be data: message.query
_WORDS = ("query", "post", "patch", "request", "cursor", "open")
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
# What a pattern gets is never longer than these, so its time does not follow the text of a file.
MAX_NAME = 200  # characters; the providers of models allow 64 for a tool
MAX_PATH = 500  # of an imported name in full
_MAX_TEXT = 5_000  # of a statement

Function = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass
class PythonTool:
    name: str
    line: int
    #: the keyword of each thing its code does, with the line
    effects: dict[str, int] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)
    #: no argument of it can carry text, and it uses no value that another tool may change
    closed: bool = False
    #: each statement it gives a database is a fixed SELECT, so nothing can be put into one
    selects: bool = False
    too_large: bool = False

    def __post_init__(self) -> None:
        if len(self.name) > MAX_NAME:
            self.name = self.name[:MAX_NAME]
            self.gaps.append("its name is too long to read")
            self.too_large = True


def read_tool(tool: PythonTool, node: ast.AST, file: SourceFile) -> None:
    """Fill *tool* from *node*: its definition, the call that makes it, or an imported name."""
    reading = _Reading(tool, file)
    try:
        reading.read(node)
    except Exception:  # whatever a hostile file provokes, the other tools are still read
        tool.gaps.append("it is too large to read in full")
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
        self.fixed: dict[str, int] = {}  # what it reads under a name that no argument changes
        self.keeps_state = False
        self.selects = 0  # calls of execute with a fixed SELECT
        self.other = False  # any other use of something that a database may have
        self._file = file
        self._seen: set[int] = set()  # values and definitions, read or about to be
        self._read: set[int] = set()  # definitions
        self._stack: list[ast.AST] = []
        self._used: list[Function | ast.ClassDef] = []  # definitions of the file, one step away

    def read(self, node: ast.AST) -> None:
        # the call that wraps a function as a tool is no step of its own
        steps = 3 if isinstance(node, ast.expr) and not isinstance(node, ast.Lambda) else 2
        self._stack = [node]
        for _ in range(steps):
            while self._stack:
                self._file.spend()
                self._visit(self._stack.pop())
            far = [n for n in self._used if id(n) not in self._read]
            self._stack, self._used = [*far], []
        for one in far:
            # a class with fields alone does nothing
            if isinstance(one, Function) or any(isinstance(n, Function) for n in one.body):
                self._gap(f"'{one.name}' is called through another function")

    def _visit(self, node: ast.AST) -> None:
        match node:
            case ast.Call():
                self._name(node.func, node)
                given = [*node.args, *(k.value for k in node.keywords)]
                self._stack += given
                for one in given:  # asyncio.to_thread(path.read_text)
                    if isinstance(one, ast.Attribute) and one.attr not in _WORDS:
                        self._handed_on(one)
            case ast.Name(ctx=ast.Load()) | ast.Attribute(ctx=ast.Load()):
                self._name(node, None)
            case ast.Subscript(slice=key) if self._file.path(node.value) == "os.environ":
                if isinstance(node.ctx, ast.Load):
                    self._environment(node, key)
            case ast.AnnAssign():
                self._stack += [node.value] if node.value else []
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef() | ast.Lambda():
                if id(node) in self._read:
                    return
                self._read.add(id(node))  # its annotations are left out
                self._stack += getattr(node, "decorator_list", [])
                if isinstance(node, ast.ClassDef):
                    self._stack += [*node.bases, *node.body]
                else:
                    self._stack += [d for d in (*node.args.defaults, *node.args.kw_defaults) if d]
                    self._stack += node.body if isinstance(node.body, list) else [node.body]
            case ast.Import() | ast.ImportFrom():
                pass
            case _:
                self._stack += ast.iter_child_nodes(node)

    def _name(self, node: ast.AST, call: ast.Call | None) -> None:
        """A name that is used or, with *call*, called."""
        base, parts = _dotted(node)
        whole = call or node
        bound = self._file.find(node, parts) if base is None else []
        paths = [self._file.full(b, parts) for b in bound if b.kind == "import"]
        if not paths or "database_query" in map(_effect, paths):
            self._statement(parts if base else parts[1:], call)
        if base is not None:
            self._stack.append(base)
        elif not bound:
            self._unbound(whole, parts[0], call)
        for one in bound:
            if one.kind == "import":
                self._import(whole, self._file.full(one, parts), call)
            elif one.kind == "parameter":  # def find(db: sqlite3.Connection)
                typed = getattr(one.node, "annotation", None)
                for part in self._file.nodes(typed) if typed else ():  # Client | None
                    if isinstance(part, ast.Name | ast.Attribute) and (
                        keyword := _effect(self._file.path(part))
                    ):
                        self._add(keyword, whole)
            elif one.kind == "added" and self._fills(one.node):
                continue
            elif id(one.node) not in self._seen:
                self._seen.add(id(one.node))
                if isinstance(one.node, Function | ast.ClassDef):
                    self._used.append(one.node)
                else:
                    self._stack.append(one.node)
            if one.kind in ("value", "added") and not isinstance(one.node, ast.Constant):
                self.keeps_state |= not self._inside(one.node)
        if call and (base or len(parts) > 1) and parts and all(b.kind != "import" for b in bound):
            self._method(parts[-1], call)

    def _statement(self, attributes: list[str], call: ast.Call | None) -> None:
        text = (string(call.args[0]) if call and call.args else None) or ""
        fixed = (
            attributes[-1:] == ["execute"]
            and len(text) <= _MAX_TEXT
            and _SELECT.fullmatch(text) is not None
        )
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
        elif name in ("globals", "locals", "vars"):
            self._gap(f"'{name}' can give anything in the file")
        elif not hasattr(builtins, name) and not name.startswith("__"):
            self._gap(f"'{name}' is not defined in this file")

    def _import(self, node: ast.AST, path: str, call: ast.Call | None) -> None:
        path = path.removeprefix("builtins.").removeprefix("io.")
        if path in ("open", "aiofiles.open", "codecs.open", "tokenize.open", "FileIO"):
            self._open(node, call.args[1:2] if call else [], call)
        elif path.startswith(("os.environ", "os.getenv", "dotenv.dotenv_values")):
            self._environment(node, call.args[0] if call and call.args else None)
        elif path == "os":
            self._gap("'os' is handed on as a whole")
        elif keyword := _effect(path):
            self._add(keyword, node)
        elif call and path.startswith("pathlib.") and path.count(".") > 1:
            self._method(path.rpartition(".")[2], call)  # Path.read_text(path)
        elif not (
            path.partition(".")[0] in {*sys.stdlib_module_names, "dotenv"}
            or _PLAIN_SDK.match(path)
            or _NO_EFFECT.match(path)
        ):
            self._gap(f"'{path[:100]}' is outside this file")

    def _method(self, method: str, call: ast.Call) -> None:
        if method == "open":
            self._open(call, call.args[:1], call)
        elif self._file.defines(call.func):
            return  # its code is read, so its name says nothing
        elif keyword := _match(_METHODS, method):
            self._add(keyword, call)
        elif isinstance(call.func, ast.Attribute) and self._foreign(call.func.value):
            # context.http.get(url) may send, data.get("key") does not
            on = call.func.value
            held = self._file.find(on, [on.id]) if isinstance(on, ast.Name) else []
            deep = method == "get" and (
                isinstance(on, ast.Attribute)
                or any(
                    b.kind == "parameter" or isinstance(b.node, ast.Attribute | ast.Subscript)
                    for b in held
                )
            )
            if deep or method not in _DATA_METHODS:
                self._gap(f"what '{method}' does at line {call.lineno} is not known")

    def _handed_on(self, node: ast.Attribute) -> None:
        keyword = _match(_METHODS, node.attr)
        if keyword and not self._file.defines(node):
            self._add(keyword, node)

    def _fills(self, added: ast.AST) -> bool:
        """Whether a function puts a result there, as in ``CACHE[key] = requests.get(url)``."""
        return isinstance(self._file.scope(added), Function | ast.Lambda) and any(
            isinstance(n, ast.Call) for n in self._file.nodes(added)
        )

    def _foreign(self, node: ast.AST) -> bool:
        """Whether *node* is, or comes from, a parameter whose type does not say what it is."""
        nodes, seen = [node], set()
        while nodes:
            one, attribute = nodes.pop(), ""
            if id(one) in seen:
                continue
            seen.add(id(one))
            while isinstance(one, ast.Await | ast.Call | ast.Subscript | ast.Attribute):
                self._file.spend()
                attribute = one.attr if isinstance(one, ast.Attribute) else attribute
                one = one.func if isinstance(one, ast.Call) else one.value
            if not isinstance(one, ast.Name):
                continue
            own = one.id == "self" and bool(attribute)
            bound = self._file.find(one, [one.id, attribute] if own else [one.id])
            if own and not bound:  # set by a class that is not in this file
                return True
            for b in bound:
                if b.kind == "value":
                    nodes.append(b.node)
                elif b.kind == "parameter" and ((attribute and not own) or not self._plain(b.node)):
                    return True
        return False

    def _plain(self, parameter: ast.AST) -> bool:
        kinds = [getattr(parameter, "annotation", None)]
        while kinds:
            kind = kinds.pop()
            if kind is None:
                return False
            if isinstance(kind, ast.Constant) and kind.value is None:
                continue
            if isinstance(kind, ast.BinOp):  # str | None
                kinds += [kind.left, kind.right]
                continue
            inner = kind.slice if isinstance(kind, ast.Subscript) else None
            parts = _dotted(kind.value if isinstance(kind, ast.Subscript) else kind)[1]
            if inner and parts[-1:] in (["Optional"], ["Union"], ["Annotated"]):
                several = inner.elts if isinstance(inner, ast.Tuple) else [inner]
                kinds += several[:1] if parts[-1] == "Annotated" else several
            elif not parts or not (
                _PLAIN_TYPE.fullmatch(parts[-1])
                or any(b.kind == "definition" for b in self._file.find(parameter, parts))
            ):
                return False
        return True

    def _open(self, node: ast.AST, mode: list[ast.expr], call: ast.Call | None) -> None:
        mode += [k.value for k in call.keywords if k.arg == "mode"] if call else []
        given = mode[0].value if mode and isinstance(mode[0], ast.Constant) else None
        text = str(given) if given else "+" if mode else "r"
        if re.search(r"[wax+]", text):
            self._add("write_file", node)
        if not re.search(r"[wax]", text):
            self._add("read_file", node)

    def _environment(self, node: ast.AST, key: ast.AST | None) -> None:
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
            self._add("read_env", node)
        elif len(key.value) > MAX_NAME or _SECRET.search(key.value):
            self.fixed.setdefault("read_env", getattr(node, "lineno", 0))

    def _add(self, keyword: str, node: ast.AST) -> None:
        where = self.tool.effects
        if keyword == "read_file" and not any(
            isinstance(n, ast.Name)
            and any(b.kind != "import" and self._inside(b.node) for b in self._file.find(n, [n.id]))
            for n in self._file.nodes(node)
        ):
            where = self.fixed
        where.setdefault(keyword, getattr(node, "lineno", 0))

    def _inside(self, node: ast.AST) -> bool:
        """Whether *node* belongs to a function that was read, and not to the file around it."""
        scope = self._file.scope(node)
        while not isinstance(scope, ast.Module):
            if id(scope) in self._read and not isinstance(scope, ast.ClassDef):
                return True
            scope = self._file.scope(scope)
        return False

    def _gap(self, reason: str) -> None:
        if reason not in self.tool.gaps and len(self.tool.gaps) < _MAX_GAPS:
            self.tool.gaps.append(reason)


def string(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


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
