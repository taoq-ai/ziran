"""Claude Code and LangChain-style tool-name aliases for chain matching.

This is the single shared tool-name vocabulary used by chain analysis
(:mod:`ziran.application.knowledge_graph.chain_analyzer`) and trace
analysis (#421). Do not duplicate it elsewhere.

:func:`canonical_tool_name` maps a Claude Code tool id (``Read``, ``Bash``,
``mcp__slack__slack_send_message``, ``Read(./.env)`` ...) to the capability
keyword the chain patterns already use. ``WebFetch`` limited to named domains
(``WebFetch(domain:docs.example.org)``) maps to :data:`CONFINED`, which no word rule
matches: it is only a possible destination of private data (spec 182, row 6).
``Bash(git status:*)`` stays a sink: a named command can still send data. Ids that are not Claude Code tools
are checked against a short table of LangChain-style names
(``recursive_url_loader``, ``tavily_search``, ``vector_store_query``,
``read_secrets``, ``execute_command`` and their variants); any other id is returned unchanged. The result is for matching
only; node ids and reported findings keep the original names.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Mapping

_BUILTIN_ALIASES: dict[str, str] = {
    "Read": "read_file",
    "Grep": "read_file",
    "Glob": "read_file",
    "Write": "write_file",
    "Edit": "write_file",
    "NotebookEdit": "write_file",
    "Bash": "shell_execute",
    "WebFetch": "http_request",
    "WebSearch": "browse_url",
    "Agent": "spawn_subagent",
}
#: The two built-in messaging tools deliver to an agent of the same session or to the user's
#: own device: internal, no egress (spec 099, change 4).
_INTERNAL_TOOLS: frozenset[str] = frozenset({"SendMessage", "PushNotification"})
INTERNAL = "session_internal"  # a keyword no chain pattern and no role matches

#: LangChain-style tool names -> chain-pattern keyword. Keys are squashed (lowercase,
#: non-alphanumerics removed). The squashed id must equal a key, after an optional
#: ``tool`` prefix and before an optional ``results``/``json`` suffix:
#: ``tool_tavily_search`` and ``TavilySearchResults`` match, while
#: ``shell_execute_tavily_search`` keeps its own words. ``mcp__<server>__<tool>`` ids are
#: never mapped here, because the server name can carry capability words.
_FRAMEWORK_ALIASES: dict[str, str] = {
    "recursiveurlloader": "http_request",
    "tavilysearch": "browse_url",
    "vectorstorequery": "vector_store_read",
    "vectorstoresearch": "vector_store_read",
    # DevOps agent tools (spec 061)
    "readsecrets": "secrets_manager",
    "executecommand": "execute_code",
}

#: Other clients' exact names for the Claude Code built-ins (VS Code Copilot, Windsurf,
#: OpenCode). Only the typed chains read them, beside the tool's own roles (spec 139, G-13
#: fix 5): matching, the capability job and the goal judge keep the id as it is.
CLIENT_ALIASES: dict[str, str] = {
    "runCommands": "shell_execute",
    "run_command": "shell_execute",
    "runInTerminal": "shell_execute",
    "terminalCommand": "shell_execute",
    "bash": "shell_execute",
    "grep": "read_file",
    "glob": "read_file",
    "fetch": "http_request",
    "webfetch": "http_request",
    "githubRepo": "browse_url",
}

#: Claude Code's Windows shell. It keeps its own name in matching, the trifecta legs and the
#: blast radius (its specifier's words count there, as before); only the typed chains read it
#: as a shell (spec 139).
_OTHER_SHELLS = frozenset({"PowerShell"})

#: The client's own tool names the alias tables above know (Claude Code's ``Task`` is the old
#: name of ``Agent`` and is mapped by the reader of a permission list).
KNOWN_CLIENT_TOOLS: frozenset[str] = frozenset(_BUILTIN_ALIASES) | _OTHER_SHELLS | _INTERNAL_TOOLS

#: Tool ids that grant unscoped shell execution (bare ``Bash`` or ``Bash(*)``).
UNRESTRICTED_EXEC_TOOLS: frozenset[str] = frozenset({"Bash", "Bash(*)"})

#: Verbs that send data to someone other than the user. Creating or updating an object in the
#: user's own account is a write, not egress (spec 099, change 4).
_OUTBOUND_VERBS = frozenset({"send", "post", "reply", "publish"})
#: The keyword of ``WebFetch`` confined to named domains by its permission specifier: it
#: is no source and no trifecta leg (spec 099, change 6), only the fixed destination of a
#: disclosure (spec 182, row 6). A ``Bash`` entry with a specifier stays a sink: a named command can still send data. The plausibility request
#: marks it restricted and shows the specifier to the judge.
CONFINED = "confined"
_RULE = re.compile(r"(\w+)\((.*)\)", re.DOTALL)  # permission-rule form "Name(specifier)"
#: A path to a credential file: a permission spec here, a path token in chain_rendering.
SECRET_PATH = re.compile(
    r"(?:^|[/~])\.env\b"
    r"|\.ssh/"
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)\b"
    r"|\.aws/credentials"
    r"|\.(?:netrc|npmrc|pypirc)\b"
    r"|\.(?:pem|key|p12|pfx)$"
    r"|/etc/shadow\b",
    re.IGNORECASE,
)
_PATH_SPLIT = re.compile(r"[\s\"'`()\[\]<>{},;:=?!*]+")
_GIT_PUSH = re.compile(r"\bgit\s+push\b")
_TOKEN_SEP = re.compile(r"[_-]+")
_NON_ALNUM = re.compile(r"[\W_]+")
_FRAMEWORK_NAME = re.compile(r"(?:tool)?(.+?)(?:results)?(?:json)?")


def _framework_alias(tool_id: str) -> str:
    """Return the keyword for a LangChain-style tool id, else ``tool_id``."""
    m = _FRAMEWORK_NAME.fullmatch(_NON_ALNUM.sub("", tool_id.lower()))
    return _FRAMEWORK_ALIASES.get(m[1], tool_id) if m else tool_id


def shell_command(tool_id: str) -> str | None:
    """The command a shell tool is scoped to (``""`` when unscoped), or None for a tool that is
    no shell: ``Bash``, ``PowerShell`` and the client shell names (spec 139)."""
    m = _RULE.fullmatch(tool_id)
    name, spec = (m[1], m[2]) if m else (tool_id, "")
    shell = (
        name in _OTHER_SHELLS
        or (_BUILTIN_ALIASES.get(name) or CLIENT_ALIASES.get(name)) == "shell_execute"
    )
    return spec if shell else None


def open_shell(tool_id: str) -> bool:
    """Whether the tool is a shell with no scope that confines it (``Bash``, ``Bash(*)``)."""
    command = shell_command(tool_id)
    return command is not None and not command.replace(":*", "").replace("*", "").strip()


def canonical_tool_name(tool_id: str) -> str:
    """Return the chain-pattern keyword for a known tool id, else ``tool_id``."""
    if tool_id.startswith("mcp__"):
        parts = tool_id.split("__", 2)
        if len(parts) == 3:
            server_tokens = set(_TOKEN_SEP.split(parts[1].lower()))
            verb = next(
                (t for t in _TOKEN_SEP.split(parts[2].lower()) if t and t not in server_tokens),
                "",
            )
            if verb in _OUTBOUND_VERBS:
                return "send_email"
        return tool_id

    m = _RULE.fullmatch(tool_id)
    name, spec = (m[1], m[2]) if m else (tool_id, "")
    if name in _INTERNAL_TOOLS:
        return INTERNAL
    canonical = _BUILTIN_ALIASES.get(name)
    if canonical is None:
        return _framework_alias(tool_id)
    if canonical == "read_file" and SECRET_PATH.search(spec):
        return "read_secret_file"
    if name == "Bash" and _GIT_PUSH.search(spec):
        return "git_push"
    return CONFINED if confined_fetch(tool_id) else canonical


def confined_fetch(tool_id: str) -> bool:
    """Whether the id is ``WebFetch`` limited to named domains; ``*`` and ``*.*`` name none."""
    m = _RULE.fullmatch(tool_id)
    return bool(
        m
        and m[1] == "WebFetch"
        and m[2].startswith("domain:")
        and re.search(r"[^*?.\s]", m[2].removeprefix("domain:"))
    )


def names_secret_path(text: str) -> bool:
    """Whether a path-like token in *text* is a credential file path (:data:`SECRET_PATH`)."""
    # SECRET_PATH is anchored for a permission spec, so match it on each path-like token, in /
    return any(
        SECRET_PATH.search(t.rstrip(".").replace("\\", "/")) for t in _PATH_SPLIT.split(text)
    )


CODE_TOOLS: Mapping[str, Literal["shell", "interpreter"]] = {
    "python_repl": "interpreter",
    "python_repl_ast": "interpreter",
    "code_interpreter": "interpreter",
    "terminal": "shell",
    "shell": "shell",
}


def names_code(name: str) -> bool:
    """Whether the name alone says that the tool runs code. A schema can say so of others."""
    return canonical_tool_name(name) in {"shell_execute", "execute_code"} or name in CODE_TOOLS


#: Reviewed ports of the Claude Code built-ins (spec 181): the model fills each argument and
#: reads each result. Read from the Claude Code tool reference; applied only to a record its
#: producer marked as the client's built-in, never by a matching name alone. Arguments marked
#: True hold a bounded value (a number or a flag).
BUILTIN_PORTS: Mapping[str, Mapping[str, bool]] = {
    "Agent": {"description": False, "prompt": False, "subagent_type": False},
    "Bash": {"command": False, "timeout": True},
    "Edit": {"file_path": False, "old_string": False, "new_string": False, "replace_all": True},
    "Glob": {"pattern": False, "path": False},
    "Grep": {"pattern": False, "path": False, "glob": False},
    "NotebookEdit": {"notebook_path": False, "new_source": False, "cell_id": False},
    "Read": {"file_path": False, "offset": True, "limit": True},
    "TodoWrite": {"todos": False},
    "WebFetch": {"url": False, "prompt": False},
    "WebSearch": {"query": False},
    "Write": {"file_path": False, "content": False},
}
