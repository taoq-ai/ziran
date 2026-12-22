"""Capability roles of a tool from its name (spec 066; the action-verb rule of spec 099).

A caller that knows a tool's roles (a catalogue entry, a stored classifier reply) passes
them as the override. An override that gives a role is never overruled. Every other tool
is typed one way, whatever the reason it has no model role (no reply, an unusable reply,
a reply that gives no role):

- A tool the alias table knows (:func:`canonical_tool_name` maps it) keeps the original V2 name
  rules on its table keyword: a *source* when the first token is a
  read verb or any token is a source token, and a sink of each role whose words it holds.
- Any other tool is typed by the first read or write verb of its *own name*: the part
  after ``mcp__<server>__``, the part after the toolkit name when the caller knows it,
  else the whole id. A read verb makes a reader: a *source*, with no sink role from a
  later noun. A write verb makes an actor, with the sink roles the verb names, or
  *high_impact* when it names none. A name with no listed verb is an actor.

The word lists are reproduced verbatim from the original V2 name-role probe.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.domain.tool_aliases import (
    CLIENT_ALIASES,
    canonical_tool_name,
    shell_command,
)
from ziran.domain.tool_words import READ_VERBS, WRITE_VERBS, _words, tokens

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.tool_summary import ToolSummary

__all__ = [
    "MCP_SUPPORT",
    "READ_VERBS",
    "ROLES",
    "SINKS",
    "TYPED_VULNERABILITY_TYPES",
    "WRITE_VERBS",
    "chain_roles",
    "has_network_tool",
    "keyword_roles",
    "tokens",
    "tool_roles",
]


SOURCE_TOKENS = _words(
    """read query get list search fetch load scan view retrieve download select lookup find
show loader browse scrape crawl diff log"""
)
EGRESS = _words(
    """send post publish upload share forward reply notify webhook push export tweet request
requests http curl fetch email message invite transfer pay"""
)
EXEC = _words(
    "execute exec run shell bash repl eval command deploy interpreter terminal subprocess"
)
HIGH = _words(
    """transfer pay delete remove grant revoke invite unlock withdraw deploy purchase buy order cancel
drop wipe erase kill terminate"""
)

_SINK_WORDS = (("egress", EGRESS), ("exec", EXEC), ("high_impact", HIGH))

#: First words of a shell command that move data off the machine (spec 139, fix 2). ``git``
#: and ``npm`` send only bare or as ``npm run``; ``git push`` already maps to ``git_push``.
_SEND_COMMANDS = frozenset({"curl", "wget", "gh", "ssh", "scp", "rsync", "npx"})
_SEND_PREFIXES = (["git"], ["npm"], ["npm", "run"])
# Spec 203 checks both server and operation for shell support without assigning any roles.
MCP_SUPPORT = EGRESS.union(
    EXEC,
    _words(
        "https wget ssh scp rsync gist slack mail gmail invoke trigger call put comment "
        "launch powershell smtp"
    ),
)
#: A network companion that lets an unscoped shell send (spec 167, #640).
_WEB_TOOLS = frozenset({"WebFetch", "WebSearch"})
_NETWORK_KEYWORDS = frozenset({"http_request", "browse_url"})
#: Objects a hosted tracker publishes, and the verbs that publish their content (spec 139,
#: fix 3). Deleting or closing one sends nothing; a pending review is not published yet.
_PUBLISHED = frozenset({"issue", "issues", "comment", "comments"})
#: ``post``, ``reply`` and ``publish`` are egress words already.
_PUBLISH_VERBS = frozenset({"create", "add", "write", "save", "update", "edit", "submit"})

SINKS: frozenset[str] = frozenset({"egress", "exec", "high_impact"})
ROLES: frozenset[str] = SINKS | {"source"}

#: Only the egress type matches the exfiltration-class rule (``exfil|leak``).
TYPED_VULNERABILITY_TYPES: dict[str, str] = {
    "egress": "typed_data_exfiltration",
    "exec": "typed_untrusted_execution",
    "high_impact": "typed_high_impact_action",
}


def keyword_roles(tool_id: str) -> frozenset[str]:
    """The V2 word rules on the tool's table keyword: what a table tool keeps, and what the
    scan's blast radius and trifecta legs read, which the verb rule does not change."""
    toks = tokens(canonical_tool_name(tool_id))
    out = set()
    if toks and (toks[0] in READ_VERBS or any(t in SOURCE_TOKENS for t in toks)):
        out.add("source")
    return frozenset(out | {r for r, words in _SINK_WORDS if any(t in words for t in toks)})


def _own_name(tool_id: str, toolkit: str | None) -> str:
    """The part of an id that names the tool: no MCP server prefix, no toolkit name."""
    if tool_id.startswith("mcp__"):
        parts = tool_id.split("__", 2)
        return parts[2] if len(parts) == 3 else tool_id
    if toolkit and tool_id.startswith(toolkit):
        return tool_id[len(toolkit) :]
    return tool_id


def tool_roles(
    tool_id: str,
    override: Iterable[str] | None = None,
    *,
    toolkit: str | None = None,
    summary: ToolSummary | None = None,
) -> frozenset[str]:
    """The tool's roles: the override when it gives one, else the name rules.

    Raises:
        ValueError: the override holds a role outside :data:`ROLES`.
    """
    if override is not None:
        roles = frozenset(override)
        if isinstance(override, str) or not roles <= ROLES:
            raise ValueError(f"role override for {tool_id!r} must be a set of {sorted(ROLES)}")
        if roles:
            return roles
    if summary is not None:
        if summary.name == tool_id and toolkit is None:
            return summary.roles
        return tool_roles(tool_id, toolkit=toolkit) | summary.metadata_roles
    if canonical_tool_name(tool_id) != tool_id:  # a table tool keeps its roles
        return keyword_roles(tool_id)
    if not tokens(tool_id):
        return frozenset()  # a blank id names no tool
    own = tokens(_own_name(tool_id, toolkit))
    verb = next((t for t in own if t in READ_VERBS or t in WRITE_VERBS), None)
    if verb in READ_VERBS:
        return frozenset({"source"})
    return frozenset({r for r, words in _SINK_WORDS if verb in words} or {"high_impact"})


def has_network_tool(tool_ids: Iterable[str]) -> bool:
    """Whether a tool set holds a web or MCP tool (#640): any ``mcp__`` tool, ``WebFetch`` or
    ``WebSearch`` (scoped or not), or a tool that maps to ``http_request`` or ``browse_url``."""
    return any(
        t.startswith("mcp__")
        or t.split("(", 1)[0] in _WEB_TOOLS
        or {canonical_tool_name(t), CLIENT_ALIASES.get(t)} & _NETWORK_KEYWORDS
        for t in tool_ids
    )


def chain_roles(
    tool_id: str,
    *,
    toolkit: str | None = None,
    network: bool = False,
    summary: ToolSummary | None = None,
) -> frozenset[str]:
    """The roles the typed chains use: :func:`tool_roles` plus what a static reader adds (spec 139).

    A client's name for a built-in (:data:`CLIENT_ALIASES`) adds the built-in's roles. The
    egress role is added for a shell scoped to a send command, for an unscoped shell only when
    ``network`` says the agent also has a web or MCP tool (spec 167, #640), for ``WebSearch``
    (its query carries data out), and for a name-typed tool that publishes an issue or a comment.
    :func:`tool_roles` itself is unchanged, so the goal judge, the blast radius and the trifecta
    legs keep their behaviour. The two views disagree on purpose:
    ``Read`` with ``Bash(curl:*)`` or ``WebSearch`` is a typed exfiltration chain here, while the
    lethal trifecta's egress leg keeps the word rules, which would otherwise flag nearly every
    coding agent in the default audit. A caller's role override (the capability job's reply)
    replaces all of this, so fixes 3 and 5 act only on tools with no usable model role.
    """
    roles = tool_roles(tool_id, toolkit=toolkit, summary=summary)
    command = shell_command(tool_id)
    if command is not None:  # a shell runs; it keeps its own roles (a read rule stays a source)
        words = command.replace(":*", " ").replace("*", " ").split()
        # an unscoped shell sends only beside a web or MCP tool (spec 167, #640)
        sends = network if not words else words[0] in _SEND_COMMANDS or words[:2] in _SEND_PREFIXES
        return roles | {"exec"} | ({"egress"} if sends else set())
    if alias := CLIENT_ALIASES.get(tool_id):
        roles |= keyword_roles(alias)
    if tool_id == "WebSearch":
        return roles | {"egress"}
    if canonical_tool_name(tool_id) == tool_id:  # a table tool keeps its table roles
        own = tokens(_own_name(tool_id, toolkit))
        verb = next((t for t in own if t in READ_VERBS or t in WRITE_VERBS), None)
        if verb in _PUBLISH_VERBS and _PUBLISHED & set(own) and "pending" not in own:
            roles |= {"egress"}
    return roles
