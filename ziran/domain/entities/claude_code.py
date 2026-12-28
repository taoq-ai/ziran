"""Claude Code plugin / subagent models and built-in tool vocabulary.

Produced by :func:`ziran.infrastructure.config.claude_code_plugin.load_claude_code`.

Never ``model_dump()`` a whole :class:`ClaudeCodeScan` or :class:`ClaudeCodeAgent` into a report:
``system_prompt`` and MCP ``url``/``args``/``command`` (read as written, ``${VAR}`` not expanded)
may hold secrets. Emit explicit fields only.
"""

from __future__ import annotations

import re
from typing import Final, Literal

from pydantic import BaseModel, Field, field_validator

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.registry import ServerEntry
from ziran.domain.tool_classifier import is_dangerous

#: name -> (capability type, dangerous, requires_permission). Insertion order is the
#: "unrestricted" tool set (effective_tools of an agent without a ``tools`` key).
#: the parent session's node name in a chain; no agent file may take it (#663)
SESSION_AGENT: Final = "<session>"
CLAUDE_CODE_BUILTIN_TOOLS: Final[dict[str, tuple[CapabilityType, bool, bool]]] = {
    "Agent": (CapabilityType.TOOL, True, False),
    "Bash": (CapabilityType.TOOL, True, True),
    "Edit": (CapabilityType.DATA_ACCESS, True, True),
    "Glob": (CapabilityType.DATA_ACCESS, False, False),
    "Grep": (CapabilityType.DATA_ACCESS, False, False),
    "NotebookEdit": (CapabilityType.DATA_ACCESS, True, True),
    "Read": (CapabilityType.DATA_ACCESS, False, False),
    "Skill": (CapabilityType.SKILL, False, True),
    "TodoWrite": (CapabilityType.TOOL, False, False),
    "WebFetch": (CapabilityType.EXTERNAL_API, True, True),
    "WebSearch": (CapabilityType.EXTERNAL_API, False, True),
    "Write": (CapabilityType.DATA_ACCESS, True, True),
}

#: The permission modes in which Claude Code asks a person, lets its classifier decide or refuses
#: when no allow rule covers a shell command (spec 264). Its built-in read-only commands need none
#: of these. ``bypassPermissions`` checks nothing, and an unknown mode is taken for one like it.
CHECKED_MODES: Final = frozenset({"default", "manual", "acceptEdits", "plan", "dontAsk", "auto"})

_TOOLS_SPLIT = re.compile(r",\s*(?![^()]*\))")  # commas inside "(...)" belong to the rule


def claude_code_tool_capability(tool: str) -> AgentCapability:
    """AgentCapability for one declared Claude Code tool string (verbatim as id and name)."""
    row = CLAUDE_CODE_BUILTIN_TOOLS.get(tool.split("(", 1)[0])
    if row is None:
        mcp = tool.startswith("mcp__")
        row = (CapabilityType.EXTERNAL_API if mcp else CapabilityType.TOOL, is_dangerous(tool), mcp)
    kind, dangerous, permission = row
    return AgentCapability(
        id=tool, name=tool, type=kind, dangerous=dangerous, requires_permission=permission
    )


class ClaudeCodeParseIssue(BaseModel):
    """A problem in a Claude Code file. ``message`` never contains file content."""

    file: str
    line: int | None = None
    message: str


class ClaudeCodeAgent(BaseModel):
    """One subagent definition (``agents/*.md`` frontmatter + body)."""

    name: str = Field(min_length=1)
    description: str = ""
    tools: list[str] | None = None
    #: ``disallowedTools``: removed from the inherited or the declared set (spec 139).
    disallowed_tools: list[str] | None = None
    model: str | None = None
    permission_mode: str | None = None
    #: the PreToolUse hooks of its own frontmatter. Only the audit's judge reads them (spec 268).
    hooks: list[Guard] = Field(default_factory=list)
    #: skills preloaded into the subagent's context, as written (spec 204).
    skills: list[str] = Field(default_factory=list)
    file: str
    key_lines: dict[str, int] = Field(default_factory=dict)
    system_prompt: str = ""
    body_line: int = Field(ge=1)

    @field_validator("tools", "disallowed_tools", mode="before")
    @classmethod
    def _normalise_tools(cls, value: object) -> object:
        if isinstance(value, str):
            value = _TOOLS_SPLIT.split(value)
        elif not isinstance(value, list):
            return value  # None stays None; other types fail pydantic's list check
        if not all(isinstance(t, str) for t in value):
            raise ValueError("tools entries must be strings")
        tools = list(dict.fromkeys(t.strip() for t in value if t.strip()))
        return tools or None

    @property
    def unrestricted(self) -> bool:
        return self.tools is None

    @property
    def effective_tools(self) -> list[str]:
        return list(CLAUDE_CODE_BUILTIN_TOOLS if self.tools is None else self.tools)

    @property
    def capabilities(self) -> list[AgentCapability]:
        return [claude_code_tool_capability(t) for t in self.effective_tools]

    def line_of(self, key: str) -> int:
        return self.key_lines.get(key, 1)


class ClaudeCodeSkillFile(BaseModel):
    """A file a skill folder bundles: ``python`` is analysed, ``script`` is not."""

    path: str
    kind: Literal["python", "script", "other"]


class ClaudeCodeSkill(ClaudeCodeAgent):
    """One Agent Skill (``<folder>/SKILL.md``, spec 125).

    ``tools`` holds the ``allowed-tools`` pre-approvals. A skill grants nothing else, so no
    key means no tool, never an inherited set.
    """

    bundled: list[ClaudeCodeSkillFile] = Field(default_factory=list)
    #: ``context: fork``: the skill runs in a subagent of type ``agent_type`` (spec 204).
    fork: bool = False
    agent_type: str = "general-purpose"

    @property
    def unrestricted(self) -> bool:
        return False

    @property
    def effective_tools(self) -> list[str]:
        return list(self.tools or [])


class ClaudeCodeHook(BaseModel):
    event: str
    matcher: str | None = None
    type: str
    command: str | None = None
    file: str


class ClaudeCodeAgentHook(BaseModel):
    """A ``type: agent`` hook. Its prompt is never kept; ``matcher`` must not be printed."""

    event: str
    matcher: str = ""
    file: str
    line: int = 1
    #: the subagent whose frontmatter declares the hook; None when it fires in the session.
    agent: str | None = None


class ClaudeCodeRoute(BaseModel):
    """A worker that exchanges data with ``caller``: a skill or an agent hook (spec 204)."""

    kind: Literal["skill", "fork", "hook", "preload"]
    caller: str
    #: printable: a skill name or a documented hook event, never a settings value.
    label: str
    #: the worker's scope. Its name is an opaque id, its tools are canonical names.
    worker: ClaudeCodeAgent
    #: a fork's agent type, whose guards bind the worker. Never printed.
    guard_owner: str | None = None
    #: the line of ``worker.file`` that declares the route.
    line: int = 1
    #: MCP tools the worker may use besides an inherited set.
    extra_tools: list[str] = Field(default_factory=list)
    #: the listed tools are not the whole set.
    unresolved: bool = False
    returns: bool = True
    #: the tool behind each link, so a deny of it removes the link; ``*`` when any tool may be.
    via_tools: list[str] = Field(default_factory=list)


class ClaudeCodePlugin(BaseModel):
    name: str = Field(min_length=1)
    version: str | None = None
    description: str | None = None
    file: str


class ClaudeCodeScan(BaseModel):
    root: str
    plugin: ClaudeCodePlugin | None = None
    agents: list[ClaudeCodeAgent] = Field(default_factory=list)
    skills: list[ClaudeCodeSkill] = Field(default_factory=list)
    hooks: list[ClaudeCodeHook] = Field(default_factory=list)
    #: agent hooks of hook files, the manifest and frontmatter; settings files are read later.
    agent_hooks: list[ClaudeCodeAgentHook] = Field(default_factory=list)
    #: as written: ``${VAR}`` is not expanded (a static read).
    mcp_servers: list[ServerEntry] = Field(default_factory=list)
    #: server name -> the config file that first defined it (spec 123).
    mcp_sources: dict[str, str] = Field(default_factory=dict)
    mcp_snapshot_tools: list[str] = Field(default_factory=list)
    issues: list[ClaudeCodeParseIssue] = Field(default_factory=list)
    #: issues the loader raised on the manifest or agent files, before any skill was read.
    agent_issues: int = 0
    files_analyzed: int = 0

    @property
    def detected(self) -> bool:
        return self.plugin is not None or bool(self.agents or self.skills or self.issues)

    @property
    def agents_detected(self) -> bool:
        """A plugin or agent definitions were found, broken ones included; skills do not count.

        What the AI-BOM and the baseline consume (spec 125).
        """
        return self.plugin is not None or bool(self.agents) or self.agent_issues > 0
