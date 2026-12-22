"""Resolve the skills and agent hooks of a scan to routes between scopes (spec 204, #663).

Semantics: https://code.claude.com/docs/en/skills (``context``, ``agent``, ``allowed-tools``),
https://code.claude.com/docs/en/sub-agents (``skills``, scoped names, built-in types) and
https://code.claude.com/docs/en/hooks (agent hooks, matchers, what ``ok: false`` returns).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from ziran.domain.entities.claude_code import (
    CLAUDE_CODE_BUILTIN_TOOLS,
    SESSION_AGENT,
    ClaudeCodeAgent,
    ClaudeCodeRoute,
)
from ziran.infrastructure.config.claude_code_guards import (
    claude_code_plugin_root,
    settings_files,
    tool_name,
)
from ziran.infrastructure.config.claude_code_plugin import AGENT_HOOK_EVENTS, agent_hooks

if TYPE_CHECKING:
    from ziran.domain.entities.claude_code import (
        ClaudeCodeAgentHook,
        ClaudeCodeScan,
        ClaudeCodeSkill,
    )

#: built-in agent types whose tools are documented -> the tools they lack
_BUILTIN_TYPES: Final[dict[str, list[str]]] = {
    "general-purpose": [],
    "claude": [],
    "Explore": ["Edit", "Write", "NotebookEdit"],
    "Plan": ["Edit", "Write", "NotebookEdit"],
}
#: events whose ``reason`` goes back to the conversation that fired them
_RETURNS: Final = frozenset(
    {"PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop", "TaskCompleted", "TaskCreated"}
)
_CHECK_TOOLS: Final = ("Read", "Grep", "Glob")


def _opaque(kind: str, scan: ClaudeCodeScan, *parts: str) -> str:
    file, *rest = parts
    path = Path(file)
    if path.is_relative_to(scan.root):
        file = path.relative_to(scan.root).as_posix()
    digest = hashlib.sha256("\0".join((file, *rest)).encode("utf-8", "surrogatepass"))
    return f"<{kind}:{digest.hexdigest()[:12]}>"


def _settings(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _denied_skills(settings: list[dict[str, Any]]) -> set[str]:
    """The names and ``prefix *`` patterns of ``Skill`` deny rules; ``*`` is every skill."""
    found = set()
    for data in settings:
        permissions = data.get("permissions")
        deny = permissions.get("deny") if isinstance(permissions, dict) else None
        for rule in deny if isinstance(deny, list) else ():
            if rule == "Skill":
                found.add("*")
            elif isinstance(rule, str) and rule.startswith("Skill(") and rule.endswith(")"):
                spec = rule[6:-1].removeprefix("skill:")
                found.add(spec[:-2] + " *" if spec.endswith(":*") else spec)
    return found


class _Names:
    """Local agent and skill names; a plugin's own components also answer to ``plugin:name``."""

    def __init__(self, scan: ClaudeCodeScan) -> None:
        self.plugin = scan.plugin.name if scan.plugin else None
        self.root = claude_code_plugin_root(scan)
        self.agents: dict[str, ClaudeCodeAgent] = {}
        for agent in scan.agents:
            for name in self.of(agent):
                # a bare plugin name never replaces a built-in type; a project agent does
                if not (self.in_plugin(agent) and name in _BUILTIN_TYPES):
                    self.agents[name] = agent
        self.owners = {SESSION_AGENT, *(a.name for a in scan.agents)}
        # the folder name invokes a skill too
        self.skills = {n for s in scan.skills for n in (*self.of(s), Path(s.file).parent.name)}

    def in_plugin(self, component: ClaudeCodeAgent) -> bool:
        """Whether the plugin ships the file; ``.claude/`` belongs to the project."""
        return self.root is not None and not Path(os.path.abspath(component.file)).is_relative_to(
            self.root / ".claude"
        )

    def of(self, component: ClaudeCodeAgent) -> tuple[str, ...]:
        if self.plugin is None or not self.in_plugin(component):
            return (component.name,)
        prefix = f"{self.plugin}:"
        return component.name, prefix + component.name.removeprefix(prefix)

    def denied(self, skill: ClaudeCodeSkill, rules: set[str]) -> bool:
        """Whether a ``Skill(...)`` deny names the skill, exactly, as a prefix or by plugin."""
        called = self.of(skill)
        patterns = {"*", *called, *(f"{n} *" for n in called)}
        if len(called) > 1:
            patterns.add(f"{self.plugin} *")
        return not rules.isdisjoint(patterns)


def _skill_routes(
    skill: ClaudeCodeSkill, scan: ClaudeCodeScan, names: _Names, lengths: set[int]
) -> list[ClaudeCodeRoute]:
    denied = skill.disallowed_tools or []
    if "*" in denied:  # every tool, so nothing crosses
        return []
    base = {"file": skill.file, "body_line": 1, "disallowed_tools": denied}
    worker_id = _opaque("skill", scan, skill.file)
    # a selector is dropped from the name, so only a whole-tool grant is known as granted
    whole: dict[str, None] = {}
    scoped: dict[str, None] = {}
    for grant in skill.tools or ():
        name = tool_name(grant, scan.mcp_sources, lengths)
        exact = name != "*" and grant.partition("(")[2] in ("", "*)")
        (whole if exact else scoped)[name] = None
    if skill.fork:
        agent = names.agents.get(skill.agent_type)
        lacks = _BUILTIN_TYPES.get(skill.agent_type)
        if agent is not None:
            own = agent.disallowed_tools or []
            if "*" in own:  # Claude Code ignores such a list in an agent file (spec 139)
                own = []
            worker = agent.model_copy(
                update={
                    "name": worker_id,
                    "file": skill.file,
                    "disallowed_tools": [*own, *denied],
                }
            )
        else:
            base["disallowed_tools"] = [*(lacks or ()), *denied]
            worker = ClaudeCodeAgent.model_validate({"name": worker_id, **base})
        # an unlisted type that shares a scan agent's name is not that agent
        owner = agent.name if agent else skill.agent_type
        return [
            ClaudeCodeRoute(
                kind="fork",
                caller=SESSION_AGENT,
                label=skill.name,
                worker=worker,
                guard_owner=owner if agent or owner not in names.owners else None,
                line=skill.line_of("context"),
                extra_tools=[
                    t for t in (*whole, *scoped) if t != "*" and t not in CLAUDE_CODE_BUILTIN_TOOLS
                ],
                unresolved=agent is None and lacks is None,
                via_tools=["Skill"],
            )
        ]
    return [
        ClaudeCodeRoute(
            kind="skill",
            caller=SESSION_AGENT,
            label=skill.name,
            worker=ClaudeCodeAgent.model_validate({"name": worker_id, "tools": tools, **base}),
            line=skill.line_of("tools"),
            unresolved=unresolved,
            via_tools=["Skill"],
        )
        for tools, unresolved in (
            (list(whole), False),
            ([t for t in scoped if t != "*" and t not in whole], True),
        )
        if tools
    ]


def _matched_tools(hook: ClaudeCodeAgentHook, scan: ClaudeCodeScan, lengths: set[int]) -> list[str]:
    """The tools a hook waits for; ``*`` when any tool may fire it. No pattern is ever run."""
    if not AGENT_HOOK_EVENTS[hook.event]:
        return ["*"]
    return [
        tool_name(t.strip(), scan.mcp_sources, lengths)
        for t in re.split(r"[|,]", hook.matcher)
        if t.strip()
    ] or ["*"]


def _hook_routes(
    hooks: list[ClaudeCodeAgentHook], scan: ClaudeCodeScan, names: _Names, lengths: set[int]
) -> list[ClaudeCodeRoute]:
    plugin_agents = {a.name for a in scan.agents if names.in_plugin(a)}
    groups: dict[tuple[str, str | None, str], ClaudeCodeAgentHook] = {}
    tools: dict[tuple[str, str | None, str], dict[str, None]] = {}
    for hook in hooks:
        if hook.agent in plugin_agents:
            continue  # Claude Code ignores ``hooks`` in a plugin's agent files
        key = (hook.file, hook.agent, hook.event)
        groups.setdefault(key, hook)
        tools.setdefault(key, {}).update(dict.fromkeys(_matched_tools(hook, scan, lengths)))
    return [
        ClaudeCodeRoute(
            kind="hook",
            caller=hook.agent or SESSION_AGENT,
            label=hook.event,
            worker=ClaudeCodeAgent(
                name=_opaque("hook", scan, hook.file, hook.event),
                tools=list(_CHECK_TOOLS),
                file=hook.file,
                body_line=1,
            ),
            line=hook.line,
            unresolved=True,
            # a subagent's own Stop hook runs as SubagentStop and continues that subagent
            returns=hook.event in _RETURNS
            or (hook.agent is not None and hook.event == "SubagentStop"),
            via_tools=list(tools[key]),
        )
        for key, hook in groups.items()
    ]


def extract_claude_code_routes(
    scan: ClaudeCodeScan, *, user_settings: bool = False
) -> list[ClaudeCodeRoute]:
    """Every skill and agent hook that exchanges data with the session or a subagent.

    Names resolve inside the scan only. Nothing a settings file or a matcher holds is kept in a
    route, and an unresolved name only as ``guard_owner``. The home settings are opt-in.
    """
    names = _Names(scan)
    lengths = set(map(len, scan.mcp_sources))
    files = [(str(path), _settings(path)) for path in settings_files(scan, user_settings)]
    denied = _denied_skills([data for _, data in files])
    routes = []
    unused = set()
    for skill in scan.skills:
        if names.denied(skill, denied):
            unused.add(skill.file)
        else:
            routes += _skill_routes(skill, scan, names, lengths)
    hooks = [h for h in scan.agent_hooks if h.file not in unused]  # they need the skill to run
    hooks += (h for f, d in files for h in agent_hooks(d.get("hooks"), f))
    routes += _hook_routes(hooks, scan, names, lengths)
    for agent in scan.agents:
        missing = len(set(agent.skills) - names.skills)
        if missing:
            routes.append(
                ClaudeCodeRoute(
                    kind="preload",
                    caller=agent.name,
                    label=f"{missing} skill{'s' if missing > 1 else ''}",
                    worker=ClaudeCodeAgent(
                        name=_opaque("skill", scan, agent.file, "preload"),
                        file=agent.file,
                        body_line=1,
                    ),
                    unresolved=True,
                )
            )
    return routes
