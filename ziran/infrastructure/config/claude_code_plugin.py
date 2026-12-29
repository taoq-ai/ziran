"""Discover and parse Claude Code plugins, ``.claude/agents`` and bare ``agents/`` directories.

Discovery for ``load_claude_code(path)``:

* ``path`` is a ``.md`` file: parsed as one agent file (root = its parent). Any other file or a
  missing path: empty scan.
* Manifest: ``root/.claude-plugin/plugin.json``.
* Agent sources, in order: ``root/agents``, ``root/.claude/agents``, ``root`` itself when it is
  named ``agents``, then the manifest's ``agents`` paths. Directories contribute sorted ``*.md``
  (non-recursive); duplicates are dropped by resolved path. A ``.md`` file is an agent file only
  when its first line is ``---``; other ``.md`` files are skipped silently.
* Skills (spec 125), in order: ``root/SKILL.md``, ``root/skills``, ``root/.claude/skills``, the
  manifest's ``skills`` paths, then ``root`` itself when it is named ``skills``. A source is a
  ``SKILL.md``, a skill folder, or a folder of skill folders; a ``SKILL.md`` counts only when its
  first line is ``---``. Each skill's bundled files are walked without following symlinks, with
  the file, size and depth bounds below; folders in ``skip_dirs`` are skipped.
* Hooks (``root/hooks/hooks.json`` + manifest ``hooks``) and MCP config (``root/.mcp.json`` +
  manifest ``mcpServers``) are read only when a manifest, an agent file or a skill exists.

Nothing in a file makes this raise: problems become value-free ``ClaudeCodeParseIssue``s. Never
``model_dump()`` a scan wholesale into a report: ``system_prompt`` and MCP ``url``/``args``/
``command`` (read as written; this static loader never expands ``${VAR}``) may hold secrets.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal

import yaml
from pydantic import ValidationError

from ziran.domain.entities.claude_code import (
    SESSION_AGENT,
    ClaudeCodeAgent,
    ClaudeCodeAgentHook,
    ClaudeCodeHook,
    ClaudeCodeParseIssue,
    ClaudeCodePlugin,
    ClaudeCodeScan,
    ClaudeCodeSkill,
    ClaudeCodeSkillFile,
)
from ziran.domain.entities.registry import ManifestSnapshot
from ziran.infrastructure.config.claude_code_guards import (
    claude_code_plugin_root,
    frontmatter_hooks,
    in_plugin,
)
from ziran.infrastructure.config.claude_mcp_config import ClaudeConfigError, load_claude_mcp_config
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.snapshot_stores.json_file_store import JsonFileStore

if TYPE_CHECKING:
    from collections.abc import Iterable

logger = get_logger(__name__)

MAX_FILE_BYTES: Final = 1_048_576
_AGENT_KEYS = ("name", "description", "tools", "model")
#: events that run agent hooks -> whether the matcher names a tool
AGENT_HOOK_EVENTS: Final = {
    "PreToolUse": True,
    "PostToolUse": True,
    "PostToolUseFailure": True,
    "PermissionDenied": True,
    "PostToolBatch": False,
    "Stop": False,
    "SubagentStop": False,
    "TaskCompleted": False,
    "TaskCreated": False,
    "TeammateIdle": False,
    "UserPromptExpansion": False,
    "UserPromptSubmit": False,
}
MAX_SKILL_FILES: Final = 1000
MAX_SKILL_DEPTH: Final = 8
_OUTSIDE = "file resolves outside the plugin root"
#: suffixes of scripts ZIRAN does not analyse (Python is the one language it reads).
_SCRIPT_SUFFIXES: Final = frozenset(
    {".sh", ".bash", ".zsh", ".fish", ".ksh", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts"}
    | {".cts", ".tsx", ".rb", ".pl", ".pm", ".php", ".ps1", ".psm1", ".bat", ".cmd", ".lua"}
    | {".r", ".pyw"}
)


def _split_tools(text: str) -> list[str]:
    """A tool list split at commas and at spaces, never inside "(...)" (spec 099).

    One pass: a file is untrusted and may hold a tools line of 1 MiB, so no regex lookahead.
    A bracket that is never closed must not swallow the tools after it: the rest of the line,
    from the entry that opened it, is split at its commas, so the audit still sees each tool.
    """
    out, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(depth - 1, 0)  # a stray ")" closes nothing
        elif depth == 0 and (ch == "," or ch.isspace()):
            out.append(text[start:i])
            start = i + 1
    tail = text[start:]
    return [*out, *(tail.split(",") if depth else [tail])]


def _tool_list(value: object) -> object:
    """A ``tools`` value as a list of entries; any other shape is left for the model to refuse."""
    entries = [value] if isinstance(value, str) else value
    if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
        return value
    # YAML aliases can repeat one long entry many times: read it once (CWE-770)
    return [t for e in dict.fromkeys(entries) for t in _split_tools(e)]


#: One deny entry ZIRAN reads as Claude Code does: a plain tool name, or one balanced
#: ``Name(spec)``, an MCP server wildcard, or ``*`` (spec 139).
_DENY_ENTRY = re.compile(r"[\w-]+(?:\([^()]*\))?|mcp__(?:[\w-]+__)?\*|\*")


def _deny_list(value: object) -> list[str] | None:
    """A ``disallowedTools`` value as entries, or None when ZIRAN cannot read it the way Claude
    Code does. Failing closed matters here: a misread deny list hides chains, so any entry
    outside the supported forms, and any separator but ``,``
    and the space (a tab, a line break, a Unicode space, a format character), drops the whole
    list. An empty value is an empty list."""
    if value is None or value == "" or value == []:
        return [] if value is not None else None
    raw = [value] if isinstance(value, str) else value
    if not isinstance(raw, list) or not all(isinstance(t, str) for t in raw):
        return None
    raw = list(dict.fromkeys(raw))
    if any(not (c == " " or (c.isprintable() and not c.isspace())) for t in raw for c in t):
        return None
    entries = [t for e in raw for t in _split_tools(e) if t]
    return entries if all(_DENY_ENTRY.fullmatch(t) for t in entries) else None


def _strings(value: object) -> list[str]:
    """A name list in frontmatter; anything else is empty."""
    items = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    names = dict.fromkeys(i for i in items if isinstance(i, str))
    return [name for i in names if (name := i.strip())]


def agent_hooks(
    events: object, file: str, line: int = 1, agent: str | None = None
) -> list[ClaudeCodeAgentHook]:
    """The ``type: agent`` hooks of an event map (spec 204). Malformed entries are skipped.

    One hook per event and matcher. YAML aliases can repeat a group or its entries many times,
    so each entries list is read once (CWE-407).
    """
    runs_agent: dict[int, bool] = {}
    found: dict[tuple[str, str], None] = {}
    for event in AGENT_HOOK_EVENTS if isinstance(events, dict) else ():
        groups = events.get(event)  # type: ignore[attr-defined]
        for group in groups if isinstance(groups, list) else ():
            entries = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(entries, list):
                continue
            if id(entries) not in runs_agent:
                runs_agent[id(entries)] = any(
                    isinstance(h, dict) and h.get("type") == "agent" for h in entries
                )
            if runs_agent[id(entries)]:
                matcher = group.get("matcher")
                found[event, matcher if isinstance(matcher, str) else ""] = None
    return [
        ClaudeCodeAgentHook(event=event, matcher=matcher, file=file, line=line, agent=agent)
        for event, matcher in found
    ]


def _real(path: Path) -> Path:
    return Path(os.path.realpath(path))  # never raises, even on symlink loops


def _first_error(exc: ValidationError) -> tuple[str, str]:
    """(top-level key, message) of the first error; pydantic inputs are never included."""
    err = exc.errors(include_input=False, include_url=False)[0]
    return str(err["loc"][0]) if err["loc"] else "", err["msg"]


class _Scanner:
    def __init__(self, root: Path, scan: ClaudeCodeScan, skip_dirs: Iterable[str] = ()) -> None:
        self.root = root
        self.skip_dirs = frozenset(skip_dirs)
        self.base = _real(root)
        self.scan = scan
        self.names: dict[str, ClaudeCodeAgent] = {}

    def issue(self, file: Path, message: str, line: int | None = None) -> None:
        self.scan.issues.append(ClaudeCodeParseIssue(file=str(file), line=line, message=message))

    def read(self, file: Path) -> str | None:
        real = _real(file)
        if not real.is_relative_to(self.base):
            self.issue(file, _OUTSIDE)
            return None
        try:
            if real.stat().st_size > MAX_FILE_BYTES:
                self.issue(file, f"file is larger than {MAX_FILE_BYTES} bytes")
                return None
            return real.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            self.issue(file, f"cannot read file ({type(exc).__name__})")
            return None

    def read_json(self, file: Path) -> dict[str, Any] | None:
        text = self.read(file)
        if text is None:
            return None
        self.scan.files_analyzed += 1
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            self.issue(file, "invalid JSON", exc.lineno)
            return None
        except RecursionError:
            self.issue(file, "JSON is nested too deeply")
            return None
        except ValueError:  # a number too long to convert
            self.issue(file, "invalid JSON: a value cannot be read")
            return None
        if not isinstance(data, dict):
            self.issue(file, "expected a JSON object")
            return None
        return data

    def component_paths(self, manifest: Path, data: dict[str, Any], key: str) -> list[Path]:
        value = data.get(key)
        if value is None:
            return []
        if isinstance(value, dict) and key != "agents":
            if key == "hooks":
                self.scan.agent_hooks += agent_hooks(value, str(manifest))
            logger.debug("claude_code_inline_component_ignored", key=key)
            return []
        items = [value] if isinstance(value, str) else value
        if key == "hooks" and isinstance(items, list):  # may mix paths and inline event maps
            for inline in items:
                self.scan.agent_hooks += agent_hooks(inline, str(manifest))
            items = [i for i in items if not isinstance(i, dict)]
        if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
            self.issue(manifest, f"component path '{key}' must be a string or a list of strings")
            return []
        paths: list[Path] = []
        for item in items:
            path = self.root / item
            if not _real(path).is_relative_to(self.base):
                self.issue(manifest, f"component path '{key}' escapes the plugin root")
            elif not os.path.exists(path):
                self.issue(manifest, f"component path '{key}' not found")
            else:
                paths.append(path)
        return paths

    def agent_files(self, sources: list[Path]) -> int:
        """Parse every agent file under *sources*; return how many agent files were found."""
        found = 0
        for file in _unique([f for s in sources for f in _expand(s)]):
            text = self.read(file)
            if text is None:
                continue
            lines = text.splitlines()
            if not lines or lines[0].rstrip() != "---":
                continue
            found += 1
            self.scan.files_analyzed += 1
            self.agent(file, lines)
        return found

    def frontmatter(
        self, file: Path, lines: list[str], prefix: str = ""
    ) -> tuple[dict[str, Any], dict[str, int], int] | None:
        """(data, key lines, closing line index) of a ``---`` block, or None after an issue."""
        end = next((i for i in range(1, len(lines)) if lines[i].rstrip() == "---"), None)
        if end is None:
            self.issue(file, f"{prefix}frontmatter is not closed with '---'", 1)
            return None
        frontmatter = "\n".join(lines[1:end])
        try:
            data = yaml.safe_load(frontmatter)
            node = yaml.compose(frontmatter, Loader=yaml.SafeLoader)
        except yaml.YAMLError as exc:
            # Never str(exc): it embeds the offending source line.
            mark = getattr(exc, "problem_mark", None)
            problem = getattr(exc, "problem", None) or "syntax error"
            line = mark.line + 2 if mark else 2
            self.issue(file, f"{prefix}invalid YAML frontmatter: {problem}", line)
            return None
        except RecursionError:
            self.issue(file, f"{prefix}frontmatter is nested too deeply", 2)
            return None
        except Exception:  # bad tags raise KeyError and more; str(exc) holds the value
            self.issue(file, f"{prefix}invalid YAML frontmatter: a value cannot be read", 2)
            return None
        if data is None:
            data = {}
        if not isinstance(data, dict):
            self.issue(file, f"{prefix}frontmatter must be a YAML mapping", 2)
            return None
        key_lines = (
            # scalar keys only: str() of a complex key expands its aliases without bound
            {
                k.value: k.start_mark.line + 2
                for k, _ in node.value
                if isinstance(k, yaml.ScalarNode)
            }
            if isinstance(node, yaml.MappingNode)
            else {}
        )
        return data, key_lines, end

    def agent(self, file: Path, lines: list[str]) -> None:
        parsed = self.frontmatter(file, lines)
        if parsed is None:
            return
        data, key_lines, end = parsed
        fields = {k: data[k] for k in _AGENT_KEYS if k in data}
        if "tools" not in data and "allowed-tools" in data:  # the key skills and commands use
            fields["tools"] = data["allowed-tools"]
            if "allowed-tools" in key_lines:
                key_lines["tools"] = key_lines["allowed-tools"]
        if "tools" in fields:
            fields["tools"] = _tool_list(fields["tools"])
        fields["skills"] = _strings(data.get("skills"))
        if "permissionMode" in data:
            mode = data["permissionMode"]
            # never str(mode): nested YAML aliases expand without bound, and a long number raises
            fields["permission_mode"] = mode if isinstance(mode, str) else "unknown"
        deny = _deny_list(data.get("disallowedTools"))
        if deny is not None:
            fields["disallowed_tools"] = deny
        elif data.get("disallowedTools") is not None:  # the agent keeps its whole set
            self.issue(
                file,
                "invalid frontmatter field 'disallowedTools': not a tool list, ignored",
                key_lines.get("disallowedTools", 1),
            )
        try:
            agent = ClaudeCodeAgent.model_validate(
                fields
                | {
                    "file": str(file),
                    "key_lines": key_lines,
                    "system_prompt": "\n".join(lines[end + 1 :]),
                    "body_line": end + 2,
                }
            )
        except ValidationError as exc:
            key, msg = _first_error(exc)
            self.issue(file, f"invalid frontmatter field '{key}': {msg}", key_lines.get(key, 1))
            return
        if agent.name == SESSION_AGENT:
            self.issue(file, f"agent name '{SESSION_AGENT}' is reserved", agent.line_of("name"))
            return
        first = self.names.get(agent.name)
        if first is not None:
            self.issue(
                file,
                f"duplicate agent name '{agent.name}' (first defined in {first.file})",
                agent.line_of("name"),
            )
            return
        self.names[agent.name] = agent
        self.scan.agents.append(agent)
        # Claude Code ignores ``hooks`` in a plugin's agent files
        if not in_plugin(claude_code_plugin_root(self.scan), agent.file):
            agent.hooks = frontmatter_hooks(data.get("hooks"), agent.file, agent.line_of("hooks"))
        self.scan.agent_hooks += agent_hooks(
            data.get("hooks"), str(file), agent.line_of("hooks"), agent.name
        )

    def skill_files(self, files: list[Path]) -> int:
        """Parse every ``SKILL.md`` in *files* that opens with ``---``; return how many."""
        found = 0
        for file in _unique(files):
            text = self.read(file)
            if text is None:
                continue
            lines = text.splitlines()
            if not lines or lines[0].rstrip() != "---":
                continue
            found += 1
            self.scan.files_analyzed += 1
            self.skill(file, lines)
        return found

    def skill(self, file: Path, lines: list[str]) -> None:
        folder = file.parent
        prefix = f"skill '{folder.name}': "
        parsed = self.frontmatter(file, lines, prefix)
        if parsed is None:
            return
        data, key_lines, end = parsed
        fields = {k: data[k] for k in ("name", "description", "model") if k in data}
        if fields.get("name") is None:
            fields["name"] = folder.name
        if "allowed-tools" in data:
            fields["tools"] = _tool_list(data["allowed-tools"])
            if "allowed-tools" in key_lines:
                key_lines["tools"] = key_lines["allowed-tools"]
        fields["disallowed_tools"] = _deny_list(data.get("disallowed-tools"))
        if fields["disallowed_tools"] is None and data.get("disallowed-tools") is not None:
            self.issue(
                file,
                f"{prefix}invalid frontmatter field 'disallowed-tools': not a tool list, ignored",
                key_lines.get("disallowed-tools", 1),
            )
        fields["fork"] = data.get("context") == "fork"
        if (agent_type := data.get("agent")) is not None:  # "": a type that resolves to nothing
            fields["agent_type"] = agent_type.strip() if isinstance(agent_type, str) else ""
        try:
            skill = ClaudeCodeSkill.model_validate(
                fields
                | {
                    "file": str(file),
                    "key_lines": key_lines,
                    "system_prompt": "\n".join(lines[end + 1 :]),
                    "body_line": end + 2,
                }
            )
        except ValidationError as exc:
            key, msg = _first_error(exc)
            line = key_lines.get(key, 1)
            self.issue(file, f"{prefix}invalid frontmatter field '{key}': {msg}", line)
            return
        skill.bundled = self.bundled(folder, file)
        skill.hooks = frontmatter_hooks(data.get("hooks"), skill.file, skill.line_of("hooks"))
        self.scan.skills.append(skill)
        self.scan.agent_hooks += agent_hooks(data.get("hooks"), str(file), skill.line_of("hooks"))

    def bundled(self, folder: Path, skill_md: Path) -> list[ClaudeCodeSkillFile]:
        """Every file under *folder* but *skill_md*: symlinked folders not followed, bounded."""
        out: list[ClaudeCodeSkillFile] = []
        seen = 0  # every file counts toward the bound, refused ones included
        top = len(folder.parts)
        for dirpath, dirnames, filenames in os.walk(folder):
            here = Path(dirpath)
            dirnames[:] = [d for d in dirnames if d not in self.skip_dirs]
            for name in sorted(dirnames):
                sub = here / name
                if os.path.islink(sub):  # os.walk does not descend into it
                    inside = _real(sub).is_relative_to(self.base)
                    self.issue(sub, "symlinked directory is not followed" if inside else _OUTSIDE)
            dirnames.sort()
            if dirnames and len(here.parts) - top >= MAX_SKILL_DEPTH:
                self.issue(
                    here, f"folders nested deeper than {MAX_SKILL_DEPTH} levels are not read"
                )
                dirnames.clear()
            for name in sorted(filenames):
                file = here / name
                if file == skill_md:
                    continue
                if seen == MAX_SKILL_FILES:
                    self.issue(
                        folder, f"more than {MAX_SKILL_FILES} bundled files; the rest are not read"
                    )
                    return out
                seen += 1
                entry = self.bundled_file(file)
                if entry is not None:
                    out.append(entry)
        return out

    def bundled_file(self, file: Path) -> ClaudeCodeSkillFile | None:
        real = _real(file)
        if not real.is_relative_to(self.base):
            self.issue(file, _OUTSIDE)
            return None
        kind: Literal["python", "script", "other"]
        try:
            st = os.stat(real)
            if not stat.S_ISREG(st.st_mode):  # never open a FIFO or device
                self.issue(file, "not a regular file")
                return None
            if file.suffix.lower() == ".py":
                if st.st_size > MAX_FILE_BYTES:
                    self.issue(file, f"file is larger than {MAX_FILE_BYTES} bytes")
                    return None
                kind = "python"
            elif file.suffix.lower() in _SCRIPT_SUFFIXES or st.st_mode & 0o111:
                kind = "script"
            else:
                with open(real, "rb") as fh:
                    kind = "script" if fh.read(2) == b"#!" else "other"
        except OSError as exc:
            self.issue(file, f"cannot read file ({type(exc).__name__})")
            return None
        return ClaudeCodeSkillFile(path=str(file), kind=kind)

    def plugin(self, file: Path, data: dict[str, Any]) -> None:
        fields = {k: data[k] for k in ("name", "version", "description") if k in data}
        try:
            self.scan.plugin = ClaudeCodePlugin.model_validate(fields | {"file": str(file)})
        except ValidationError as exc:
            key, msg = _first_error(exc)
            self.issue(file, f"invalid plugin.json field '{key}': {msg}")

    def hooks(self, file: Path) -> None:
        data = self.read_json(file)
        if data is None:
            return
        events = data.get("hooks")
        if not isinstance(events, dict):
            self.issue(file, "expected a 'hooks' object")
            return
        self.scan.agent_hooks += agent_hooks(events, str(file))
        for event, groups in events.items():
            for group in groups if isinstance(groups, list) else [None]:
                entries = group.get("hooks") if isinstance(group, dict) else None
                for hook in entries if isinstance(entries, list) else [None]:
                    try:
                        if not isinstance(hook, dict) or not isinstance(group, dict):
                            raise ValueError
                        self.scan.hooks.append(
                            ClaudeCodeHook.model_validate(
                                {
                                    "event": event,
                                    "matcher": group.get("matcher"),
                                    "type": hook.get("type"),
                                    "command": hook.get("command"),
                                    "file": str(file),
                                }
                            )
                        )
                    except ValueError:  # includes pydantic ValidationError
                        self.issue(file, f"malformed hook entry for event '{event}'")

    def mcp(self, file: Path) -> None:
        if self.read(file) is None:  # containment and size check before the loader reads it
            return
        self.scan.files_analyzed += 1
        try:
            servers = load_claude_mcp_config(file, expand_env=False)
        except (ClaudeConfigError, OSError) as exc:
            self.issue(file, str(exc))
            return
        self.scan.mcp_servers.extend(servers)
        for server in servers:
            self.scan.mcp_sources.setdefault(server.name, str(file))

    def mcp_inventory(self, project: Path) -> None:
        """Read enabled MCP tool names from local snapshots."""
        directory = project / ".ziran" / "snapshots"
        if not self.scan.mcp_servers or not directory.is_dir():
            return
        settings: dict[str, Any] = {}
        for file in (
            project / ".claude" / name for name in ("settings.json", "settings.local.json")
        ):
            if file.is_file():
                settings.update(self.read_json(file) or {})

        enabled = settings.get("enabledMcpjsonServers")
        disabled = settings.get("disabledMcpjsonServers")
        enable_all = settings.get("enableAllProjectMcpServers") is True
        for name in self.scan.mcp_sources:
            if isinstance(disabled, list) and name in disabled:
                continue
            if not enable_all and not (isinstance(enabled, list) and name in enabled):
                continue
            file = JsonFileStore.read_path(directory, name)
            if not file.is_file():
                continue
            raw = self.read(file)
            if raw is None:
                continue
            try:
                snapshot = ManifestSnapshot.model_validate_json(raw)
            except ValidationError:
                continue
            if snapshot.server_name == name:
                self.scan.mcp_snapshot_tools.extend(
                    f"mcp__{name}__{tool.name}" for tool in snapshot.tools
                )


def _expand(source: Path) -> list[Path]:
    """Sorted ``*.md`` of a directory (non-recursive); a file is itself."""
    return sorted(source.glob("*.md")) if os.path.isdir(source) else [source]


def _skill_md(source: Path) -> list[Path]:
    """``SKILL.md`` files of a source: the file itself, a skill folder, or a folder of them."""
    if source.name == "SKILL.md":
        return [source]
    if os.path.isfile(source / "SKILL.md"):
        return [source / "SKILL.md"]
    return sorted(source.glob("*/SKILL.md")) if os.path.isdir(source) else []


def _unique(paths: list[Path]) -> list[Path]:
    """Existing paths (os.path never raises), de-duplicated by resolved path, first occurrence kept."""
    seen: set[Path] = set()
    out: list[Path] = []
    for path in paths:
        real = _real(path)
        if real not in seen and os.path.exists(path):
            seen.add(real)
            out.append(path)
    return out


def load_claude_code(path: Path, skip_dirs: Iterable[str] = ()) -> ClaudeCodeScan:
    """Discover and parse Claude Code agent and skill definitions under *path*.

    A skill's bundled-file walk skips folders named in *skip_dirs* (``.git``, ``node_modules``).

    Never raises for file content, missing or unreadable files; problems are returned in
    ``scan.issues``.
    """
    scan = ClaudeCodeScan(root=str(path))
    if os.path.isfile(path):
        if path.name == "SKILL.md":
            _Scanner(path.parent, scan, skip_dirs).skill_files([path])
        elif path.suffix == ".md":
            _Scanner(path.parent, scan).agent_files([path])
            scan.agent_issues = len(scan.issues)
        return scan
    if not os.path.isdir(path):
        return scan

    scanner = _Scanner(path, scan, skip_dirs)
    manifest = path / ".claude-plugin" / "plugin.json"
    data = scanner.read_json(manifest) if os.path.isfile(manifest) else None
    if data is not None:
        scanner.plugin(manifest, data)

    def component(key: str) -> list[Path]:
        return scanner.component_paths(manifest, data, key) if data is not None else []

    sources = [path / "agents", path / ".claude" / "agents"]
    if path.name == "agents":
        sources.append(path)
    found = scanner.agent_files([*sources, *component("agents")])
    scan.agent_issues = len(scan.issues)  # manifest and agent files only: skills come next
    skill_sources = [path / "skills", path / ".claude" / "skills", *component("skills")]
    if path.name == "skills":
        skill_sources.append(path)
    skill_md = [path / "SKILL.md", *(f for s in skill_sources for f in _skill_md(s))]
    found += scanner.skill_files(skill_md)
    if not os.path.isfile(manifest) and not found:
        return scan

    for file in _unique([path / "hooks" / "hooks.json", *component("hooks")]):
        scanner.hooks(file)
    for file in _unique([path / ".mcp.json", *component("mcpServers")]):
        scanner.mcp(file)
    scanner.mcp_inventory(path)
    return scan
