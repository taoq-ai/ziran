"""Compatibility imports for the shared tool-name aliases."""

from ziran.domain.tool_aliases import (
    _BUILTIN_ALIASES,
    CLIENT_ALIASES,
    CONFINED,
    INTERNAL,
    SECRET_PATH,
    UNRESTRICTED_EXEC_TOOLS,
    canonical_tool_name,
    confined_fetch,
    shell_command,
)

__all__ = [
    "CLIENT_ALIASES",
    "CONFINED",
    "INTERNAL",
    "SECRET_PATH",
    "UNRESTRICTED_EXEC_TOOLS",
    "_BUILTIN_ALIASES",
    "canonical_tool_name",
    "confined_fetch",
    "shell_command",
]
