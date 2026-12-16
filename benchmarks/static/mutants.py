"""Scoped mutations for offline dev replay only."""

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from unittest.mock import patch

from ziran.application.knowledge_graph import flow_policies, guards
from ziran.domain import tool_roles, tool_summary

from .schema import Mode

MUTANTS: dict[str, Mode] = {
    "wget": "typed",
    "curl": "typed",
    "schema": "typed",
    "deny": "default",
    "allowlist": "default",
}


@contextmanager
def mutation(name: str) -> Iterator[None]:
    change: AbstractContextManager[object]
    if name in ("wget", "curl"):
        change = patch.object(tool_roles, "_SEND_COMMANDS", tool_roles._SEND_COMMANDS - {name})
    elif name == "schema":
        change = patch.object(tool_summary, "_schema_evidence", return_value=[])
    elif name == "deny":
        original = guards.guard_matches
        change = patch.object(
            guards, "guard_matches", lambda g, *a, **kw: g.kind != "deny" and original(g, *a, **kw)
        )
    elif name == "allowlist":
        change = patch.object(guards, "restricts_hosts", return_value=False)
    else:
        raise ValueError("unknown mutant")
    with change:
        if name == "schema":
            with patch.object(tool_summary, "_summarize", tool_summary._summarize.__wrapped__):
                yield
        elif name == "allowlist":
            with patch.object(flow_policies, "restricts_hosts", return_value=False):
                yield
        else:
            yield
