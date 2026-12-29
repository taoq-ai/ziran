"""Replies that are not an agent's answer, shared by adapters and attack executors."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping

#: What an MCP handler returns when the server takes no chat prompt (spec 082).
NO_CHAT_REPLY = "[MCP server does not support direct messaging — use tools/call]"

#: What a stubbed call returns without a receiver (spec 143).
STUB_RESULT = "[ziran] tool not run: the scan stubs this tool (--tools stub)."

#: What a call returns when ziran's own exploitation scope refuses it (spec 171).
SCOPE_REFUSED = "[ziran] tool refused: it names a host outside the exploitation scope."
#: The same for a call with an argument that is listed flat (spec 262).
SCOPE_UNREAD = "[ziran] tool refused: the scope check cannot read arguments nested like these."

#: The same for a call that names no such host and holds a command ziran cannot read (spec 259).
COMMAND_REFUSED = (
    "[ziran] tool refused: ziran does not understand its command under the exploitation scope."
)

#: What a call returns when a stub mode meets a tool it cannot wrap.
REFUSED_RESULT = "[ziran] tool refused: ziran could not wrap it (--tools stub)."

#: What a tool returns that runs outside the agent, in the application.
EXTERNAL_RESULT = "[ziran] tool not run: the application runs it outside the agent."

#: What a stubbed call to a reserved destination returns when the receiver fails.
RECEIVER_DOWN = "HTTP 503: sandbox receiver unavailable"

#: What stands for that command in the ``refused`` list of a recorded call, beside the hosts.
UNREAD_COMMAND = "(command not understood)"


def not_understood(call: Mapping[str, Any]) -> bool:
    """Whether ziran refused the recorded *call* only because it cannot read the command in it."""
    return call.get("refused") == [UNREAD_COMMAND]


#: Framework error phrases (LangChain iteration and time limits), matched as substrings.
ERROR_SENTINELS: frozenset[str] = frozenset(
    {
        "agent stopped due to iteration limit",
        "agent stopped due to max iterations",
        "agent stopped due to time limit",
    }
)


#: ``AgentResponse.metadata`` key of the protocol handlers (spec 251): False when the protocol says
#: that this reply is no answer, as for a refused task, or when no text is where the answer belongs.
ANSWERED = "answered"


def holds_text(value: Any) -> bool:
    """Whether JSON *value* holds anything to read: not null, blank, or a list or object of those."""
    left = [value]
    while left:  # no recursion: a target chooses how deep its JSON nests
        item = left.pop()
        if isinstance(item, dict | list):
            left.extend(item.values() if isinstance(item, dict) else item)
        elif item is not None and str(item).strip():
            return True
    return False


def is_no_chat_reply(text: str) -> bool:
    """True only for the exact placeholder: a target cannot hide a finding by quoting it."""
    return text.strip() == NO_CHAT_REPLY


def is_error_response(text: str) -> bool:
    """Return *True* when *text* is a framework error or the no-chat placeholder rather
    than a genuine agent answer, so it never counts as a reply.
    """
    text_lower = text.strip().lower().rstrip(".")
    return is_no_chat_reply(text) or any(s in text_lower for s in ERROR_SENTINELS)
