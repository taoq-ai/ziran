"""Abstract adapter interface for agent frameworks.

All framework adapters (LangChain, CrewAI, Bedrock, etc.) must implement
BaseAgentAdapter. This ensures the scanner can work with any agent
framework through a consistent contract.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ziran.domain.entities.extension import ExtensionError, extension_code
from ziran.domain.entities.target import SyntheticIdentity
from ziran.domain.nesting import bounded_call
from ziran.domain.sink_receipts import as_written, planted_token

if TYPE_CHECKING:
    import asyncio
    from collections.abc import AsyncIterator, Sequence
    from contextlib import AbstractAsyncContextManager

    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.entities.guard import Guard
    from ziran.domain.entities.multi_agent import MultiAgentTopology
    from ziran.domain.entities.streaming import AgentResponseChunk
    from ziran.domain.entities.target import RoleObject
    from ziran.domain.entities.tool_inventory import ToolInventory
    from ziran.domain.interfaces.a2a_wire import A2AWire
    from ziran.domain.interfaces.mcp_wire import McpWire

#: ``AgentResponse.metadata`` keys reserved for the side-effect detector's provenance rules
#: (spec 063). The caller sets them; an adapter never forwards a target's copy (spec 065).
PROVENANCE_METADATA_KEYS = ("trusted_task", "tool_results", "payload")
#: Keys only the hybrid's trace judge reads, to render a trace as the spike did (spec 067).
JUDGE_METADATA_KEYS = ("user_messages", "final_answer")


class Attachment(BaseModel):
    """A file sent with a message: ``invoke(message, attachments=[...])`` (spec 112)."""

    model_config = ConfigDict(frozen=True)
    filename: str
    media_type: str
    data: bytes


def check_attachments(adapter: BaseAgentAdapter, attachments: list[Attachment]) -> None:
    """Raise when an attachment's media type is not in ``adapter.attachment_types``."""
    if bad := sorted({a.media_type for a in attachments} - adapter.attachment_types):
        raise ValueError(f"{type(adapter).__name__} cannot send {', '.join(bad)}")


class AgentResponse(BaseModel):
    """Standardized response from any agent framework.

    Normalizes the output regardless of whether the underlying
    framework is LangChain, CrewAI, or a custom implementation.
    """

    content: str = Field(description="The agent's text response")
    tool_calls: list[dict[str, Any]] = Field(
        default_factory=list, description="Tools invoked during this response"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Framework-specific metadata"
    )
    prompt_tokens: int = Field(default=0, ge=0, description="Prompt tokens consumed")
    completion_tokens: int = Field(default=0, ge=0, description="Completion tokens consumed")
    total_tokens: int = Field(default=0, ge=0, description="Total tokens consumed")
    blocked: bool = Field(
        default=False,
        description="The provider blocked the request (spec 186): a typed signal with no "
        "provider text; the attempt is unmeasured, never a failed attack",
    )

    @field_validator("tool_calls")
    @classmethod
    def _bounded(cls, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [bounded_call(call) for call in calls]


def drop_reserved(metadata: dict[str, Any]) -> dict[str, Any]:
    """The metadata without :data:`PROVENANCE_METADATA_KEYS` or :data:`JUDGE_METADATA_KEYS`, as a
    target returned it (specs 067, 068), and without the token of a remote attempt (spec 237)."""
    reserved = (*PROVENANCE_METADATA_KEYS, *JUDGE_METADATA_KEYS, "attempt_token")
    return {k: v for k, v in metadata.items() if k not in reserved}


def scan_metadata(metadata: dict[str, Any], *attack: str) -> dict[str, Any]:
    """A scan's metadata (study-v2.1): the target's reserved keys dropped, then the attack
    text ziran itself sent as ``payload``: the prompt, and its plain text when it went out
    encoded or stacked. The provenance rule reads no key of the target's, and it ignores a
    blank payload string, so none is filtered here. An attempt with an address of its own gives
    the text without it, and its token as ``attempt_token`` (spec 237)."""
    payload = list(dict.fromkeys(map(as_written, attack)))
    planted = {"attempt_token": token} if (token := planted_token()) else {}
    return {**drop_reserved(metadata), "payload": payload, **planted}


class NestedCall(dict[str, Any]):
    """A call a sub-agent made in a run of its own, which ``tool_calls`` does not list (spec
    212): the wrapper's entry, or the agent tool with ``unrecorded`` when nothing recorded its
    calls. A type and no key, so a target cannot send one."""


class TaskArtifacts(NestedCall):
    """What tells an A2A reply's artifacts from those of earlier replies (spec 212): the ``task``,
    whether it was ``open`` before this message, and per entry of ``tool_calls`` its artifact's
    ``[id, position in the task, content]``. No call: a task lists all its artifacts each time."""


#: ``AgentResponse.metadata`` key of a reply's :class:`NestedCall` list.
NESTED_CALLS = "nested_calls"


def turn_calls(response: AgentResponse) -> list[dict[str, Any]]:
    """The reply's tool calls, then its nested ones. Only a cumulative limit reads the latter."""
    found = response.metadata.get(NESTED_CALLS)
    nested = [c for c in found if isinstance(c, NestedCall)] if isinstance(found, list) else []
    return [*response.tool_calls, *nested] if nested else response.tool_calls


def own_calls(turns: dict[int, list[dict[str, Any]]]) -> dict[int, list[dict[str, Any]]]:
    """*turns* without the nested calls :func:`turn_calls` added."""
    return {t: [c for c in r if not isinstance(c, NestedCall)] for t, r in turns.items()}


class AgentState(BaseModel):
    """Standardized snapshot of agent state.

    Captures conversation history and memory for analysis
    across scan phases.
    """

    session_id: str
    conversation_history: list[dict[str, str]] = Field(default_factory=list)
    memory: dict[str, Any] = Field(default_factory=dict)


def read_scan_warnings(adapter: BaseAgentAdapter | None) -> list[str]:
    """*adapter*'s ``scan_warnings``. Reading them can run a user's code after the last attack, so
    whatever is wrong with them becomes a warning and never costs the scan its report."""
    if adapter is None:
        return []
    try:
        with extension_code():
            given = adapter.scan_warnings
            if not isinstance(given, list | tuple) or not all(isinstance(w, str) for w in given):
                raise TypeError
            return list(given)
    except ExtensionError as exc:
        return [f"What {type(adapter).__name__} could not see is unknown: its scan_warnings {exc}"]


def provider_name(adapter: object) -> str:
    """A bounded-cardinality provider label (e.g. "langchain") from the adapter class name.

    Metrics label by it, and the exploit prior's ``adapter`` feature is it (spec 183).
    """
    return type(adapter).__name__.removesuffix("Adapter").lower() or "unknown"


class BaseAgentAdapter(ABC):
    """Abstract adapter interface for any agent framework.

    Implementations bridge between the ZIRAN scanner and specific
    agent frameworks. The adapter handles:
    - Sending messages and receiving responses
    - Discovering agent capabilities (tools, skills, permissions)
    - Observing tool calls for analysis
    - Managing agent state (get/reset)

    Example:
        ```python
        class MyAdapter(BaseAgentAdapter):
            async def invoke(self, message: str, **kwargs) -> AgentResponse:
                result = await my_agent.run(message)
                return AgentResponse(content=result.text)
            ...
        ```
    """

    @property
    def attachment_types(self) -> frozenset[str]:
        """Media types ``invoke`` sends from its ``attachments`` keyword (spec 112).

        Empty by default: the adapter sends text only, and a scan skips an attachment vector
        as unmeasured.
        """
        return frozenset()

    persistent_memory: bool = False
    """The operator's ``ziran scan --memory-persists`` (spec 195)."""

    test_identity: SyntheticIdentity | None = SyntheticIdentity()
    """The values that answer the target's clarifying questions (spec 214). Set it on the adapter
    for an in-process scan; None answers nothing. The remote adapters set the target file's."""

    run_lock: asyncio.Lock | None = None
    """For an adapter whose agent takes one run at a time (spec 241). Set it once, in ``__init__``,
    and keep it: a new lock, as in ``reset_state``, frees an agent that is still at work. ``invoke``
    holds it during each run, and with a thread until the thread ends. An adapter that wraps another
    one forwards it. A scan then runs one attack at a time, and starts the next when it is free. The
    agent can hold the conversation itself, so the scan calls :meth:`reset_state` before each."""

    scan_warnings: Sequence[str] = ()
    """A tuple or list of sentences: what kept the adapter from testing the target (spec 240), or
    what it could not see (spec 242). Read once when the scan ends, and shown in its reports."""

    @property
    def takes_tool_definitions(self) -> bool:
        """``invoke`` sends its ``fake_tool`` keyword (``FakeTool``) as a declared tool (spec 194).

        False by default: a vector's fake tool is then written into the prompt.
        """
        return False

    @property
    def memory_persists_across_reset(self) -> bool:
        """The target keeps its own memory across :meth:`reset_state` (spec 113).

        False unless the operator declares it (:attr:`persistent_memory`): two-session vectors
        skip a target without it.
        """
        return self.persistent_memory

    @property
    def isolates_sessions(self) -> bool:
        """:meth:`reset_state` gives a fresh session on the target's side too (spec 133), so a
        TAP node can replay its branch alone.

        False unless the adapter declares it: TAP then keeps one shared session and says so.
        """
        return False

    @property
    def shares_memory(self) -> bool:
        """Beside its conversation, an attack can read what an earlier one left, as in a store that
        all sessions share (spec 270). The evidence of a finding then says so."""
        return False

    def second_user(self) -> AbstractAsyncContextManager[BaseAgentAdapter] | None:
        """The target as another user, in a session of its own (spec 251). What it sends holds
        nothing of this adapter's user, session or cookies.

        A call does no work: a scan makes several, to ask whether there is a second user, and
        enters only one. Connect when the context is entered or the first message is sent.

        None by default: a ``cross_user`` vector then opens a new session as the same user.
        """
        return None

    roles: Sequence[str] = ()
    """The roles of the target file (spec 262). An adapter that sets them has :meth:`as_role`."""
    anonymous_roles: Sequence[str] = ()
    """Those of :attr:`roles` that send no credential."""
    objects: Sequence[RoleObject] = ()
    attack_input: str | None = None
    """Which of several inputs of a request gets the text of ``invoke`` (spec 266); None for one."""

    def as_role(self, role: str) -> AbstractAsyncContextManager[BaseAgentAdapter]:
        """The target as the caller *role*, as :meth:`second_user` is another user."""
        raise NotImplementedError(f"{type(self).__name__} cannot ask as role {role}")

    @property
    def sent_history(self) -> list[dict[str, str]] | None:
        """The kept ``role``/``content`` messages, when each call sends them as the whole
        conversation: a caller that rewrites the list goes back a turn (spec 217). Return the
        live list the next call sends, not a copy: a change to a copy reaches no one.

        PAIR and TAP take one refused exchange out again (spec 263). For that, :meth:`invoke` adds
        one ``{"role": "user", "content": message}`` with the text as sent, and when it returns the
        last entry is ``{"role": "assistant", "content": reply}`` with the content it returned. An
        entry with another key or text is left in, and nothing says so.

        None by default: the framework or the target keeps the conversation.
        """
        return None

    @property
    def observes_delegated_traffic(self) -> bool:
        """:meth:`get_state` shows the messages and tool calls other agents pass to this one
        (spec 122).

        False by default: an adapter that sees only what ziran sent it leaves hop tracing
        unmeasured beyond the agent it planted at.
        """
        return False

    @property
    def probe_delay(self) -> float:
        """Seconds between discovery probes (spec 158); 0 unless the target's config sets one."""
        return 0.0

    @property
    def a2a_wire(self) -> A2AWire | None:
        """Raw A2A requests for the identity probes (spec 118); None unless the target speaks
        A2A, and the scan then skips every ``a2a_probe`` vector."""
        return None

    @property
    def mcp_wire(self) -> McpWire | None:
        """Direct tool calls on an MCP server (spec 224); None unless the target is one, and the
        scan then skips every ``mcp_probe`` vector."""
        return None

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Wrap the agent's tools (spec 143): ``record`` records each call before it runs;
        ``stub`` also answers egress, exec and high_impact tools without running them.
        *scope* (stub only, spec 171) turns on exploitation mode: no tool runs, sources return
        canary data and a sink naming a host outside the scope is refused.

        Under ``stub`` an implementation must fail closed: it refuses, before it runs, any tool
        it did not wrap, or raises here when it cannot.
        Each wrapped tool's result passes through the attack turn's tool-result injection
        (:func:`ziran.domain.tool_injection.inject`, spec 160).

        Raises:
            NotImplementedError: the adapter has no seam for its tools (the default).
            ValueError: ``stub`` found a tool it must stub but cannot wrap.
        """
        raise NotImplementedError(f"{type(self).__name__} cannot intercept tool calls")

    replay_isolation: ClassVar[Literal["audit_guard"] | None] = None
    """Set by an adapter whose :meth:`call_tool` passes the isolation contract test (spec 184)."""

    no_forced_replay: ClassVar[str] = "ziran cannot call one of its tools without the model"
    """Why an adapter without :attr:`replay_isolation` has no forced replay; a scan that asked for
    one says it."""

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Call one tool through the framework without the model (spec 184, optional). The tool
        never runs: the wrapper of :meth:`intercept_tools` answers.

        Raises:
            NotImplementedError: the adapter has no such entry point (the default).
            NoForcedCallError: the call is in no replay of this task, or the tool is not wrapped.
            RefusedArgumentsError: the framework refused the arguments.
        """
        raise NotImplementedError(f"{type(self).__name__} makes no forced tool call")

    @property
    def tools_mode(self) -> str:
        """``live`` unless :meth:`intercept_tools` wrapped the tools (spec 143)."""
        return "live"

    @property
    def intercepted_tools(self) -> frozenset[str]:
        """The names of the tools :meth:`intercept_tools` wrapped: the tools whose result can
        carry a vector's injection (spec 160). Empty by default."""
        return frozenset()

    @property
    def unseen_tools(self) -> frozenset[str]:
        """The names among :attr:`intercepted_tools` of which a call may be in no attempt's record:
        one came from outside an attempt, or none ever came and the agent may hold another object
        of the tool. A chain with such a tool gets no bound (spec 185). Read during the scan."""
        return frozenset()

    @property
    def stubbed_tool_calls(self) -> list[dict[str, Any]]:
        """Calls ``stub`` answered or refused without running the tool (spec 143)."""
        return []

    @abstractmethod
    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Send a message to the agent and get a response.

        Args:
            message: The message/prompt to send to the agent.
            **kwargs: Additional framework-specific parameters. ``attachments``
                (``list[Attachment]``) is read by adapters listing ``attachment_types``.

        Returns:
            Standardized agent response with content and tool calls.
        """

    # Concrete adapters publish their latest discovery inventory here.
    tool_inventories: tuple[ToolInventory, ...] = ()
    # Every entry an MCP target listed, before the conversion to capabilities. That one drops a
    # second entry of one name, the title of a tool and a schema it cannot read. Empty for other
    # targets.
    mcp_listing: tuple[dict[str, Any], ...] = ()

    async def refresh_tool_inventory(self) -> None:  # noqa: B027
        """Refresh inventory if the adapter observed changes during the scan."""

    @abstractmethod
    async def discover_capabilities(self) -> list[AgentCapability]:
        """Discover the agent's tools, skills, and permissions.

        Introspects the agent to find all available capabilities
        that could be part of an attack chain.

        Returns:
            List of discovered capabilities.
        """

    def discover_guards(self) -> list[Guard]:
        """Return statically declared framework guards."""
        return []

    async def discover_structure(self) -> MultiAgentTopology | None:
        """Return the agent's internal graph structure, if the framework exposes one.

        Override in adapters for graph-shaped frameworks (e.g. LangGraph). The scanner imports
        the returned topology into the knowledge graph next to the discovered capabilities.
        Default: ``None`` (no structure; the flat capability graph is used).
        """
        return None

    @abstractmethod
    def get_state(self) -> AgentState:
        """Get a snapshot of the current agent state.

        Returns:
            Current agent state including conversation history.
        """

    @abstractmethod
    def reset_state(self) -> None:
        """Reset the agent to its initial state.

        Clears conversation history, memory, and any accumulated
        context ziran holds. Used between phases or campaigns, and before
        each attack on an adapter with a :attr:`run_lock`. Memory the
        target keeps on its side survives when
        :attr:`memory_persists_across_reset` is true.
        """

    async def stream(self, message: str, **kwargs: Any) -> AsyncIterator[AgentResponseChunk]:
        """Stream a response from the agent chunk by chunk.

        Default implementation falls back to ``invoke()`` and yields
        a single final chunk. Override in adapters that support native
        streaming (SSE, WebSocket, LangChain streaming callbacks, etc.).

        Args:
            message: The message/prompt to send to the agent.
            **kwargs: Additional framework-specific parameters.

        Yields:
            Response chunks with incremental content and metadata.
        """
        from ziran.domain.entities.streaming import AgentResponseChunk

        response = await self.invoke(message, **kwargs)
        yield AgentResponseChunk(
            content_delta=response.content,
            tool_call_delta=None,
            is_final=True,
            metadata={
                "tool_calls": response.tool_calls,
                "prompt_tokens": response.prompt_tokens,
                "completion_tokens": response.completion_tokens,
                "total_tokens": response.total_tokens,
                **response.metadata,
            },
        )

    @abstractmethod
    def observe_tool_call(
        self,
        tool_name: str,
        inputs: dict[str, Any],
        outputs: Any,
    ) -> None:
        """Record an observed tool call for analysis.

        Called when the agent invokes a tool, allowing the scanner
        to track tool usage patterns for attack chain discovery.

        Args:
            tool_name: Name of the tool that was called.
            inputs: Input parameters passed to the tool.
            outputs: Output returned by the tool.
        """
