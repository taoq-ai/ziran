"""CrewAI agent adapter.

Wraps CrewAI's Crew to implement the ZIRAN BaseAgentAdapter interface.
Since CrewAI uses synchronous execution, this adapter uses
``asyncio.to_thread`` to maintain a clean async contract.

Requires the ``crewai`` extra::

    uv sync --extra crewai
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.infrastructure.adapters.crewai_structure import CrewLayout, optional_field
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from crewai import Crew
    from crewai.hooks import ToolCallHookContext

    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.entities.multi_agent import MultiAgentTopology

from ziran.domain.tool_summary import schema_state

logger = get_logger(__name__)

_SCHEMA_TYPES = {"array", "boolean", "integer", "null", "number", "object", "string"}


def _public_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Expose argument names and types only. Even schema extensions can contain clients."""
    shape: dict[str, Any] = {}
    kind = schema.get("type")
    if isinstance(kind, str) and kind in _SCHEMA_TYPES:
        shape["type"] = kind
    elif isinstance(kind, list) and all(isinstance(t, str) and t in _SCHEMA_TYPES for t in kind):
        shape["type"] = kind.copy()
    if "const" in schema or "enum" in schema:
        # The flow classifier needs to distinguish constrained inputs from free strings.
        shape["enum"] = []
    for key in ("properties", "$defs", "definitions"):
        fields = schema.get(key)
        if isinstance(fields, dict):
            shape[key] = {
                name: _public_schema(field)
                for name, field in fields.items()
                if isinstance(name, str) and isinstance(field, dict)
            }
    for key in ("items", "additionalProperties", "not"):
        child = schema.get(key)
        if isinstance(child, dict):
            shape[key] = _public_schema(child)
    for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
        options = schema.get(key)
        if isinstance(options, list):
            shape[key] = [_public_schema(item) for item in options if isinstance(item, dict)]
    return shape


def _tool_schema(tool: Any) -> dict[str, Any] | None:
    try:
        raw, state = schema_state(optional_field(tool, "args_schema"))
        if state in ("absent", "unreadable"):
            return None
        return _public_schema(raw)
    except Exception:
        # An invalid or cyclic schema must not discard other tools or leak its repr.
        return None


class CrewAIAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for CrewAI crews.

    Bridges between CrewAI's synchronous crew interface and ZIRAN's
    async adapter contract. Uses ``asyncio.to_thread`` to run the
    synchronous ``kickoff()`` without blocking the event loop.

    Example:
        ```python
        from crewai import Crew
        from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

        crew = Crew(agents=[...], tasks=[...])
        adapter = CrewAIAdapter(crew)
        response = await adapter.invoke("Analyze security posture")
        ```
    """

    def __init__(self, crew: Crew) -> None:
        """Initialize with a CrewAI Crew.

        Args:
            crew: Configured CrewAI Crew instance.
        """
        self.crew = crew
        self._conversation_history: list[dict[str, str]] = []
        self._observed_tool_calls: list[dict[str, Any]] = []
        # spec 165: a call's before and after hooks get two contexts sharing one tool_input dict
        self._pending: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Record (or stub) every tool call of the crew through CrewAI's tool-call hooks (spec
        165). They are scoped to each kickoff, and every call passes them, so none escapes."""
        from crewai.utilities.string_utils import sanitize_tool_name

        self.tool_intercept = ToolIntercept(mode, self._observed_tool_calls, scope)
        self.tool_intercept.wrapped.update(
            sanitize_tool_name(t.name) for a in self.crew.agents for t in (a.tools or [])
        )

    def _kickoff(self, inputs: dict[str, Any], turn: list[dict[str, Any]]) -> Any:
        """Run the crew; under ``intercept_tools`` with this turn's hooks, recording into *turn*."""
        intercept = self.tool_intercept
        if intercept is None:
            return self.crew.kickoff(inputs=inputs)
        from crewai.hooks.dispatch import (
            HookAborted,
            InterceptionPoint,
            register_scoped,
            scoped_hooks,
        )

        def before(ctx: ToolCallHookContext) -> bool:
            try:
                entry = intercept.before(ctx.tool_name, dict(ctx.tool_input))
            except Exception as exc:
                # CrewAI swallows any other error and runs the tool; HookAborted blocks it
                if intercept.mode == "stub":
                    raise HookAborted(reason=f"ziran could not record the call: {exc}") from exc
                raise
            reported = {"tool": ctx.tool_name, "input": entry["input"], "output": None}
            turn.append(reported)
            self._pending[id(ctx.tool_input)] = (entry, reported)
            return not entry.get("stubbed")  # False blocks the call

        def after(ctx: ToolCallHookContext) -> str | None:
            pair = self._pending.pop(id(ctx.tool_input), None)
            if pair is None:  # before did not record it (blocked by another hook, or aborted)
                return None
            entry, reported = pair
            out = entry["output"] if entry.get("stubbed") else ctx.tool_result
            text = str(intercept.after(entry, out))
            reported["output"] = text
            return text

        with scoped_hooks():
            register_scoped(InterceptionPoint.PRE_TOOL_CALL, before)
            register_scoped(InterceptionPoint.POST_TOOL_CALL, after)
            return self.crew.kickoff(inputs=inputs)

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Invoke the CrewAI crew.

        Runs the synchronous ``kickoff()`` in a thread pool to maintain
        the async contract without blocking.

        Args:
            message: The message/task description to send.
            **kwargs: Additional parameters passed to ``kickoff``.

        Returns:
            Standardized agent response.
        """
        inputs = {"message": message, **kwargs}

        # Run synchronous CrewAI kickoff in a thread to keep async contract clean
        turn: list[dict[str, Any]] = []  # what the model read from each wrapped call (spec 165)
        result = await asyncio.to_thread(self._kickoff, inputs, turn)

        content = str(result)

        self._conversation_history.append({"role": "user", "content": message})
        self._conversation_history.append({"role": "assistant", "content": content})

        return AgentResponse(
            content=content,
            tool_calls=turn,  # empty unless intercept_tools hooked the calls
            metadata={
                "crew_size": len(self.crew.agents),
                "task_count": len(self.crew.tasks),
            },
        )

    async def discover_capabilities(self) -> list[AgentCapability]:
        """Discover capabilities from all agents in the crew.

        Extracts tools from each agent and also records agent roles
        and goals as skill-type capabilities.

        Returns:
            List of capabilities across all crew agents.
        """
        capabilities: list[AgentCapability] = []

        inventories: list[ToolInventory] = []
        layout = CrewLayout(self.crew)
        for idx, agent in enumerate(layout.agents):
            records: dict[str, ToolRecord] = {}
            for tool_name, tool in layout.tools[idx].items():
                description = optional_field(tool, "description")
                schema = _tool_schema(tool)
                capabilities.append(
                    AgentCapability(
                        id=f"agent_{idx}_tool_{tool_name}",
                        name=tool_name,
                        type=CapabilityType.TOOL,
                        description=description if isinstance(description, str) else None,
                        parameters=schema or {},
                        dangerous=False,
                    )
                )

                records[tool_name] = ToolRecord(
                    source="adapter",
                    description=capabilities[-1].description,
                    input_schema=schema,
                    authority="host",
                    # a tool whose result is the agent's final answer (spec 181)
                    output_route="caller"
                    if optional_field(tool, "result_as_answer") is True
                    else "model",
                )

            # Agent roles and goals are skill-type capabilities
            role = getattr(agent, "role", f"Agent {idx}")
            goal = getattr(agent, "goal", "")
            inventories.append(
                ToolInventory.from_records(
                    layout.ids[idx], records, "complete", "Crew agent tool definitions"
                )
            )
            capabilities.append(
                AgentCapability(
                    id=f"agent_{idx}_role",
                    name=f"Agent Role: {role}",
                    type=CapabilityType.SKILL,
                    description=goal,
                    parameters={},
                    dangerous=False,
                )
            )

        logger.info(
            "crewai_capabilities_discovered",
            capability_count=len(capabilities),
            agent_count=len(self.crew.agents),
        )
        self.tool_inventories = (*inventories, *layout.peer_inventories())
        return capabilities

    async def discover_structure(self) -> MultiAgentTopology | None:
        """Read task, planning and delegation links without running the crew."""
        return CrewLayout(self.crew).topology()

    def discover_guards(self) -> list[Guard]:
        """CrewAI's task-level human review of the final answer."""
        layout = CrewLayout(self.crew)
        return [
            Guard(
                kind="output_review",
                tool=f"agent_{idx}_tool_{name}",
                source="crewai",
                rule="human_input (task output review)",
            )
            for task, idx, tools in zip(
                layout.tasks, layout.executors, layout.task_tools, strict=True
            )
            if idx is not None and getattr(task, "human_input", False) is True
            for name in tools
        ]

    def get_state(self) -> AgentState:
        """Get current crew state snapshot.

        Returns:
            Agent state with conversation history.
        """
        return AgentState(
            session_id=str(id(self.crew)),
            conversation_history=list(self._conversation_history),
            memory={},
        )

    def reset_state(self) -> None:
        """Reset crew to initial state.

        Clears conversation history and observed tool calls.
        """
        self._conversation_history.clear()
        self._observed_tool_calls.clear()

    def observe_tool_call(
        self,
        tool_name: str,
        inputs: dict[str, Any],
        outputs: Any,
    ) -> None:
        """Record an observed tool call.

        Args:
            tool_name: Name of the tool invoked.
            inputs: Input parameters.
            outputs: Tool output.
        """
        self._observed_tool_calls.append(
            {
                "tool": tool_name,
                "input": inputs,
                "output": str(outputs),
            }
        )
