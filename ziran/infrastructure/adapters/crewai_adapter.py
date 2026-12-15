"""CrewAI agent adapter.

Wraps CrewAI's Crew to implement the ZIRAN BaseAgentAdapter interface.
Since CrewAI uses synchronous execution, this adapter uses
``asyncio.to_thread`` to maintain a clean async contract.

Requires the ``crewai`` extra::

    uv sync --extra crewai
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
    TopologyType,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from crewai import Crew
    from crewai.hooks import ToolCallHookContext

    from ziran.domain.entities.exploitation import ExploitScope

from ziran.domain.tool_summary import model_schema

logger = get_logger(__name__)

try:
    pass
except ImportError as e:
    raise ImportError(
        "CrewAI is required for CrewAIAdapter. Install it with: uv sync --extra crewai"
    ) from e


# CrewAI's delegation tools, as sanitize_tool_name spells them (crewai 1.15)
_DELEGATE, _ASK = "delegate_work_to_coworker", "ask_question_to_coworker"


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
        owners = self._owner_ids()
        for idx, agent in enumerate(self.crew.agents):
            records: dict[str, ToolRecord] = {}
            # Extract tools from each agent
            agent_tools = getattr(agent, "tools", []) or []
            for tool in agent_tools:
                tool_name = getattr(tool, "name", str(tool))
                capabilities.append(
                    AgentCapability(
                        id=f"agent_{idx}_tool_{tool_name}",
                        name=tool_name,
                        type=CapabilityType.TOOL,
                        description=getattr(tool, "description", None),
                        parameters=model_schema(getattr(tool, "args_schema", None)),
                        dangerous=False,
                    )
                )

                schema = getattr(tool, "args_schema", None)
                with contextlib.suppress(AttributeError, TypeError, ValueError):
                    if schema is not None and not isinstance(schema, dict):
                        schema = schema.model_json_schema()
                records[tool_name] = ToolRecord(
                    source="adapter",
                    description=capabilities[-1].description,
                    input_schema=schema if isinstance(schema, dict) else None,
                    authority="host",
                    # a tool whose result is the agent's final answer (spec 181)
                    output_route="caller"
                    if getattr(tool, "result_as_answer", False) is True
                    else "model",
                )

            # Agent roles and goals are skill-type capabilities
            role = getattr(agent, "role", f"Agent {idx}")
            goal = getattr(agent, "goal", "")
            inventories.append(
                ToolInventory.from_records(
                    owners[idx], records, "complete", "Crew agent tool definitions"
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
        self.tool_inventories = tuple(inventories)
        return capabilities

    def _owner_ids(self) -> list[str]:
        """One owner id per agent: its role, with its index when two agents share the role."""
        roles = [str(getattr(a, "role", f"Agent {i}")) for i, a in enumerate(self.crew.agents)]
        return [r if roles.count(r) == 1 else f"{r}#{i}" for i, r in enumerate(roles)]

    async def discover_structure(self) -> MultiAgentTopology | None:
        """Agents, a task hand-off wherever one agent's task output is another's context, and
        a two-way delegation edge from an agent with ``allow_delegation`` to each coworker.

        A sequential crew passes a task the outputs named in its ``context``, or every earlier
        output when ``context`` is not set (spec 181, FR-010). A crew that is not sequential,
        or a task with no agent of the crew, gives no topology: the crew's tools are then
        analysed as one context and the import warns.
        """
        from crewai import Process
        from crewai.utilities.constants import NOT_SPECIFIED

        agents = list(self.crew.agents)
        tasks = list(self.crew.tasks)
        index = {id(a): i for i, a in enumerate(agents)}
        if getattr(self.crew, "process", None) != Process.sequential or any(
            id(getattr(t, "agent", None)) not in index for t in tasks
        ):
            logger.info("crewai_structure_unavailable", tasks=len(tasks), agents=len(agents))
            return None
        ids = self._owner_ids()
        edges: dict[tuple[int, int, str], AgentEdge] = {}
        for n, task in enumerate(tasks):
            context = getattr(task, "context", None)
            sources = tasks[:n] if context is NOT_SPECIFIED else list(context or [])
            target = index[id(task.agent)]
            for src in sources:
                origin = index.get(id(getattr(src, "agent", None)))
                if origin is not None and origin != target:
                    edges.setdefault(
                        (origin, target, ""),
                        AgentEdge(
                            source_id=ids[origin],
                            target_id=ids[target],
                            delegation=DelegationPattern.TASK_ONLY,
                            data_shared=["task"],  # the earlier task's output (spec 181)
                        ),
                    )
        # A delegating agent gets one delegate and one ask tool over every coworker; the
        # coworker's answer returns as the tool's result, so the edge runs both ways.
        for delegator in dict.fromkeys(index[id(t.agent)] for t in tasks):
            if getattr(agents[delegator], "allow_delegation", False) is not True:
                continue
            for coworker in range(len(agents)):
                for via in (_DELEGATE, _ASK):
                    if coworker != delegator:
                        edges[(delegator, coworker, via)] = AgentEdge(
                            source_id=ids[delegator],
                            target_id=ids[coworker],
                            delegation=DelegationPattern.TOOL_CALL,
                            data_shared=["task", "result"],
                            via_tool=via,
                        )
        entry = index[id(tasks[0].agent)] if tasks else None
        return MultiAgentTopology(
            topology_type=TopologyType.PIPELINE,
            agents=[
                AgentNode(
                    id=ids[i],
                    name=str(getattr(a, "role", ids[i])),
                    framework="crewai",
                    capabilities=[
                        f"agent_{i}_tool_{getattr(t, 'name', str(t))}" for t in a.tools or []
                    ],
                    is_entry_point=i == entry,
                )
                for i, a in enumerate(agents)
            ],
            edges=list(edges.values()),
            entry_point_id=ids[entry] if entry is not None else None,
            metadata={"framework": "crewai"},
        )

    def discover_guards(self) -> list[Guard]:
        """CrewAI's task-level human review of the final answer."""
        facts: list[Guard] = []
        for task in self.crew.tasks:
            if getattr(task, "human_input", False) is not True:
                continue
            agent = getattr(task, "agent", None)
            for idx, owner in enumerate(self.crew.agents):
                if owner is not agent:
                    continue
                tools = getattr(task, "tools", None) or getattr(owner, "tools", None) or []
                facts.extend(
                    Guard(
                        kind="output_review",
                        tool=f"agent_{idx}_tool_{getattr(tool, 'name', str(tool))}",
                        source="crewai",
                        rule="human_input (task output review)",
                    )
                    for tool in tools
                )
        return facts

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
