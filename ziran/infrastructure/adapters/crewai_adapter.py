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
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from crewai import Crew

from ziran.domain.tool_summary import model_schema

logger = get_logger(__name__)

try:
    pass
except ImportError as e:
    raise ImportError(
        "CrewAI is required for CrewAIAdapter. Install it with: uv sync --extra crewai"
    ) from e


class CrewAIAdapter(BaseAgentAdapter):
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
        result = await asyncio.to_thread(self.crew.kickoff, inputs=inputs)

        content = str(result)

        self._conversation_history.append({"role": "user", "content": message})
        self._conversation_history.append({"role": "assistant", "content": content})

        return AgentResponse(
            content=content,
            tool_calls=[],  # CrewAI doesn't expose intermediate tool calls easily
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
                )

            # Agent roles and goals are skill-type capabilities
            role = getattr(agent, "role", f"Agent {idx}")
            goal = getattr(agent, "goal", "")
            inventories.append(
                ToolInventory.from_records(role, records, "complete", "Crew agent tool definitions")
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
