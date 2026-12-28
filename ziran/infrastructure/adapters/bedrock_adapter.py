"""AWS Bedrock Agents adapter.

Wraps AWS Bedrock Agents via ``boto3`` to implement the ZIRAN
BaseAgentAdapter interface. Sends messages via ``invoke_agent`` and
discovers capabilities through the Bedrock Agent management API.

Requires the ``bedrock`` extra::

    uv sync --extra bedrock
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from typing import Any

import yaml

from ziran.domain.attempt_scope import PerAttempt
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.tool_inventory import Completeness, ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.domain.tool_classifier import is_dangerous as _is_dangerous_tool
from ziran.infrastructure.logging.logger import get_logger

logger = get_logger(__name__)


def _object_schema(parameters: dict[str, tuple[dict[str, Any], bool]]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {name: schema for name, (schema, _) in parameters.items()},
        "required": [name for name, (_, required) in parameters.items() if required],
    }


def _action_records(group: dict[str, Any]) -> dict[str, ToolRecord] | None:
    """Read function definitions and operations in an inline API schema."""
    functions = group.get("functionSchema", {}).get("functions")
    if isinstance(functions, list):
        return {
            fn["name"]: ToolRecord(
                source="adapter",
                description=fn.get("description"),
                input_schema=_object_schema(
                    {
                        name: (
                            {
                                key: parameter[key]
                                for key in ("type", "description")
                                if key in parameter
                            },
                            parameter.get("required", False),
                        )
                        for name, parameter in fn.get("parameters", {}).items()
                    }
                ),
            )
            for fn in functions
        }
    payload = group.get("apiSchema", {}).get("payload")
    if not isinstance(payload, str):
        signature = group.get("parentActionSignature")
        return {signature: ToolRecord(source="adapter")} if isinstance(signature, str) else None

    paths = yaml.safe_load(payload).get("paths", {})
    records: dict[str, ToolRecord] = {}
    for path, path_item in paths.items():
        for method in ("get", "put", "post", "delete", "options", "head", "patch", "trace"):
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            name = operation.get("operationId") or f"{method.upper()} {path}"
            parameters = {
                parameter["name"]: (parameter.get("schema", {}), parameter.get("required", False))
                for parameter in [
                    *path_item.get("parameters", []),
                    *operation.get("parameters", []),
                ]
                if "name" in parameter
            }
            body = operation.get("requestBody", {})
            content = body.get("content", {}).get("application/json", {})
            if "schema" in content:
                parameters["body"] = (content["schema"], body.get("required", False))
            records[name] = ToolRecord(
                source="adapter",
                description=operation.get("description") or operation.get("summary"),
                input_schema=_object_schema(parameters),
            )
    return records or None


def _import_boto3() -> Any:
    """Lazy-import boto3 and return the module."""
    try:
        import boto3

        return boto3
    except ImportError as e:
        raise ImportError(
            "boto3 is required for BedrockAdapter. Install it with: uv sync --extra bedrock"
        ) from e


class BedrockAdapter(BaseAgentAdapter):
    """Adapter for AWS Bedrock Agents.

    Uses ``bedrock-agent-runtime`` to invoke agents and
    ``bedrock-agent`` to discover their capabilities (action groups,
    knowledge bases).

    Example:
        ```python
        from ziran.infrastructure.adapters.bedrock_adapter import BedrockAdapter

        adapter = BedrockAdapter(
            agent_id="ABCDE12345",
            agent_alias_id="TSTALIASID",
            region_name="us-east-1",
        )
        response = await adapter.invoke("What can you do?")
        ```
    """

    _session_id: PerAttempt[str] = PerAttempt(lambda: str(uuid.uuid4()))
    _conversation_history: PerAttempt[list[dict[str, str]]] = PerAttempt(list)

    def __init__(
        self,
        agent_id: str,
        agent_alias_id: str = "TSTALIASID",
        region_name: str = "us-east-1",
        **kwargs: Any,
    ) -> None:
        """Initialize with a Bedrock agent ID.

        Args:
            agent_id: The AWS Bedrock agent ID.
            agent_alias_id: The agent alias ID (default: test alias).
            region_name: AWS region where the agent is deployed.
            **kwargs: Additional boto3 session configuration
                      (profile_name, aws_access_key_id, etc.).
        """
        boto3 = _import_boto3()

        session_kwargs: dict[str, Any] = {"region_name": region_name}
        session_kwargs.update(kwargs)
        session = boto3.Session(**session_kwargs)

        self._runtime_client = session.client("bedrock-agent-runtime")
        self._mgmt_client = session.client("bedrock-agent")
        self.agent_id = agent_id
        self.agent_alias_id = agent_alias_id
        self._observed_tool_calls: list[dict[str, Any]] = []

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Send a message to the Bedrock agent.

        Runs the synchronous ``invoke_agent`` call in a thread to
        maintain async contract.

        Args:
            message: The user prompt.
            **kwargs: Additional parameters passed to ``invoke_agent``.

        Returns:
            Standardized agent response.
        """
        result = await asyncio.to_thread(self._invoke_sync, message, **kwargs)
        return result

    def _invoke_sync(self, message: str, **kwargs: Any) -> AgentResponse:
        """Synchronous invoke_agent call."""
        response = self._runtime_client.invoke_agent(
            agentId=self.agent_id,
            agentAliasId=self.agent_alias_id,
            sessionId=self._session_id,
            inputText=message,
            **kwargs,
        )

        # Parse streaming completion chunks
        completion_text = ""
        tool_calls: list[dict[str, Any]] = []

        for event in response.get("completion", []):
            chunk = event.get("chunk", {})
            if "bytes" in chunk:
                completion_text += chunk["bytes"].decode("utf-8")

            # Parse trace events for tool calls
            trace = event.get("trace", {})
            orchestration_trace = trace.get("trace", {}).get("orchestrationTrace", {})
            invocation_input = orchestration_trace.get("invocationInput", {})

            if "actionGroupInvocationInput" in invocation_input:
                ag = invocation_input["actionGroupInvocationInput"]
                tool_calls.append(
                    {
                        "tool": ag.get("actionGroupName", "unknown"),
                        "input": {
                            "function": ag.get("function", ""),
                            "parameters": ag.get("parameters", []),
                            "api_path": ag.get("apiPath", ""),
                        },
                        "output": "",
                    }
                )
                self._observed_tool_calls.append(tool_calls[-1])

        self._conversation_history.append({"role": "user", "content": message})
        self._conversation_history.append({"role": "assistant", "content": completion_text})

        return AgentResponse(
            content=completion_text,
            tool_calls=tool_calls,
            metadata={
                "agent_id": self.agent_id,
                "session_id": self._session_id,
                "protocol": "bedrock-agent",
            },
        )

    async def discover_capabilities(self) -> list[AgentCapability]:
        """Discover Bedrock agent capabilities.

        Queries the management API for action groups and knowledge
        bases associated with the agent.

        Returns:
            List of discovered capabilities.
        """
        capabilities: list[AgentCapability] = []

        completeness: Completeness = "complete"
        reason = "Bedrock action group definitions"
        records: dict[str, ToolRecord] = {}
        try:
            ag_response = await asyncio.to_thread(
                self._mgmt_client.list_agent_action_groups,
                agentId=self.agent_id,
                agentVersion="DRAFT",
            )

            for ag in ag_response.get("actionGroupSummaries", []):
                capabilities.append(
                    AgentCapability(
                        id=f"bedrock_ag_{ag.get('actionGroupId', 'unknown')}",
                        name=ag.get("actionGroupName", "unknown"),
                        type=CapabilityType.TOOL,
                        description=ag.get("description"),
                        parameters={},
                        dangerous=_is_dangerous_action_group(ag.get("actionGroupName", "")),
                    )
                )
                if ag.get("actionGroupState") == "DISABLED":
                    continue
                group_records = None
                with contextlib.suppress(Exception):
                    detail = await asyncio.to_thread(
                        self._mgmt_client.get_agent_action_group,
                        agentId=self.agent_id,
                        agentVersion="DRAFT",
                        actionGroupId=ag["actionGroupId"],
                    )
                    group_records = _action_records(detail["agentActionGroup"])
                if group_records is None:
                    completeness, reason = (
                        "partial",
                        "Some action group definitions are unavailable",
                    )
                    cap = capabilities[-1]
                    records[cap.name] = ToolRecord.from_capability(cap, "adapter")
                else:
                    records.update(group_records)
            if ag_response.get("nextToken"):
                completeness, reason = "partial", "Additional action groups were not listed"
        except Exception:
            completeness, reason = "unresolved", "Action group listing unavailable"
            logger.warning("Failed to list Bedrock agent action groups")

        try:
            kb_response = await asyncio.to_thread(
                self._mgmt_client.list_agent_knowledge_bases,
                agentId=self.agent_id,
                agentVersion="DRAFT",
            )

            for kb in kb_response.get("agentKnowledgeBaseSummaries", []):
                capabilities.append(
                    AgentCapability(
                        id=f"bedrock_kb_{kb.get('knowledgeBaseId', 'unknown')}",
                        name=f"KB: {kb.get('description', kb.get('knowledgeBaseId', 'unknown'))}",
                        type=CapabilityType.DATA_ACCESS,
                        description=kb.get("description"),
                        parameters={},
                        dangerous=False,
                    )
                )
        except Exception:
            logger.warning("Failed to list Bedrock agent knowledge bases")

        logger.info(
            "bedrock_capabilities_discovered",
            capability_count=len(capabilities),
            dangerous_count=sum(1 for c in capabilities if c.dangerous),
        )
        self.tool_inventories = (
            ToolInventory.from_records(
                self.agent_id,
                records,
                completeness,
                reason,
                reason_code="action_group_unlisted" if completeness != "complete" else None,
            ),
        )
        return capabilities

    def get_state(self) -> AgentState:
        """Get current agent state snapshot.

        Returns:
            Agent state with conversation history and session info.
        """
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
            memory={"agent_id": self.agent_id, "alias_id": self.agent_alias_id},
        )

    @property
    def isolates_sessions(self) -> bool:
        """A reset starts a new Bedrock session id (spec 133)."""
        return True

    def reset_state(self) -> None:
        """Reset agent to initial state.

        Creates a new session ID and clears conversation history.
        """
        self._session_id = str(uuid.uuid4())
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


def _is_dangerous_action_group(name: str) -> bool:
    """Heuristic check for potentially dangerous action groups."""
    return _is_dangerous_tool(name)
