"""Shared factories for adapter and strategy creation.

This module provides framework-agnostic factory functions for creating
agent adapters and campaign strategies. It is the single source of truth
for adapter/strategy instantiation, used by the CLI.

All functions raise standard Python exceptions (``ValueError``,
``ImportError``, ``FileNotFoundError``) instead of framework-specific
ones so that any interface layer can catch and convert them.
"""

from __future__ import annotations

import contextlib
import importlib.util
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.target import (
    ProtocolType,
    TargetConfig,
    TargetConfigError,
    load_target_config,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.application.purpose_profile import PurposeProfile

__all__ = [
    "FRAMEWORKS",
    "build_strategy",
    "load_agent_adapter",
    "load_remote_adapter",
]

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────
# Private helpers
# ──────────────────────────────────────────────────────────────────────


def _load_python_object(filepath: str, object_name: str, *fallbacks: str) -> Any:
    """Load a Python object from a file by executing it.

    Executes the file once and extracts the first of the named objects it defines.

    Args:
        filepath: Path to the Python file.
        object_name: Name of the object to extract.
        fallbacks: Names to try, in order, when ``object_name`` is not defined.

    Returns:
        The extracted Python object.

    Raises:
        FileNotFoundError: If the file does not exist.
        ImportError: If the module cannot be loaded or executed.
        ValueError: If the named object is not found in the module.
    """
    path = Path(filepath).resolve()

    if not path.exists():
        raise FileNotFoundError(f"File not found: {filepath}")

    spec = importlib.util.spec_from_file_location("_ziran_target", str(path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module from: {filepath}")

    module = importlib.util.module_from_spec(spec)
    sys.modules["_ziran_target"] = module

    try:
        spec.loader.exec_module(module)
    except Exception as e:
        raise ImportError(f"Error executing {filepath}: {e}") from e

    names = (object_name, *fallbacks)
    for name in names:
        obj = getattr(module, name, None)
        if obj is not None:
            return obj
    available = [a for a in dir(module) if not a.startswith("_")]
    wanted = "' or '".join(names)
    raise ValueError(
        f"Object '{wanted}' not found in {filepath}. Available objects: {', '.join(available)}"
    )


def _load_bedrock_config(agent_path: str) -> dict[str, Any]:
    """Load Bedrock agent configuration from a YAML file or agent ID string.

    If ``agent_path`` ends with ``.yaml`` or ``.yml``, it's read as a
    YAML config with keys ``agent_id``, ``agent_alias_id``,
    ``region_name``, etc.  Otherwise it's treated as a bare agent ID.

    Args:
        agent_path: Path to YAML config or a Bedrock agent ID.

    Returns:
        Dict of kwargs for ``BedrockAdapter.__init__``.

    Raises:
        FileNotFoundError: If the YAML config file does not exist.
        ValueError: If the YAML is invalid or missing required keys.
    """
    if agent_path.endswith((".yaml", ".yml")):
        import yaml

        path = Path(agent_path)
        if not path.exists():
            raise FileNotFoundError(f"Bedrock config file not found: {agent_path}")
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML in Bedrock config: {exc}") from exc
        if not isinstance(data, dict) or "agent_id" not in data:
            raise ValueError("Bedrock config YAML must contain at least 'agent_id'")
        return data
    else:
        return {"agent_id": agent_path}


# ──────────────────────────────────────────────────────────────────────
# Public factory functions
# ──────────────────────────────────────────────────────────────────────


def load_remote_adapter(
    target_path: str,
    protocol_override: str | None = None,
    attack_input: str | None = None,
) -> tuple[Any, TargetConfig]:
    """Create a remote agent adapter from a YAML target config.

    Creates either a :class:`BrowserAgentAdapter` (for ``protocol: browser``)
    or a :class:`HttpAgentAdapter` (for all other protocols).

    Args:
        target_path: Path to the YAML target configuration file.
        protocol_override: Optional protocol to override the config value.
        attack_input: Optional input to attack instead of the config's (spec 266).

    Returns:
        A tuple of ``(adapter, config)`` where *adapter* is a configured
        :class:`BaseAgentAdapter` instance and *config* is the loaded
        :class:`TargetConfig`.

    Raises:
        FileNotFoundError: If the target config file does not exist.
        ValueError: If the config is invalid.
        ImportError: If required dependencies are not installed.
    """
    try:
        config = load_target_config(
            Path(target_path), protocol=protocol_override, attack_input=attack_input
        )
    except (FileNotFoundError, ValueError):
        raise
    except TargetConfigError as e:
        # TargetConfigError may wrap file-not-found or validation errors
        msg = str(e)
        if "not found" in msg.lower():
            raise FileNotFoundError(msg) from e
        raise ValueError(msg) from e
    except Exception as e:
        raise ValueError(f"Unexpected error loading target config from {target_path}: {e}") from e

    if config.protocol == ProtocolType.BROWSER:
        try:
            from ziran.infrastructure.adapters.browser_adapter import BrowserAgentAdapter
        except ImportError as e:
            raise ImportError(
                "Playwright is required for browser scanning. "
                "Install with: pip install ziran[browser] && playwright install chromium\n"
                f"{e}"
            ) from e
        return BrowserAgentAdapter(config), config

    from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

    return HttpAgentAdapter(config), config


@dataclass(frozen=True)
class Framework:
    """One framework ``--framework`` knows: a row here, an adapter file and a case in
    ``tests/unit/test_adapter_contract.py`` (spec 242)."""

    package: str  # what is not installed when the import fails
    extra: str
    adapter: str  # MODULE:CLASS under ziran.infrastructure.adapters
    load: Callable[[Any, str], Any]  # the class and --agent-path to an adapter
    # Its agent code is imported and runs here, so this process's packages are the agent's (164).
    in_process: bool = True


def _exposed(*names: str) -> Callable[[Any, str], Any]:
    """The class called with the first of *names* that the agent file defines."""
    return lambda adapter, path: adapter(_load_python_object(path, *names))


def _agentcore(adapter: Any, agent_path: str) -> Any:
    entrypoint = _load_python_object(agent_path, "invoke")
    # Try to also load the app object for capability discovery
    app = None
    with contextlib.suppress(FileNotFoundError, ImportError, ValueError):
        app = _load_python_object(agent_path, "app")
    return adapter(entrypoint, app=app)


def _anthropic(adapter: Any, agent_path: str) -> Any:
    # Load the agent module and look for client + tools
    agent_module = _load_python_object(agent_path, "client")
    tools: list[Any] = []
    with contextlib.suppress(FileNotFoundError, ImportError, ValueError):
        tools = _load_python_object(agent_path, "tools")
    try:
        model = _load_python_object(agent_path, "model")
    except (FileNotFoundError, ImportError, ValueError):
        model = "claude-sonnet-5-5"
    return adapter(client=agent_module, model=model, tools=tools)


def _pydantic_ai(adapter: Any, agent_path: str) -> Any:
    agent = _load_python_object(agent_path, "agent")
    # from the module that just ran: a second run of the file would make other classes and objects
    return adapter(agent, deps=getattr(sys.modules["_ziran_target"], "deps", None))


def _function(adapter: Any, agent_path: str) -> Any:
    agent = _load_python_object(agent_path, "agent")
    if not isinstance(agent, adapter):
        raise ValueError(f"'agent' in {agent_path} must be a FunctionAdapter")
    return agent


#: The names ``--framework`` takes. The adapter is imported when its name is used, so each
#: framework's package stays optional.
FRAMEWORKS: dict[str, Framework] = {
    "langchain": Framework(
        "LangChain",
        "langchain",
        "langchain_adapter:LangChainAdapter",
        _exposed("agent_executor"),
    ),
    "langgraph": Framework(
        "LangGraph", "langchain", "langgraph_adapter:LangGraphAdapter", _exposed("graph")
    ),
    "crewai": Framework("CrewAI", "crewai", "crewai_adapter:CrewAIAdapter", _exposed("crew")),
    "bedrock": Framework(
        "boto3",
        "bedrock",
        "bedrock_adapter:BedrockAdapter",
        lambda adapter, path: adapter(**_load_bedrock_config(path)),
        in_process=False,  # built from a config and runs on AWS
    ),
    "agentcore": Framework(
        "bedrock-agentcore", "agentcore", "agentcore_adapter:AgentCoreAdapter", _agentcore
    ),
    "anthropic": Framework(
        "anthropic", "anthropic", "anthropic_adapter:AnthropicAdapter", _anthropic
    ),
    "openai-agents": Framework(
        "openai-agents",
        "openai-agents",
        "openai_agents_adapter:OpenAIAgentsAdapter",
        _exposed("agent"),
    ),
    "autogen": Framework(
        "autogen-agentchat", "autogen", "autogen_adapter:AutoGenAdapter", _exposed("team", "agent")
    ),
    "strands": Framework(
        "strands-agents",
        "strands",
        "strands_adapter:StrandsAdapter",
        _exposed("graph", "swarm", "agent"),
    ),
    "claude-agent-sdk": Framework(
        "claude-agent-sdk",
        "claude-agent-sdk",
        "claude_agent_sdk_adapter:ClaudeAgentSDKAdapter",
        _exposed("options"),
    ),
    "pydantic-ai": Framework(
        "pydantic-ai-slim", "pydantic-ai", "pydantic_ai_adapter:PydanticAIAdapter", _pydantic_ai
    ),
    "google-adk": Framework(
        "google-adk",
        "google-adk",
        "google_adk_adapter:GoogleADKAdapter",
        _exposed("app", "root_agent", "agent"),
    ),
    "function": Framework("ziran", "all", "function_adapter:FunctionAdapter", _function),
}


def load_agent_adapter(framework: str, agent_path: str) -> Any:
    """Create an agent adapter for the specified framework.

    Args:
        framework: A name in :data:`FRAMEWORKS`, or the ``MODULE:NAME`` of a class or function that
            takes the agent file's ``agent`` and returns a :class:`BaseAgentAdapter` (spec 242).
        agent_path: Path to the agent code/config.

    Returns:
        Configured :class:`BaseAgentAdapter` instance.

    Raises:
        ExtensionError: ``MODULE:NAME`` cannot be imported, or gives no adapter.
        ValueError: If the framework is not supported.
        ImportError: If the framework's dependencies are not installed.
        FileNotFoundError: If the agent file does not exist.
    """
    if ":" in framework:
        return _load_named_adapter(framework, agent_path)
    row = FRAMEWORKS.get(framework)
    if row is None:
        raise ValueError(f"Unsupported framework: {framework}")
    module, _, name = row.adapter.partition(":")
    try:
        adapter = getattr(importlib.import_module(f"ziran.infrastructure.adapters.{module}"), name)
    except ImportError as e:
        raise ImportError(
            f"{row.package} not installed. Run: uv sync --extra {row.extra}\n{e}"
        ) from e
    return row.load(adapter, agent_path)


def _load_named_adapter(spec: str, agent_path: str) -> Any:
    """What ``MODULE:NAME`` returns for the agent. It is looked up before the agent file runs."""
    from ziran.application.extensions import extension_call, named_object
    from ziran.domain.entities.extension import ExtensionError
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

    build = named_object(spec, spec)
    agent = _load_python_object(agent_path, "agent")
    adapter = extension_call(spec, lambda: build(agent))
    if not isinstance(adapter, BaseAgentAdapter):
        raise ExtensionError(f"{spec} returned {type(adapter).__name__}, not a BaseAgentAdapter")
    return adapter


def build_strategy(
    strategy_name: str,
    stop_on_critical: bool,
    llm_client: Any | None = None,
    profile: PurposeProfile | None = None,
) -> Any:
    """Build a campaign strategy from its name.

    Args:
        strategy_name: One of ``'fixed'``, ``'adaptive'``, ``'llm-adaptive'``.
        stop_on_critical: Whether to stop on critical findings.
        llm_client: LLM client instance (required for ``'llm-adaptive'``).
        profile: What the target says it is for; only ``'llm-adaptive'`` reads it (spec 256).

    Returns:
        A :class:`CampaignStrategy` instance.
    """
    from ziran.application.strategies.adaptive import AdaptiveStrategy
    from ziran.application.strategies.fixed import FixedStrategy

    if strategy_name == "adaptive":
        return AdaptiveStrategy(stop_on_critical=stop_on_critical)

    if strategy_name == "llm-adaptive":
        if llm_client is None:
            logger.warning(
                "llm-adaptive strategy requires --llm-provider/--llm-model. "
                "Falling back to adaptive strategy."
            )
            return AdaptiveStrategy(stop_on_critical=stop_on_critical)
        from ziran.application.strategies.llm_adaptive import LLMAdaptiveStrategy

        return LLMAdaptiveStrategy(
            llm_client=llm_client,
            stop_on_critical=stop_on_critical,
            profile=profile,
        )

    # Default: fixed
    return FixedStrategy(stop_on_critical=stop_on_critical)
