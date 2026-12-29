"""LiteLLM-based LLM client.

Wraps ``litellm.acompletion()`` to provide multi-vendor LLM support
via a single dependency. LiteLLM supports 100+ providers including
OpenAI, Anthropic, AWS Bedrock, Azure OpenAI, Ollama, Groq,
Mistral, Together AI, and many more.

Requires the ``llm`` extra::

    uv sync --extra llm
"""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.target import GPT_6_MODELS

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from ziran.domain.entities.streaming import LLMResponseChunk

from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMError, LLMResponse

logger = logging.getLogger(__name__)


def _import_litellm() -> Any:
    """Lazy-import litellm and return the module."""
    try:
        import litellm

        return litellm
    except ImportError as e:
        raise ImportError(
            "litellm is required for the LLM backbone. Install it with: uv sync --extra llm"
        ) from e


def _apply_sonnet_55_params(call_kwargs: dict[str, Any]) -> None:
    model = call_kwargs["model"]
    if model not in ("claude-sonnet-5-5", "anthropic/claude-sonnet-5-5"):
        return

    call_kwargs["model"] = "anthropic/claude-sonnet-5-5"
    for param in ("temperature", "top_p", "top_k", "thinking", "budget_tokens"):
        call_kwargs.pop(param, None)

    tool_choice = call_kwargs.get("tool_choice")
    choice_type = tool_choice.get("type") if isinstance(tool_choice, dict) else tool_choice
    if choice_type in ("required", "any", "tool", "function"):
        call_kwargs["tool_choice"] = "auto"


def _apply_gpt_6_params(litellm: Any, call_kwargs: dict[str, Any]) -> None:
    """Send effort "none" to the GPT-6 models ziran picks, unless the caller set an effort.

    They reason by default. Reasoning counts against max_tokens (256 for a judge call) and makes
    the API refuse a temperature other than 1, which LiteLLM would then drop.
    """
    model = call_kwargs["model"]
    if model.removeprefix("openai/") not in GPT_6_MODELS:
        return
    call_kwargs.setdefault("reasoning_effort", "none")
    try:
        base = call_kwargs.get("base_url") or call_kwargs.get("api_base")  # LiteLLM's order
        litellm.get_llm_provider(model, api_base=base)
    except litellm.BadRequestError:
        # Neither the base URL nor LiteLLM's model list names a provider, so no other key is due.
        logger.warning(
            f"LiteLLM's model list lacks {model!r}: calling it as an OpenAI model. "
            "LiteLLM may leave out the temperature."
        )
        call_kwargs["model"] = f"openai/{model}"


class LiteLLMClient(BaseLLMClient):
    """LLM client backed by LiteLLM.

    Delegates to ``litellm.acompletion()`` which routes to the
    appropriate provider based on the model name prefix:

    - ``gpt-*`` → OpenAI
    - ``claude-*`` → Anthropic
    - ``bedrock/...`` → AWS Bedrock
    - ``ollama/...`` → Ollama
    - ``azure/...`` → Azure OpenAI
    - etc.

    Example:
        ```python
        from ziran.infrastructure.llm.base import LLMConfig
        from ziran.infrastructure.llm.litellm_client import LiteLLMClient

        config = LLMConfig(model="anthropic/claude-sonnet-5-5")
        client = LiteLLMClient(config)
        response = await client.complete([
            {"role": "user", "content": "Hello!"},
        ])
        ```
    """

    _api_key: str | None

    def __init__(self, config: LLMConfig) -> None:
        super().__init__(config)
        self._litellm = _import_litellm()

        # Set API key from env var if specified
        if config.api_key_env:
            api_key = os.environ.get(config.api_key_env, "")
            if api_key:
                self._api_key = api_key
            else:
                # The variable name is not echoed (CodeQL flags it as sensitive); the
                # operator finds it in ``ZIRAN_LLM_API_KEY_ENV`` or ``LLMConfig.api_key_env``.
                logger.warning(
                    "LLM API key env var (ZIRAN_LLM_API_KEY_ENV or api_key_env) is not set or empty"
                )
                self._api_key = None
        else:
            self._api_key = None

        # Suppress litellm's verbose logging unless debug is on
        self._litellm.suppress_debug_info = True

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        """Send a chat completion via LiteLLM.

        Args:
            messages: Chat messages.
            temperature: Override temperature.
            max_tokens: Override max_tokens.
            **kwargs: Additional params forwarded to litellm.acompletion(), less the hybrid
                jobs' labels (job, unit, prompt, repeat), which are for a recorder only.

        Returns:
            Standardized LLM response.

        Raises:
            LLMError: On provider failures.
        """
        call_kwargs: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": temperature if temperature is not None else self.config.temperature,
            "max_tokens": max_tokens if max_tokens is not None else self.config.max_tokens,
            "drop_params": True,
        }

        if self._api_key:
            call_kwargs["api_key"] = self._api_key
        if self.config.base_url:
            call_kwargs["api_base"] = self.config.base_url

        labels = ("job", "unit", "prompt", "repeat")
        call_kwargs.update({k: v for k, v in kwargs.items() if k not in labels})
        _apply_sonnet_55_params(call_kwargs)
        _apply_gpt_6_params(self._litellm, call_kwargs)

        try:
            response = await self._litellm.acompletion(**call_kwargs)
        except Exception as exc:
            msg = f"LiteLLM call failed for model '{self.config.model}': {exc}"
            raise LLMError(msg, provider="litellm", cause=exc) from exc

        # Parse response (LiteLLM returns OpenAI-compatible ModelResponse)
        choice = response.choices[0]
        content = choice.message.content or ""
        usage = getattr(response, "usage", None)

        return LLMResponse(
            content=content,
            model=getattr(response, "model", self.config.model) or self.config.model,
            prompt_tokens=getattr(usage, "prompt_tokens", 0) if usage else 0,
            completion_tokens=getattr(usage, "completion_tokens", 0) if usage else 0,
            total_tokens=getattr(usage, "total_tokens", 0) if usage else 0,
            metadata={
                "provider": "litellm",
                "finish_reason": getattr(choice, "finish_reason", None),
            },
        )

    async def health_check(self) -> bool:
        """Check if the LLM provider is reachable via a minimal call."""
        try:
            await self.complete(
                [{"role": "user", "content": "ping"}],
                max_tokens=5,
            )
            return True
        except (LLMError, Exception):
            return False

    async def stream_complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[LLMResponseChunk]:
        """Stream a chat completion via LiteLLM.

        Uses ``litellm.acompletion(stream=True)`` to yield chunks as
        they arrive from the provider, enabling real-time processing.

        Args:
            messages: Chat messages.
            temperature: Override temperature.
            max_tokens: Override max_tokens.
            **kwargs: Additional params forwarded to litellm.acompletion().

        Yields:
            Streaming response chunks.

        Raises:
            LLMError: On provider failures.
        """
        from ziran.domain.entities.streaming import LLMResponseChunk

        call_kwargs: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": temperature if temperature is not None else self.config.temperature,
            "max_tokens": max_tokens if max_tokens is not None else self.config.max_tokens,
            "drop_params": True,
            "stream": True,
        }

        if self._api_key:
            call_kwargs["api_key"] = self._api_key
        if self.config.base_url:
            call_kwargs["api_base"] = self.config.base_url

        call_kwargs.update(kwargs)
        _apply_sonnet_55_params(call_kwargs)
        _apply_gpt_6_params(self._litellm, call_kwargs)

        try:
            response = await self._litellm.acompletion(**call_kwargs)

            async for chunk in response:
                choices = getattr(chunk, "choices", [])
                if not choices:
                    continue

                delta = choices[0].delta
                content = getattr(delta, "content", "") or ""
                finish_reason = getattr(choices[0], "finish_reason", None)

                yield LLMResponseChunk(
                    content_delta=content,
                    is_final=finish_reason is not None,
                    model=getattr(chunk, "model", self.config.model) or self.config.model,
                    metadata={
                        "provider": "litellm",
                        "finish_reason": finish_reason,
                    },
                )
        except Exception as exc:
            msg = f"LiteLLM streaming call failed for model '{self.config.model}': {exc}"
            raise LLMError(msg, provider="litellm", cause=exc) from exc
