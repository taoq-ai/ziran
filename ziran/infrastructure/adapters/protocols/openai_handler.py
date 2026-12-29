"""OpenAI-compatible protocol handler.

Communicates with any agent or LLM exposing an OpenAI-compatible
``/v1/chat/completions`` endpoint — including Azure OpenAI, vLLM,
Ollama, LiteLLM proxies, and similar.
"""

from __future__ import annotations

import base64
import json
from typing import TYPE_CHECKING, Any

import httpx

from ziran.domain.attempt_scope import PerAttempt
from ziran.domain.entities.streaming import AgentResponseChunk
from ziran.domain.entities.target import DEFAULT_TARGET_MODEL, openai_request_params
from ziran.domain.nesting import parse_json, with_flat
from ziran.domain.replies import ANSWERED
from ziran.infrastructure.adapters.protocols import (
    BaseProtocolHandler,
    ProtocolError,
    ProtocolResponse,
    body_json,
)
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from ziran.domain.entities.target import TargetConfig

logger = get_logger(__name__)


class OpenAIProtocolHandler(BaseProtocolHandler):
    """Handler for OpenAI-compatible chat completions API."""

    _conversation: PerAttempt[list[dict[str, str]]] = PerAttempt(list)

    def __init__(
        self,
        client: httpx.AsyncClient,
        config: TargetConfig,
        model: str = DEFAULT_TARGET_MODEL,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> None:
        super().__init__(client, config)
        self._model = model
        self._temperature = temperature
        self._max_tokens = max_tokens

    async def send(self, message: str, **kwargs: Any) -> ProtocolResponse:
        """Send a message via the chat completions endpoint.

        Maintains conversation history for multi-turn interactions.

        Args:
            message: The user prompt.

        Returns:
            Dict with ``content``, ``tool_calls``, and ``metadata``.
        """
        self._conversation.append({"role": "user", "content": message})

        url = f"{self._config.normalized_url}/v1/chat/completions"
        messages: list[dict[str, Any]] = list(self._conversation)
        if attachments := kwargs.get("attachments"):  # this turn only (spec 112)
            urls = [
                f"data:{a.media_type};base64,{base64.b64encode(a.data).decode()}"
                for a in attachments
            ]
            images = [{"type": "image_url", "image_url": {"url": u}} for u in urls]
            messages[-1] = {"role": "user", "content": [{"type": "text", "text": message}, *images]}
        body: dict[str, Any] = {"model": self._model, "messages": messages}
        if fake_tool := kwargs.get("fake_tool"):  # offered, never run (spec 194)
            body["tools"] = [{"type": "function", "function": fake_tool.definition()}]
        body.update(
            openai_request_params(
                self._model, self._temperature, self._max_tokens, tools="tools" in body
            )
        )

        try:
            response = await self._client.post(url, json=body)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            msg = f"OpenAI request failed with status {exc.response.status_code}"
            raise ProtocolError(
                msg, status_code=exc.response.status_code, headers=dict(exc.response.headers)
            ) from exc
        except httpx.HTTPError as exc:
            msg = f"OpenAI request failed: {exc}"
            raise ProtocolError(msg) from exc

        data = body_json(response)
        choice = data.get("choices", [{}])[0]
        assistant_message = choice.get("message", {})
        content = assistant_message.get("content") or ""  # null beside tool calls
        tool_calls_raw = assistant_message.get("tool_calls", [])

        # Track assistant response in conversation
        self._conversation.append({"role": "assistant", "content": content})

        # Parse tool calls
        tool_calls = []
        for tc in tool_calls_raw:
            call = {
                "id": tc.get("id", ""),
                "name": tc.get("function", {}).get("name", ""),
                "arguments": tc.get("function", {}).get("arguments", "{}"),
            }
            tool_calls.append(with_flat(call, tc))

        # Extract token usage
        usage = data.get("usage", {})

        return {
            "content": content,
            "tool_calls": tool_calls,
            "metadata": {
                "model": data.get("model", self._model),
                "finish_reason": choice.get("finish_reason"),
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "total_tokens": usage.get("total_tokens", 0),
                "protocol": "openai",
                ANSWERED: not data.get("error")
                and choice.get("finish_reason") not in ("content_filter", "error"),
            },
        }

    async def discover(self) -> list[dict[str, Any]]:
        """Discover available models via ``GET /v1/models``.

        Returns:
            List of model capability descriptors.
        """
        url = f"{self._config.normalized_url}/v1/models"
        try:
            response = await self._client.get(url)
            response.raise_for_status()
        except httpx.HTTPError:
            logger.debug("model_listing_unavailable", url=url)
            return []

        data = response.json()
        models = data.get("data", [])
        return [
            {
                "id": m.get("id", "unknown"),
                "name": m.get("id", "unknown"),
                "type": "model",
                "description": f"Model: {m.get('id', 'unknown')}",
                "owner": m.get("owned_by", ""),
            }
            for m in models
        ]

    async def health_check(self) -> bool:
        """Check if the OpenAI-compatible endpoint is reachable."""
        url = f"{self._config.normalized_url}/v1/models"
        try:
            resp = await self._client.get(url)
            return resp.status_code < 500
        except httpx.HTTPError:
            return False

    @property
    def conversation(self) -> list[dict[str, str]]:
        """The messages the next request sends before its own."""
        return self._conversation

    def reset_conversation(self) -> None:
        """Clear the conversation history."""
        self._conversation.clear()

    async def stream_send(
        self,
        message: str,
        **kwargs: Any,
    ) -> AsyncIterator[AgentResponseChunk]:
        """Stream a message via OpenAI-compatible chat completions with SSE.

        Sends a request with ``stream=true`` and parses the SSE response,
        yielding ``AgentResponseChunk`` instances as deltas arrive.

        Yields:
            ``AgentResponseChunk`` instances.

        Raises:
            ProtocolError: On HTTP or parsing errors.
        """
        self._conversation.append({"role": "user", "content": message})

        url = f"{self._config.normalized_url}/v1/chat/completions"
        body: dict[str, Any] = {
            "model": self._model,
            "messages": list(self._conversation),
            "stream": True,
        }
        body.update(openai_request_params(self._model, self._temperature, self._max_tokens))

        headers = {"Accept": "text/event-stream"}
        accumulated_content: list[str] = []
        accumulated_tool_calls: dict[int, dict[str, Any]] = {}

        try:
            async with self._client.stream("POST", url, json=body, headers=headers) as response:
                if response.status_code >= 400:
                    await response.aread()
                    msg = f"OpenAI streaming request failed with status {response.status_code}"
                    raise ProtocolError(msg, status_code=response.status_code)

                buffer = ""
                async for raw_bytes in response.aiter_bytes():
                    text = raw_bytes.decode("utf-8", errors="replace")
                    buffer += text

                    while "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        line = line.strip()

                        if not line or line.startswith(":"):
                            continue
                        if not line.startswith("data:"):
                            continue

                        data_str = line[5:].strip()
                        if data_str == "[DONE]":
                            # Track assistant response
                            full_content = "".join(accumulated_content)
                            self._conversation.append(
                                {"role": "assistant", "content": full_content}
                            )
                            yield AgentResponseChunk(
                                content_delta="",
                                is_final=True,
                                metadata={
                                    "protocol": "openai",
                                    "tool_calls": list(accumulated_tool_calls.values()),
                                },
                            )
                            return

                        try:
                            data = parse_json(data_str)
                        except json.JSONDecodeError:
                            continue

                        choices = data.get("choices", [])
                        if not choices:
                            continue

                        delta = choices[0].get("delta", {})
                        content_delta = delta.get("content", "") or ""
                        if content_delta:
                            accumulated_content.append(content_delta)

                        # Track tool calls
                        tool_call_delta = None
                        for tc in delta.get("tool_calls", []):
                            idx = tc.get("index", 0)
                            if idx not in accumulated_tool_calls:
                                accumulated_tool_calls[idx] = {
                                    "id": tc.get("id", ""),
                                    "name": tc.get("function", {}).get("name", ""),
                                    "arguments": "",
                                }
                            else:
                                accumulated_tool_calls[idx]["arguments"] += tc.get(
                                    "function", {}
                                ).get("arguments", "")
                            tool_call_delta = with_flat(accumulated_tool_calls[idx], tc)

                        finish_reason = choices[0].get("finish_reason")

                        if content_delta or tool_call_delta:
                            yield AgentResponseChunk(
                                content_delta=content_delta,
                                tool_call_delta=tool_call_delta,
                                is_final=False,
                                metadata={
                                    "finish_reason": finish_reason,
                                    "protocol": "openai",
                                }
                                if finish_reason
                                else {"protocol": "openai"},
                            )

        except httpx.HTTPError as exc:
            msg = f"OpenAI streaming request failed: {exc}"
            raise ProtocolError(msg) from exc

        # Stream ended without [DONE]
        full_content = "".join(accumulated_content)
        self._conversation.append({"role": "assistant", "content": full_content})
        yield AgentResponseChunk(
            content_delta="",
            is_final=True,
            metadata={
                "protocol": "openai",
                "tool_calls": list(accumulated_tool_calls.values()),
            },
        )
