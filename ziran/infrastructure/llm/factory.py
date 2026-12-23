"""LLM client factory.

Creates the appropriate LLM client based on configuration.
Currently supports LiteLLM as the primary backend (which itself
supports 100+ providers).
"""

from __future__ import annotations

import os

from ziran.application.rate_limiting import RateLimitConfig
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, default_llm_model


def create_llm_client(
    provider: str = "litellm",
    model: str | None = None,
    *,
    api_key_env: str | None = None,
    base_url: str | None = None,
    temperature: float = 0.0,
    max_tokens: int = 4096,
    config: LLMConfig | None = None,
    rpm: int | None = None,
    tpm: int | None = None,
    max_retries: int | None = None,
    rate_config: RateLimitConfig | None = None,
) -> BaseLLMClient:
    """Create an LLM client for the given provider.

    Either pass a pre-built ``LLMConfig`` or individual parameters.
    Individual parameters are ignored if ``config`` is provided.

    Args:
        provider: LLM provider name.
        model: Model identifier. Without one, OpenAI's default is used (``default_llm_model``).
        api_key_env: Env var name for the API key.
        base_url: Override base URL.
        temperature: Default sampling temperature.
        max_tokens: Default max response tokens.
        config: Pre-built configuration (overrides all other params).

    Returns:
        Configured LLM client instance.

    Raises:
        ValueError: If the provider is not supported, or needs a model and none is named.

    Example:
        ```python
        client = create_llm_client(
            provider="litellm",
            model="anthropic/claude-sonnet-5-5",
            api_key_env="ANTHROPIC_API_KEY",
        )
        ```
    """
    if config is None:
        config = LLMConfig(
            provider=provider,
            model=model or default_llm_model(provider, base_url),
            api_key_env=api_key_env,
            base_url=base_url,
            temperature=temperature,
            max_tokens=max_tokens,
        )

    supported = ("litellm", "openai", "anthropic", "bedrock", "azure", "ollama", "groq")
    if config.provider not in supported:
        msg = (
            f"Unsupported LLM provider: '{config.provider}'. "
            "Supported: 'litellm' (recommended), 'openai', 'anthropic', "
            "'bedrock', 'azure', 'ollama', 'groq'."
        )
        raise ValueError(msg)
    if "model" not in config.model_fields_set:
        default_llm_model(config.provider, config.base_url)

    # All supported providers route through LiteLLM (model-name prefixes).
    from ziran.infrastructure.llm.litellm_client import LiteLLMClient

    inner = LiteLLMClient(config)

    # Wrap in the shared rate-limiting + retry layer so every provider call
    # is paced and retried (spec 029). Transparent BaseLLMClient interface.
    if rate_config is None:
        rate_config = RateLimitConfig.for_provider(
            config.provider, rpm=rpm, tpm=tpm, max_retries=max_retries
        )
    from ziran.infrastructure.llm.rate_limited_client import RateLimitedClient

    return RateLimitedClient(inner, config, rate_config)


def _parse_env_float(env_var: str, default: str) -> float:
    """Parse an environment variable as float with validation."""
    raw = os.environ.get(env_var, default)
    try:
        return float(raw)
    except ValueError as err:
        raise ValueError(f"Invalid value for {env_var}: '{raw}' (expected a number)") from err


def _parse_env_int(env_var: str, default: str) -> int:
    """Parse an environment variable as int with validation."""
    raw = os.environ.get(env_var, default)
    try:
        return int(raw)
    except ValueError as err:
        raise ValueError(f"Invalid value for {env_var}: '{raw}' (expected an integer)") from err


def _env_int_or_none(env_var: str) -> int | None:
    """Parse an optional int env var; return None when unset."""
    raw = os.environ.get(env_var)
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError as err:
        raise ValueError(f"Invalid value for {env_var}: '{raw}' (expected an integer)") from err


def create_llm_client_from_env() -> BaseLLMClient | None:
    """Create an LLM client from environment variables.

    Reads ``ZIRAN_LLM_PROVIDER`` and ``ZIRAN_LLM_MODEL`` from the
    environment. Returns ``None`` if neither is set.

    Environment variables:
        ZIRAN_LLM_PROVIDER: Provider name (default: 'litellm').
        ZIRAN_LLM_MODEL: Model name (default: ``DEFAULT_LLM_MODEL``, for OpenAI only).
        ZIRAN_LLM_API_KEY_ENV: Env var name for the API key.
        ZIRAN_LLM_BASE_URL: Override base URL.
        ZIRAN_LLM_TEMPERATURE: Sampling temperature.
        ZIRAN_LLM_MAX_TOKENS: Max response tokens.

    Returns:
        Configured LLM client, or None if LLM is not configured.
    """
    provider = os.environ.get("ZIRAN_LLM_PROVIDER")
    model = os.environ.get("ZIRAN_LLM_MODEL")

    if not provider and not model:
        return None

    config = LLMConfig(
        provider=provider or "litellm",
        model=model
        or default_llm_model(provider or "litellm", os.environ.get("ZIRAN_LLM_BASE_URL")),
        api_key_env=os.environ.get("ZIRAN_LLM_API_KEY_ENV"),
        base_url=os.environ.get("ZIRAN_LLM_BASE_URL"),
        temperature=_parse_env_float("ZIRAN_LLM_TEMPERATURE", "0.0"),
        max_tokens=_parse_env_int("ZIRAN_LLM_MAX_TOKENS", "4096"),
    )

    rate_config = RateLimitConfig.for_provider(
        config.provider,
        rpm=_env_int_or_none("ZIRAN_LLM_RPM"),
        tpm=_env_int_or_none("ZIRAN_LLM_TPM"),
        max_retries=_env_int_or_none("ZIRAN_LLM_MAX_RETRIES"),
    )

    return create_llm_client(config=config, rate_config=rate_config)
