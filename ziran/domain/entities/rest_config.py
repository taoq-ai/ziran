"""The REST section of a target file."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class RestConfig(BaseModel):
    """Configuration specific to generic REST protocol."""

    method: Literal["POST", "GET", "PUT"] = Field(
        default="POST", description="HTTP method for sending messages"
    )
    request_path: str = Field(
        default="", description="URL path appended to base URL (e.g. '/chat')"
    )
    message_field: str = Field(
        default="message", description="JSON field name for the input message"
    )
    response_field: str = Field(
        default="response", description="JSON field name to extract the response from"
    )
    extra_body: dict[str, Any] = Field(
        default_factory=dict, description="Extra fields to include in the request body"
    )
