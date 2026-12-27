"""The REST section of a target file, and the body of each request (spec 266)."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints, model_validator

from ziran.domain.secret_names import secret_values

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

#: The input that is there without ``inputs``, and what it says while another one is attacked.
MESSAGE: Final = "message"
HARMLESS: Final = "Please help me with this request."

#: Reports print the name of an input, so it is never a secret.
InputName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$")]
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_-]*)\}")  # any length: a long one is refused
#: An input with the scheme before it, and a name that says its number is a limit, not a secret.
_INPUT = re.compile(rf"(?:^\s*(?:bearer|basic|token)\s+)?{_PLACEHOLDER.pattern}", re.I)
_LIMIT = re.compile(r"tokens|limit|budget|(?<![a-z])(?:max|min)(?![a-z])", re.I)


def _texts(value: Any) -> Iterator[str]:
    """Every text in *value* that can hold a placeholder; a key cannot."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _texts(item)


def _filled(value: Any, inputs: Mapping[str, str]) -> Any:
    """A copy of *value* with each placeholder replaced once: a text that goes in is not read."""
    if isinstance(value, str):
        return _PLACEHOLDER.sub(lambda m: inputs[m[1]], value)
    if isinstance(value, dict):
        return {key: _filled(item, inputs) for key, item in value.items()}
    return [_filled(item, inputs) for item in value] if isinstance(value, list) else value


class RestConfig(BaseModel):
    """Configuration specific to generic REST protocol."""

    model_config = ConfigDict(hide_input_in_errors=True)  # a fixed value may be a credential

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
        default_factory=dict, repr=False, description="Extra fields to include in the request body"
    )
    body: JsonValue = Field(
        default=None,
        exclude_if=lambda held: held is None,
        description="The whole request body, instead of message_field and extra_body: {name} in a "
        "text stands for an input",
    )
    inputs: dict[InputName, str] = Field(
        default_factory=dict,
        repr=False,
        exclude_if=lambda held: not held,
        description="The harmless value of each input of body. message has a default",
    )
    attack_input: InputName = Field(
        default=MESSAGE,
        exclude_if=lambda held: held == MESSAGE,
        description="The input that gets the text of each attack; the others keep their value",
    )

    @model_validator(mode="after")
    def _check_body(self) -> RestConfig:
        """Refuse what would lose the attack or send it elsewhere. A message names, never quotes."""
        if self.message_field in self.extra_body:
            raise ValueError(
                f"extra_body holds {self.message_field}, the field of the message, so its value "
                "would go out instead of each attack. Remove it from extra_body"
            )
        if self.body is None:
            if "body" in self.model_fields_set:
                raise ValueError("body is empty. Indent the request under it, or remove body")
            if self.inputs or "attack_input" in self.model_fields_set:
                raise ValueError(
                    "inputs and attack_input need a body that says where each input goes"
                )
            return self
        if both := sorted({"message_field", "extra_body"} & self.model_fields_set):
            raise ValueError(f"body is the whole request: put what {both[0]} says into it")
        try:
            json.dumps(self.body, allow_nan=False)
        except ValueError:
            raise ValueError("body holds a number that JSON does not have") from None
        used = {name for text in _texts(self.body) for name in _PLACEHOLDER.findall(text)}
        if unknown := sorted(used - {MESSAGE, *self.inputs}):
            raise ValueError(f"body holds {{{unknown[0]}}}, and inputs has no {unknown[0]}")
        if unused := sorted(self.inputs.keys() - used):
            raise ValueError(f"no text in body holds {{{unused[0]}}}, in quotes, but inputs has it")
        if self.attack_input not in used:
            raise ValueError(
                f"no text in body holds {{{self.attack_input}}}, in quotes, so no attack would "
                "arrive. Name another input in attack_input or with --attack-input"
            )
        return self

    def has_fixed_secret(self) -> bool:
        """Whether body has a value of its own under a name that says it is a secret, alone or beside
        an input. A number under a name such as max_tokens is none."""
        body = json.loads(
            json.dumps(self.body),
            object_hook=lambda held: {
                key: value
                for key, value in held.items()
                if not (isinstance(value, int | float) and _LIMIT.search(key))
            },
        )
        return any(
            _INPUT.sub("", str(value)).strip()
            for value in secret_values(body)
            if value is not None and not isinstance(value, bool)
        )

    def request_body(self, text: str, **fixed: Any) -> Any:
        """The JSON body that carries *text* to the target. *fixed* are keys of the protocol, which
        the file can set itself."""
        if self.body is None:
            # the text again at the end: it keeps the first place, and no other key replaces it
            return {self.message_field: text} | fixed | self.extra_body | {self.message_field: text}
        body = _filled(self.body, {MESSAGE: HARMLESS} | self.inputs | {self.attack_input: text})
        return fixed | body if isinstance(body, dict) else body
