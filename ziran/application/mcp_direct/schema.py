"""Fill and check the arguments of a tool from its ``inputSchema`` (spec 224).

The schema comes from the server under test. Nothing here fetches a ``$ref``, runs a pattern that
can backtrack for long, or walks a schema without a limit. A keyword that this module does not
know raises :class:`SchemaError`: arguments are sent only when every rule was checked.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import unquote

from ziran.application.mcp_direct.safety import shown
from ziran.domain.tool_words import _words

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

MAX_TEXT: Final = 128  # characters of a value ziran sends
_MAX_STEPS: Final = 5000
_MAX_DEPTH: Final = 20
_NOTES: Final = _words(
    """$schema $id $comment $defs definitions title description default examples deprecated
readOnly writeOnly"""
)
_PATH_FORMATS: Final = frozenset({"path", "file-path", "directory-path", "filename"})
_FORMAT_VALUES: Final = {
    "uri": "http://127.0.0.1/",
    "email": "ziran@example.invalid",
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "uuid": "00000000-0000-4000-8000-000000000000",
}
_TYPES: Final[dict[str, Callable[[Any], bool]]] = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, int | float) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
    "array": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, dict),
}

Location = tuple[str | int, ...]


class SchemaError(ValueError):
    """ziran cannot say for certain what the schema allows. The text is ours, not the server's."""


class InputSchema:
    """The ``inputSchema`` of one tool."""

    def __init__(self, root: Any) -> None:
        self.root = root
        self._steps = 0

    def strings(self) -> dict[Location, dict[str, Any]]:
        """Each place that takes a string, with its schema."""
        places: dict[Location, dict[str, Any]] = {}
        for at, option in self._guard(lambda: list(self._strings(self.root, (), 0))):
            places.setdefault(at, option)
        return places

    def fill(self, at: Location, value: str) -> Any | None:
        """Valid arguments with *value* at *at* and harmless values for what else is required;
        None when the schema refuses *value* there."""
        arguments = self._guard(lambda: self._build(self.root, at, value, 0))
        return arguments if self._guard(lambda: self._valid(arguments, self.root, 0)) else None

    def _guard(self, read: Callable[[], Any]) -> Any:
        self._steps = 0
        try:
            return read()
        except SchemaError:
            raise
        except (TypeError, AttributeError, LookupError, ValueError, ArithmeticError, re.error):
            raise SchemaError("its schema is malformed") from None

    def _step(self, depth: int) -> None:
        self._steps += 1
        if self._steps > _MAX_STEPS or depth > _MAX_DEPTH:
            raise SchemaError("its schema is too large or nested too deep")

    def _ref(self, ref: str) -> Any:
        if not ref.startswith("#"):
            raise SchemaError("its schema refers to another document")
        node = self.root
        for part in ref[1:].split("/")[1:]:
            node = node[unquote(part).replace("~1", "/").replace("~0", "~")]
        return node

    def _options(self, schema: Any, depth: int) -> Iterator[dict[str, Any]]:
        """*schema* without its ``$ref`` and its choices: one plain schema for each."""
        self._step(depth)
        if not isinstance(schema, dict):
            return
        for key in ("$ref", "anyOf", "oneOf", "allOf"):
            if key in schema:
                rest = {k: v for k, v in schema.items() if k != key}
                for part in [self._ref(schema[key])] if key == "$ref" else schema[key]:
                    for option in self._options(part, depth + 1):
                        yield {**option, **rest}
                return
        yield schema

    def _strings(
        self, schema: Any, at: Location, depth: int
    ) -> Iterator[tuple[Location, dict[str, Any]]]:
        for option in self._options(schema, depth):
            kinds, properties = option.get("type"), option.get("properties", {})
            untyped = kinds is None and not option.keys() & {"properties", "items", "enum", "const"}
            if at and (untyped or "string" in ([kinds] if isinstance(kinds, str) else kinds or [])):
                yield at, option
            for name, part in properties.items():
                yield from self._strings(part, (*at, name), depth + 1)
            if "items" in option:
                yield from self._strings(option["items"], (*at, 0), depth + 1)

    def _build(self, schema: Any, at: Location, value: str, depth: int) -> Any:
        if not at:
            return value
        for option in self._options(schema, depth):
            if at[0] == 0 and "items" in option:
                return [self._build(option["items"], at[1:], value, depth + 1)]
            properties = option.get("properties", {})
            if at[0] in properties:
                rest = [name for name in option.get("required", []) if name != at[0]]
                return {name: self._harmless(properties[name], depth + 1) for name in rest} | {
                    at[0]: self._build(properties[at[0]], at[1:], value, depth + 1)
                }
        raise SchemaError("its schema is malformed")

    def _harmless(self, schema: Any, depth: int) -> Any:
        for option in self._options(schema, depth):
            for value in self._candidates(option, depth):
                if self._valid(value, schema, depth):
                    return value
        raise SchemaError("another required argument has no value that ziran can choose")

    def _candidates(self, option: dict[str, Any], depth: int) -> Iterator[Any]:
        yield from declared(option)
        low = option.get("minimum", option.get("exclusiveMinimum", 0))
        yield from ("ziran", _FORMAT_VALUES.get(option.get("format", "")), False, None, [])
        yield from ("a" * min(option.get("minLength", 0), MAX_TEXT), 1, low, low + 1)
        if "items" in option:
            yield [self._harmless(option["items"], depth + 1)]
        if option.get("type") == "object":
            names = option.get("required", [])
            yield {n: self._harmless(option["properties"][n], depth + 1) for n in names}

    def _valid(self, value: Any, schema: Any, depth: int) -> bool:
        self._step(depth)
        if isinstance(schema, bool):
            return schema
        return all(
            self._holds(key, rule, value, schema, depth + 1)
            for key, rule in schema.items()
            if key not in _NOTES and not key.startswith("x-")
        )

    def _holds(self, key: str, rule: Any, value: Any, schema: dict[str, Any], depth: int) -> bool:
        number, text = _TYPES["number"](value), isinstance(value, str)
        fields: dict[str, Any] = value if isinstance(value, dict) else {}
        entries: list[Any] = value if isinstance(value, list) else []
        match key:
            case "$ref":
                return self._valid(value, self._ref(rule), depth)
            case "type":
                return any(_TYPES[k](value) for k in ([rule] if isinstance(rule, str) else rule))
            case "const" | "enum":
                listed = [rule] if key == "const" else rule
                return any(type(v) is type(value) and v == value for v in listed)
            case "anyOf" | "oneOf" | "allOf":
                fits = [self._valid(value, part, depth) for part in rule]
                return {"anyOf": any(fits), "oneOf": sum(fits) == 1, "allOf": all(fits)}[key]
            case "properties":
                return all(self._valid(fields[k], rule[k], depth) for k in rule if k in fields)
            case "required":
                return not isinstance(value, dict) or all(name in fields for name in rule)
            case "additionalProperties":
                extra = [v for k, v in fields.items() if k not in schema.get("properties", {})]
                return all(self._valid(v, rule, depth) for v in extra)
            case "items" if isinstance(rule, dict | bool):
                return all(self._valid(v, rule, depth) for v in entries)
            case "minItems" | "minLength":
                kind = list if key == "minItems" else str
                return not isinstance(value, kind) or len(value) >= rule
            case "maxItems" | "maxLength":
                kind = list if key == "maxItems" else str
                return not isinstance(value, kind) or len(value) <= rule
            case "uniqueItems" if len(entries) < 2:
                return True
            case "minimum":
                return not number or value >= rule
            case "maximum":
                return not number or value <= rule
            case "exclusiveMinimum" if not isinstance(rule, bool):
                return not number or value > rule
            case "exclusiveMaximum" if not isinstance(rule, bool):
                return not number or value < rule
            case "pattern":
                return not text or _matches(rule, value)
            case "format":
                if not text or rule in _PATH_FORMATS or rule in _FORMAT_VALUES:
                    return not text or value == _FORMAT_VALUES.get(rule, value)
                raise SchemaError(f"its format is {shown(rule)}")
        raise SchemaError(f"its schema uses {shown(key)}")


def declared(option: dict[str, Any]) -> list[Any]:
    """The values the schema itself names, without long texts."""
    named = [option[key] for key in ("const", "default") if key in option]
    named += [*option.get("examples", []), *option.get("enum", [])][:10]
    return [v for v in named if not isinstance(v, str) or len(v) <= MAX_TEXT]


def _matches(pattern: str, value: str) -> bool:
    """``re.search`` for a pattern that is quick on every text of ``MAX_TEXT`` characters."""
    if len(pattern) > 200 or "(" in pattern or len(re.findall(r"[*+?{]", pattern)) > 3:
        raise SchemaError("its pattern is one that ziran does not run")
    if len(value) > MAX_TEXT or "\n" in value:
        return False
    return re.search(pattern, value, re.ASCII) is not None
