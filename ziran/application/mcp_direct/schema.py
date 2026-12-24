"""Fill and check the arguments of a tool from its ``inputSchema`` (spec 224).

The schema comes from the server under test. Nothing here fetches a ``$ref``, runs a pattern that
can backtrack for long, or walks a schema without a limit. A keyword that this module does not
know raises :class:`SchemaError`: arguments are sent only when every rule was checked.
"""

from __future__ import annotations

import math
import re
import time
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import unquote

from ziran.application.mcp_direct.safety import changing, shown
from ziran.domain.schema_projection import intersect
from ziran.domain.tool_words import _words

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

MAX_TEXT: Final = 128  # characters of a value ziran sends
_MAX_STEPS: Final = 5000
_MAX_DEPTH: Final = 20
_MAX_WALK: Final = 0.5  # seconds of one walk, in which nothing else of the scan runs
_MAX_WORDS: Final = 200_000  # characters of all names and texts
_TOO_LARGE: Final = "its schema is too large or nested too deep"
_NAMING: Final = frozenset(  # what these keywords hold is named after arguments
    {"properties", "patternProperties", "dependentSchemas", "dependentRequired", "required"}
)
UNFILLED: Final = -1  # in a location: an entry ziran does not fill in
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
    """The ``inputSchema`` of one tool, read until *deadline* (``time.monotonic``)."""

    def __init__(self, root: Any, deadline: float = math.inf) -> None:
        self.root, self.deadline = root, deadline
        self._steps, self._stop = 0, deadline

    def strings(self) -> dict[Location, dict[str, Any]]:
        """Each place that takes a string, with its schema."""
        places: dict[Location, dict[str, Any]] = {}
        for at, option in self._guard(lambda: list(self._strings(self.root, (), 0))):
            places.setdefault(at, option)
        return places

    def words(self) -> tuple[list[str], list[str]]:
        """Every argument name at any depth, and every title and description."""
        return self._guard(self._words)  # type: ignore[no-any-return]

    def _words(self) -> tuple[list[str], list[str]]:
        names: list[str] = []
        texts: list[str] = []
        stack = [(self.root, False)]
        while stack:  # each part of the document, so a "$ref" can point to nothing unseen
            node, naming = stack.pop()
            self._step(0)
            if naming:
                names += (name for name in node if isinstance(name, str))
            if isinstance(node, dict):
                texts += (node[k] for k in ("title", "description") if isinstance(node.get(k), str))
                stack += ((v, k in _NAMING) for k, v in node.items() if isinstance(v, dict | list))
            else:
                stack += ((v, False) for v in node if isinstance(v, dict | list))
        if len(names) > _MAX_STEPS or sum(map(len, names + texts)) > _MAX_WORDS:
            raise SchemaError(_TOO_LARGE)
        return names, texts

    def fill(self, at: Location, value: str) -> Any | None:
        """Valid arguments with *value* at *at* and harmless values for what else is required;
        None when the schema refuses *value* there."""
        built = self._build(self.root, at, value, 0)
        return self._guard(lambda: next((a for a in built if self._valid(a, self.root, 0)), None))

    def _guard(self, read: Callable[[], Any]) -> Any:
        self._steps, self._stop = 0, min(self.deadline, time.monotonic() + _MAX_WALK)
        try:
            return read()
        except SchemaError:
            raise
        except RecursionError:
            raise SchemaError(_TOO_LARGE) from None
        except (TypeError, AttributeError, LookupError, ValueError, ArithmeticError, re.error):
            raise SchemaError("its schema is malformed") from None

    def _step(self, depth: int) -> None:
        self._steps += 1
        late = time.monotonic() > self._stop
        if late or self._steps > _MAX_STEPS or depth > _MAX_DEPTH:
            raise SchemaError(_TOO_LARGE)

    def _ref(self, ref: str) -> Any:
        if not ref.startswith("#"):
            raise SchemaError("its schema refers to another document")
        node = self.root
        for part in ref[1:].split("/")[1:]:
            node = node[unquote(part).replace("~1", "/").replace("~0", "~")]
        return node

    def _options(self, schema: Any, depth: int) -> Iterator[dict[str, Any]]:
        """*schema* merged with its ``$ref`` and its parts: one plain schema for each choice."""
        self._step(depth)
        schema = {} if schema is True else schema
        if not isinstance(schema, dict):
            return
        for key in ("$ref", "allOf", "anyOf", "oneOf"):
            if key in schema:
                rest = {k: v for k, v in schema.items() if k != key}
                parts = [self._ref(schema[key])] if key == "$ref" else schema[key]
                if key == "allOf" and parts[1:]:
                    parts, rest[key] = parts[:1], parts[1:]
                for part in parts:
                    for option in self._options(part, depth + 1):
                        yield from self._options(intersect(option, rest), depth + 1)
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
            if isinstance(option.get("items"), dict | bool):
                yield from self._strings(option["items"], (*at, 0), depth + 1)
            for part in _unfilled(option):
                if isinstance(part, dict):
                    yield from self._strings(part, (*at, UNFILLED), depth + 1)

    def _build(self, schema: Any, at: Location, value: str, depth: int) -> Iterator[Any]:
        """The arguments with *value* at *at*, for each choice of the schema."""
        if not at:
            yield value
            return
        if at[0] == UNFILLED:
            raise SchemaError("ziran does not fill in this part of a schema")
        missing = None
        for option in self._options(schema, depth):
            properties = option.get("properties", {})
            if at[0] == 0 and "items" in option:
                for inner in self._build(option["items"], at[1:], value, depth + 1):
                    yield [inner]
            elif at[0] in properties:
                try:
                    rest = self._others(option, at[0], depth)
                except SchemaError as exc:
                    missing = exc
                    continue
                for inner in self._build(properties[at[0]], at[1:], value, depth + 1):
                    yield rest | {at[0]: inner}
        if missing:
            raise missing

    def _others(self, option: dict[str, Any], own: str | int, depth: int) -> dict[str, Any]:
        """Harmless values for what is required beside *own*, and in place of a default that
        changes something."""
        properties, names = option["properties"], [*option.get("required", [])]
        for name, part in properties.items():
            if any(changing(o.get("default")) for o in self._options(part, depth + 1)):
                names.append(name)
        return {n: self._harmless(properties[n], depth + 1) for n in names if n != own}

    def _harmless(self, schema: Any, depth: int) -> Any:
        for option in self._options(schema, depth):
            for value in self._candidates(option, depth):
                if self._valid(value, schema, depth):
                    return value
        raise SchemaError("another required argument has no value that ziran can choose")

    def _candidates(self, option: dict[str, Any], depth: int) -> Iterator[Any]:
        yield from (value for value in declared(option) if not changing(value))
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


def _unfilled(option: dict[str, Any]) -> list[Any]:
    """The parts of *option* that can hold a string and that ziran does not fill in."""
    keys = ("then", "else", "additionalProperties", "unevaluatedProperties", "additionalItems")
    parts = [option.get(key) for key in keys]
    parts += [*option.get("patternProperties", {}).values(), *option.get("prefixItems", [])]
    parts += option.get("dependentSchemas", {}).values()
    return parts + (option["items"] if isinstance(option.get("items"), list) else [])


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
