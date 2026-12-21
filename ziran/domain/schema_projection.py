"""Bounded, literal-free JSON Schema facts for discovery and port analysis.

Only live declarations are inputs. Extension keys in those declarations are
untrusted. The derived flags are internal facts, never validation rules.
"""

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

from ziran.domain.tool_summary import normalize_schema, schema_hints

MAX_SCHEMA_NODES = 256
_TYPES = {"object", "array", "string", "boolean", "integer", "number", "null"}
_FORMATS = {"uuid", "date", "date-time"}
_UNSUPPORTED = (
    "not",
    "if",
    "patternProperties",
    "dependentSchemas",
    "unevaluatedProperties",
    "$dynamicRef",
)


def _intersect(out: dict[str, Any], other: dict[str, Any]) -> None:
    """Combine facts from a reference, its siblings and allOf conjuncts."""
    for key, value in other.items():
        if key == "properties":
            fields = out.setdefault(key, {})
            for name, child in value.items():
                _intersect(fields.setdefault(name, {}), child)
        elif key == "required":
            out[key] = list(dict.fromkeys([*out.get(key, ()), *value]))
        elif key == "items" and key in out:
            _intersect(out[key], value)
        elif key in ("anyOf", "oneOf") and key in out:
            out["x-ziran-unknown"] = True
        else:
            out[key] = value


# Recognize only fully anchored literals and literal choices (a const or enum in regex form).
# A digit code still carries a short secret (spec 181). Never compile a declaration's regex.
_CODE = re.compile(r"\^(?:[\w -]+|\((?:\?:)?[\w -]+(?:\|[\w -]+)+\))\$")


def _local(root: dict[str, Any], ref: object) -> Any:
    if not isinstance(ref, str) or len(ref) > 4096 or not ref.startswith("#/"):
        return None
    node: Any = root
    for part in unquote(ref[2:]).split("/"):
        if isinstance(node, Mapping):
            node = node.get(part.replace("~1", "/").replace("~0", "~"))
        elif (
            isinstance(node, list) and part.isdecimal() and len(part) <= 8 and int(part) < len(node)
        ):
            node = node[int(part)]
        else:
            return None
    return node


def project_schema(schema: Any) -> Any:
    """Inline local references. Count repeated subtrees against the expansion budget."""
    if schema is None or isinstance(schema, bool):
        return schema
    if not isinstance(schema, Mapping):
        return {"x-ziran-unknown": True}
    root = normalize_schema(schema)
    # Legacy capabilities also use a flat mapping of argument names to Python types.
    shorthand = {"str": "string", "int": "integer", "bool": "boolean", "float": "number"}
    if (
        0 < len(root) < MAX_SCHEMA_NODES
        and not {"const", "enum", "$ref", "default", "type", "description"} & root.keys()
        and all(
            isinstance(k, str) and len(k) <= 256 and isinstance(v, str) and v in shorthand
            for k, v in root.items()
        )
    ):
        root = {"properties": {k: {"type": shorthand[v]} for k, v in root.items()}}
    active: set[int] = set()
    remaining = MAX_SCHEMA_NODES

    def visit(node: Any) -> dict[str, Any]:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or len(active) >= 32:
            raise OverflowError
        if not isinstance(node, Mapping) or id(node) in active:
            return {"x-ziran-unknown": True}
        active.add(id(node))
        out: dict[str, Any] = {}
        if any(key in node for key in _UNSUPPORTED):
            out["x-ziran-unknown"] = True
        if "enum" in node or "const" in node:
            out["x-ziran-fixed"] = True
        pattern = node.get("pattern")
        if isinstance(pattern, str) and len(pattern) <= 4096 and _CODE.fullmatch(pattern):
            out["x-ziran-bounded"] = True
        kind = node.get("type")
        if isinstance(kind, str) and kind in _TYPES:
            out["type"] = kind
        elif (
            isinstance(kind, list)
            and 0 < len(kind) <= len(_TYPES)
            and all(isinstance(k, str) and k in _TYPES for k in kind)
        ):
            out["type"] = list(kind)
        fmt = node.get("format")
        if isinstance(fmt, str) and fmt in _FORMATS:
            out["format"] = fmt
        for key in ("minLength", "maxLength", "minItems", "maxItems"):
            bound = node.get(key)
            if type(bound) is int and 0 <= bound <= 2**31 - 1:
                out[key] = bound
        if hints := schema_hints(node):
            out["x-ziran-hints"] = hints
        props = node.get("properties")
        if isinstance(props, Mapping):
            if len(props) > remaining:
                raise OverflowError
            out["properties"] = {
                name: visit(field)
                for name, field in props.items()
                if isinstance(name, str) and len(name) <= 256
            }
            if len(out["properties"]) != len(props):
                out["x-ziran-unknown"] = True
        required = node.get("required")
        if isinstance(required, list):
            if len(required) > MAX_SCHEMA_NODES:
                raise OverflowError
            out["required"] = list(
                dict.fromkeys(k for k in required if isinstance(k, str) and len(k) <= 256)
            )
        if isinstance(node.get("additionalProperties"), bool):
            out["additionalProperties"] = node["additionalProperties"]
        if "items" in node:
            out["items"] = visit(node["items"])
        for key in ("anyOf", "oneOf"):
            options = node.get(key)
            if isinstance(options, list) and options:
                out[key] = [visit(option) for option in options]
                if all(branch.get("x-ziran-fixed") for branch in out[key]):
                    out["x-ziran-fixed"] = True
        if "$ref" in node:
            _intersect(out, visit(_local(root, node["$ref"])))
        if isinstance(branches := node.get("allOf"), list):
            for branch in branches:
                _intersect(out, visit(branch))
        active.remove(id(node))
        return out

    try:
        return visit(root)
    except OverflowError:
        return {"x-ziran-unknown": True}
