"""The one policy for reading a tool's JSON Schema: bounded, literal-free facts (ADR 0005).

Discovery and scan JSON keep the declaration itself. The chain search reads this projection.
Extension keys in a declaration are untrusted: every ``x-ziran-`` flag is derived here.
"""

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

from ziran.domain.tool_summary import normalize_schema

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


def intersect(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """The facts of a value both projections constrain. Neither input changes."""
    out = {**a, **b}
    for key in a.keys() & b.keys():
        old, new = a[key], b[key]
        if key == "properties":
            both = {name: intersect(old[name], new[name]) for name in old.keys() & new.keys()}
            out[key] = {**old, **new, **both}
        elif key == "required":
            out[key] = list(dict.fromkeys([*old, *new]))
        elif key == "items":
            out[key] = intersect(old, new)
        elif key == "type":
            allowed = [old] if isinstance(old, str) else old
            kept = [k for k in ([new] if isinstance(new, str) else new) if k in allowed]
            out[key] = kept[0] if len(kept) == 1 else kept or new
        elif key in ("anyOf", "oneOf"):
            out["x-ziran-unknown"] = True
    return out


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
            out = intersect(out, visit(_local(root, node["$ref"])))
        if isinstance(branches := node.get("allOf"), list):
            for branch in branches:
                out = intersect(out, visit(branch))
        active.remove(id(node))
        return out

    try:
        return visit(root)
    except OverflowError:
        return {"x-ziran-unknown": True}
