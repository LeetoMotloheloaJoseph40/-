"""
A small JSON Schema validator for MCP tool arguments.

MCP servers publish an `inputSchema` for each tool, and the arguments that reach the
server are chosen by an untrusted planner. Validating them first means malformed or
unexpected arguments never reach third-party code.

SCOPE, stated plainly: this implements a deliberately small subset of JSON Schema —
type, properties, required, additionalProperties, enum, const, items, minimum/maximum,
minLength/maxLength, minItems/maxItems. MCP schemas may use ANY JSON Schema 2020-12
keyword; constraints outside the subset (anyOf/oneOf/allOf/not, $ref, pattern, ...) are
NOT enforced. `unsupported_keywords()` reports them so the operator can see the gap, and
a tool policy can refuse such tools outright (`strict_schema`).

Error messages name the location and the rule but never echo argument VALUES, so a
secret or an injection payload in a rejected argument cannot leak into logs.
"""

from __future__ import annotations

from typing import Any

_SUPPORTED = frozenset(
    {
        "type", "properties", "required", "additionalProperties", "enum", "const", "items",
        "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems",
    }
)
# Annotation-only keywords: they never constrain a value, so ignoring them is exact.
_NEUTRAL = frozenset(
    {
        "$schema", "$id", "$comment", "title", "description", "default", "examples",
        "deprecated", "readOnly", "writeOnly", "format",
    }
)


def unsupported_keywords(schema: Any) -> list[str]:
    """Constraint keywords in `schema` that this validator does not enforce."""
    found: set[str] = set()

    def walk(node: Any) -> None:
        if not isinstance(node, dict):
            return
        for key in node:
            if key in _SUPPORTED or key in _NEUTRAL or key.startswith("x-"):
                continue
            found.add(key)
        for sub in (node.get("properties") or {}).values():
            walk(sub)
        walk(node.get("items"))
        walk(node.get("additionalProperties"))

    walk(schema)
    return sorted(found)


def _type_ok(expected: str, value: Any) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return False


def validate_arguments(schema: Any, value: Any, path: str = "$") -> list[str]:
    """Return a list of violations (empty means valid under the enforced subset)."""
    if schema is True or schema is None:
        return []
    if schema is False:
        return [f"{path}: no value is allowed here"]
    if not isinstance(schema, dict):
        return []  # malformed schema: nothing we can enforce

    errors: list[str] = []

    expected = schema.get("type")
    if expected is not None:
        types = expected if isinstance(expected, list) else [expected]
        if not any(_type_ok(str(t), value) for t in types):
            return [f"{path}: expected type {'/'.join(map(str, types))}"]

    if "enum" in schema and isinstance(schema["enum"], list) and value not in schema["enum"]:
        errors.append(f"{path}: not one of the allowed values")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: does not match the required constant")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: above maximum")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than maxLength")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than maxItems")
        if "items" in schema:
            for i, item in enumerate(value):
                errors.extend(validate_arguments(schema["items"], item, f"{path}[{i}]"))

    if isinstance(value, dict):
        properties = schema.get("properties") or {}
        for name in schema.get("required") or []:
            if name not in value:
                errors.append(f"{path}: missing required property {str(name)[:40]!r}")
        for name, sub in properties.items():
            if name in value:
                errors.extend(validate_arguments(sub, value[name], f"{path}.{str(name)[:40]}"))
        extra = schema.get("additionalProperties", True)
        unknown = [k for k in value if k not in properties]
        if extra is False and unknown:
            shown = ", ".join(repr(str(k)[:40]) for k in unknown[:3])
            errors.append(f"{path}: unexpected properties ({shown})")
        elif isinstance(extra, dict):
            for k in unknown:
                errors.extend(validate_arguments(extra, value[k], f"{path}.{str(k)[:40]}"))

    return errors
