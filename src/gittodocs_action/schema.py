"""Minimal JSON Schema (2020-12 subset) validator for the engine-distribution v0 component schemas.

Supported keywords are exactly those used by the contract; any other keyword makes the schema
unusable (fail closed), so a contract update cannot silently weaken validation.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

CONTRACT = Path(__file__).resolve().parents[2] / "contract" / "engine-distribution.v0.schemas.json"
KEYWORDS = {"$ref", "type", "additionalProperties", "required", "properties", "pattern", "enum", "const",
            "minLength", "maxLength", "minimum", "maximum", "minItems", "maxItems", "uniqueItems", "items",
            "format", "contentEncoding", "description", "title"}
_DATE_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[^\s]*$")


class SchemaError(Exception):
    pass


def load(path: Path = CONTRACT) -> dict:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    schemas = doc["components"]["schemas"]
    for name, s in schemas.items():
        _check_keywords(s, name)
    return schemas


def _check_keywords(node, where):
    if isinstance(node, dict):
        unknown = set(node) - KEYWORDS
        if "properties" in node:
            for k, v in node["properties"].items():
                _check_keywords(v, f"{where}.{k}")
        if unknown - {"properties"}:
            raise SchemaError(f"unsupported schema keyword(s) {sorted(unknown)} in {where}")
        for k in ("items",):
            if k in node:
                _check_keywords(node[k], f"{where}[]")


def _type_ok(value, t):
    return {"object": isinstance(value, dict), "array": isinstance(value, list),
            "string": isinstance(value, str),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "number": isinstance(value, (int, float)) and not isinstance(value, bool),
            "boolean": isinstance(value, bool)}.get(t, False)


def errors(value, schema: dict, schemas: dict, path: str = "$") -> list:
    out: list = []
    _collect(value, schema, schemas, path, out)
    return out


def _collect(value, schema, schemas, path, out):
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        _collect(value, schemas[name], schemas, path, out)
    if "type" in schema and not _type_ok(value, schema["type"]):
        out.append(f"{path}: expected {schema['type']}")
        return
    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        out.append(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        out.append(f"{path}: not in enum")
    if isinstance(value, str):
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            out.append(f"{path}: does not match pattern")
        if "pattern" in schema and value.endswith("\n"):
            out.append(f"{path}: trailing newline")
        if "minLength" in schema and len(value) < schema["minLength"]:
            out.append(f"{path}: too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            out.append(f"{path}: too long")
        fmt = schema.get("format")
        if fmt == "date-time":
            if not _DATE_TIME.match(value):
                out.append(f"{path}: not a date-time")
            else:
                try:
                    datetime.fromisoformat(value.replace("Z", "+00:00"))
                except ValueError:
                    out.append(f"{path}: not a date-time")
        elif fmt in ("uri", "uri-reference") and fmt == "uri" and not _URI.match(value):
            out.append(f"{path}: not a URI")
    if _type_ok(value, "number"):
        if "minimum" in schema and value < schema["minimum"]:
            out.append(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            out.append(f"{path}: above maximum")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            out.append(f"{path}: too few items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            out.append(f"{path}: too many items")
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) != len(value):
            out.append(f"{path}: duplicate items")
        if "items" in schema:
            for i, item in enumerate(value):
                _collect(item, schema["items"], schemas, f"{path}[{i}]", out)
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                out.append(f"{path}: missing {key}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    out.append(f"{path}: unexpected property {key}")
        for key, sub in props.items():
            if key in value:
                _collect(value[key], sub, schemas, f"{path}.{key}", out)


class Validator:
    def __init__(self, path: Path = CONTRACT):
        self.schemas = load(path)

    def valid(self, name: str, value) -> bool:
        return value is not None and not errors(value, self.schemas[name], self.schemas)
