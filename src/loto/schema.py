"""Validador portable del vocabulario de esquema usado por ``assessment 1.1``."""
from __future__ import annotations

import datetime
import json
import re
from typing import Any
from urllib.parse import urlsplit
from pathlib import Path


SCHEMA_PATH = Path(__file__).resolve().parent / "data" / "assessment.schema.json"


def load_schema() -> dict[str, Any]:
    """Carga el esquema distribuido con el paquete."""
    with SCHEMA_PATH.open(encoding="utf-8-sig") as stream:
        loaded = json.load(stream)
    if not isinstance(loaded, dict):
        raise ValueError("El esquema de assessment debe ser un objeto JSON.")
    return loaded


def validate(document: Any, schema: dict[str, Any]) -> list[str]:
    """Valida ``document`` contra un subconjunto de JSON Schema Draft 2020-12."""
    errors: list[str] = []

    def check(value: Any, rule: dict[str, Any], path: str, result: list[str]) -> None:
        if "$ref" in rule:
            ref = rule["$ref"]
            if not ref.startswith("#/$defs/") or ref[8:] not in schema.get("$defs", {}):
                raise ValueError(f"Referencia de esquema no admitida: {ref}")
            check(value, schema["$defs"][ref[8:]], path, result)
            return
        if "anyOf" in rule:
            if not any(not check_alternative(value, alternative, path) for alternative in rule["anyOf"]):
                result.append(f"schema_anyOf:{path}")
            return
        types = rule.get("type")
        if isinstance(types, str):
            types = [types]
        actual = (
            "null" if value is None else
            "boolean" if isinstance(value, bool) else
            "object" if isinstance(value, dict) else
            "array" if isinstance(value, list) else
            "string" if isinstance(value, str) else
            "integer" if isinstance(value, int) else
            "number" if isinstance(value, float) else
            "unknown"
        )
        if types and actual not in types and not (actual == "integer" and "number" in types):
            result.append(f"schema_type:{path}:{actual}")
            return
        if "const" in rule and value != rule["const"]:
            result.append(f"schema_const:{path}")
        if "enum" in rule and value not in rule["enum"]:
            result.append(f"schema_enum:{path}")
        if actual == "string":
            if "pattern" in rule and not re.search(rule["pattern"], value):
                result.append(f"schema_pattern:{path}")
            if len(value) < rule.get("minLength", 0):
                result.append(f"schema_minLength:{path}")
            if "maxLength" in rule and len(value) > rule["maxLength"]:
                result.append(f"schema_maxLength:{path}")
            fmt = rule.get("format")
            try:
                if fmt == "date":
                    if datetime.date.fromisoformat(value).isoformat() != value:
                        raise ValueError("fecha")
                elif fmt == "date-time":
                    datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
                elif fmt == "uri" and not urlsplit(value).scheme:
                    raise ValueError("URI")
            except ValueError:
                result.append(f"schema_format:{path}:{fmt}")
        elif actual in ("integer", "number"):
            if "minimum" in rule and value < rule["minimum"]:
                result.append(f"schema_minimum:{path}")
            if "maximum" in rule and value > rule["maximum"]:
                result.append(f"schema_maximum:{path}")
        elif actual == "object":
            for name in rule.get("required", []):
                if name not in value:
                    result.append(f"schema_required:{path}:{name}")
            properties = rule.get("properties", {})
            if rule.get("additionalProperties") is False:
                for name in value.keys() - properties.keys():
                    result.append(f"schema_additionalProperty:{path}:{name}")
            for name, child in properties.items():
                if name in value:
                    check(value[name], child, f"{path}.{name}", result)
        elif actual == "array":
            if len(value) < rule.get("minItems", 0):
                result.append(f"schema_minItems:{path}")
            if rule.get("uniqueItems"):
                serial = [json.dumps(item, sort_keys=True, ensure_ascii=False) for item in value]
                if len(serial) != len(set(serial)):
                    result.append(f"schema_uniqueItems:{path}")
            if "items" in rule:
                for index, item in enumerate(value):
                    check(item, rule["items"], f"{path}[{index}]", result)

    def check_alternative(value: Any, rule: dict[str, Any], path: str) -> list[str]:
        result: list[str] = []
        check(value, rule, path, result)
        return result

    check(document, schema, "$", errors)
    return errors
