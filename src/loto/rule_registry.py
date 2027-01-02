"""Registro local de versiones de reglas defensivas y comparación."""
from __future__ import annotations

import hashlib
import json
import pathlib
from datetime import datetime, timezone
from typing import Any, cast

from .rules import run_rule_fixtures, validate


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def register_rule(
    registry_path: pathlib.Path,
    *,
    rule_format: str,
    text: str,
    rule_id: str,
    version: str,
) -> dict[str, Any]:
    validation = validate(rule_format, text)
    if validation.get("status") in {"failed", "invalid"}:
        raise ValueError("La regla no supera la validación estructural.")
    sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
    registry: dict[str, Any] = {"schema_version": "1.0", "rules": []}
    if registry_path.is_file():
        loaded = json.loads(registry_path.read_text(encoding="utf-8-sig"))
        if isinstance(loaded, dict) and isinstance(loaded.get("rules"), list):
            registry = loaded
    rules = cast(list[dict[str, Any]], registry["rules"])
    for existing in rules:
        if existing["rule_id"] == rule_id and existing["version"] == version:
            raise ValueError("La versión de regla ya está registrada.")
    record = {
        "rule_id": rule_id,
        "rule_format": rule_format,
        "version": version,
        "sha256": sha256,
        "registered_at": _utc_now(),
        "text": text,
    }
    rules.append(record)
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    registry_path.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return record


def compare_rule_versions(registry_path: pathlib.Path, rule_id: str, left_version: str, right_version: str) -> dict[str, Any]:
    if not registry_path.is_file():
        raise FileNotFoundError("No existe el registro de reglas.")
    registry = json.loads(registry_path.read_text(encoding="utf-8-sig"))
    records = {
        (record["rule_id"], record["version"]): record
        for record in registry.get("rules", [])
        if isinstance(record, dict)
    }
    left = records.get((rule_id, left_version))
    right = records.get((rule_id, right_version))
    if left is None or right is None:
        raise KeyError("Una de las versiones solicitadas no existe.")
    left_text = str(left["text"])
    right_text = str(right["text"])
    left_lines = left_text.splitlines()
    right_lines = right_text.splitlines()
    removed = [line for line in left_lines if line not in set(right_lines)]
    added = [line for line in right_lines if line not in set(left_lines)]
    return {
        "status": "compared",
        "rule_id": rule_id,
        "left": left_version,
        "right": right_version,
        "left_sha256": left["sha256"],
        "right_sha256": right["sha256"],
        "changed": left["sha256"] != right["sha256"],
        "removed_lines": removed,
        "added_lines": added,
    }


def run_registry_regression(
    registry_path: pathlib.Path,
    rule_id: str,
    version: str,
    fixtures: pathlib.Path,
) -> dict[str, Any]:
    registry = json.loads(registry_path.read_text(encoding="utf-8-sig"))
    record = next(
        (
            item for item in registry.get("rules", [])
            if item.get("rule_id") == rule_id and item.get("version") == version
        ),
        None,
    )
    if record is None:
        raise KeyError("La versión solicitada no existe.")
    return run_rule_fixtures(str(record["rule_format"]), str(record["text"]), fixtures)
