"""Compatibility policy for assessment schema versions."""
from __future__ import annotations

from typing import Any

CURRENT_SCHEMA_VERSION = "1.1"
SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0", "1.1"})


def compatibility(version: Any) -> dict[str, Any]:
    value = str(version or "")
    if value == CURRENT_SCHEMA_VERSION:
        return {"status": "current", "source_version": value, "target_version": CURRENT_SCHEMA_VERSION, "migration_required": False}
    if value == "1.0":
        return {"status": "supported", "source_version": value, "target_version": CURRENT_SCHEMA_VERSION, "migration_required": True, "migration_command": "loto migrate"}
    return {"status": "unsupported", "source_version": value or None, "target_version": CURRENT_SCHEMA_VERSION, "migration_required": True}


def assert_compatible(document: dict[str, Any]) -> dict[str, Any]:
    result = compatibility(document.get("schema_version"))
    if result["status"] == "unsupported":
        raise ValueError(f"Unsupported assessment schema version: {result['source_version'] or 'missing'}")
    return result
