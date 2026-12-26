"""Registro declarativo de parsers locales nativos en Python, sin ejecución ni red."""
from __future__ import annotations

from typing import Any

from .parsers import MAX_INPUT_BYTES, MAX_RECORDS, SUPPORTED_FORMATS, load_records_with_summary

_DEFAULT_LIMITS = {"max_bytes": MAX_INPUT_BYTES, "max_records": MAX_RECORDS}
_METADATA: dict[str, dict[str, Any]] = {
    name: {
        "version": "1.0",
        "engine": "native-python",
        "legacy": False,
        "limits": dict(_DEFAULT_LIMITS),
        "network": False,
        "executes_input": False,
    }
    for name in sorted(SUPPORTED_FORMATS - {"auto"})
}


def registry() -> list[dict[str, Any]]:
    return [
        {"name": name, **data, "status": "local-only", "omissions_must_be_declared": True}
        for name, data in sorted(_METADATA.items())
    ]


def metadata(name: str) -> dict[str, Any]:
    if name not in _METADATA:
        raise ValueError(f"Parser no registrado: {name}")
    return {"name": name, **_METADATA[name], "status": "local-only", "omissions_must_be_declared": True}


def import_local(path, name: str = "auto", max_records: int = MAX_RECORDS) -> dict[str, Any]:
    detected, records, redaction_summary = load_records_with_summary(path, name, max_records)
    return {
        "format": detected,
        "metadata": metadata(detected),
        "records": records,
        "redaction_summary": redaction_summary,
        "network_used": False,
        "executed_input": False,
    }
