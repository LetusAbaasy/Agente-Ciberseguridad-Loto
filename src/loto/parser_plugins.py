"""Registro declarativo de parsers locales, sin ejecución ni red."""
from __future__ import annotations

from typing import Any

from .parsers import SUPPORTED_FORMATS, load_records

_METADATA: dict[str, dict[str, Any]] = {
    "json": {"version": "1.0", "limits": {"max_bytes": 64 * 1024 * 1024, "max_records": 50000}, "network": False, "executes_input": False},
    "csv": {"version": "1.0", "limits": {"max_bytes": 64 * 1024 * 1024, "max_records": 50000}, "network": False, "executes_input": False},
    "sarif": {"version": "1.0", "limits": {"max_bytes": 64 * 1024 * 1024, "max_records": 50000}, "network": False, "executes_input": False},
    "nmap": {"version": "1.0", "limits": {"max_bytes": 64 * 1024 * 1024, "max_records": 50000}, "network": False, "executes_input": False},
}
for _name in sorted(SUPPORTED_FORMATS - {"auto"}):
    _METADATA.setdefault(_name, {"version": "legacy-adapter", "limits": {"max_bytes": 64 * 1024 * 1024, "max_records": 50000}, "network": False, "executes_input": False})


def registry() -> list[dict[str, Any]]:
    return [{"name": name, **data, "status": "local-only", "omissions_must_be_declared": True} for name, data in sorted(_METADATA.items())]


def metadata(name: str) -> dict[str, Any]:
    if name not in _METADATA:
        raise ValueError(f"Parser no registrado: {name}")
    return {"name": name, **_METADATA[name], "status": "local-only", "omissions_must_be_declared": True}


def import_local(path, name: str = "auto", max_records: int = 50000):
    detected, records = load_records(path, name, max_records)
    return {"format": detected, "metadata": metadata(detected), "records": records, "network_used": False, "executed_input": False}
