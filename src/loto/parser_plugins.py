"""Registro declarativo de parsers locales nativos y plugins externos vía entry_points."""
from __future__ import annotations

from importlib import metadata as importlib_metadata
from typing import Any

from .parsers import MAX_INPUT_BYTES, MAX_RECORDS, SUPPORTED_FORMATS, load_records_with_summary

PARSER_ENTRY_POINT_GROUP = "loto.parsers"
EXPORTER_ENTRY_POINT_GROUP = "loto.exporters"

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


def discover_external_plugins(group: str = PARSER_ENTRY_POINT_GROUP) -> list[dict[str, Any]]:
    """Descubre plugins declarados en ``importlib.metadata.entry_points`` sin ejecutarlos."""
    found: list[dict[str, Any]] = []
    eps = importlib_metadata.entry_points()
    selected = eps.select(group=group) if hasattr(eps, "select") else ()
    for ep in selected:
        found.append(
            {
                "name": ep.name,
                "value": ep.value,
                "group": group,
                "engine": "external-entry-point",
                "trusted": False,
            }
        )
    return sorted(found, key=lambda item: str(item["name"]))


def load_external_plugin(name: str, group: str = PARSER_ENTRY_POINT_GROUP) -> Any:
    """Carga un plugin externo registrado por nombre en el grupo indicado."""
    eps = importlib_metadata.entry_points()
    selected = eps.select(group=group, name=name) if hasattr(eps, "select") else ()
    for ep in selected:
        return ep.load()
    raise ValueError(f"Plugin externo no encontrado en '{group}': {name}")


def registry(*, include_external: bool = False) -> list[dict[str, Any]]:
    items = [
        {"name": name, **data, "status": "local-only", "omissions_must_be_declared": True}
        for name, data in sorted(_METADATA.items())
    ]
    if include_external:
        items.extend(discover_external_plugins(PARSER_ENTRY_POINT_GROUP))
    return items


def exporter_registry() -> list[dict[str, Any]]:
    """Lista exportadores externos registrados mediante ``loto.exporters``."""
    return discover_external_plugins(EXPORTER_ENTRY_POINT_GROUP)


def metadata(name: str) -> dict[str, Any]:
    if name not in _METADATA:
        raise ValueError(f"Parser no registrado: {name}")
    return {"name": name, **_METADATA[name], "status": "local-only", "omissions_must_be_declared": True}


def import_local(path: Any, name: str = "auto", max_records: int = MAX_RECORDS) -> dict[str, Any]:
    detected, records, redaction_summary = load_records_with_summary(path, name, max_records)
    return {
        "format": detected,
        "metadata": metadata(detected),
        "records": records,
        "redaction_summary": redaction_summary,
        "network_used": False,
        "executed_input": False,
    }
