"""Plantillas declarativas de integraciones externas, deshabilitadas por defecto."""
from __future__ import annotations
from typing import Any
from pathlib import Path
from .privacy import request_external

CONNECTORS: dict[str, dict[str, Any]] = {
    "virustotal": {"destination": "api.virustotal.com", "data": "minimized-indicator-only", "classification": "Pública", "approval": "required", "enabled": False},
    "shodan": {"destination": "api.shodan.io", "data": "minimized-indicator-only", "classification": "Pública", "approval": "required", "enabled": False},
    "github-advisories": {"destination": "api.github.com", "data": "package-and-version-only", "classification": "Pública", "approval": "required", "enabled": False},
    "wazuh": {"destination": "configured-private-endpoint", "data": "explicitly-selected-alert-fields", "classification": "Interna", "approval": "required", "enabled": False},
}


def connector(name: str) -> dict[str, Any]:
    if name not in CONNECTORS:
        raise ValueError(f"Conector no soportado: {name}")
    return {"name": name, **CONNECTORS[name], "network_used": False, "host_hook_scope": ["web_fetch when the host executes it"], "not_intercepted": ["shell", "processes", "other MCP", "other tools"], "public_provenance_from_url_syntax": False}


def request(name: str, indicator: str, classification: str, destination: str | None = None, approved: bool = False, retention: str = "not-defined", secure_channel: bool = False, audit_output: str | None = None) -> dict[str, Any]:
    template = connector(name)
    if not indicator.strip():
        raise ValueError("El indicador no puede estar vacío.")
    result = request_external(indicator, destination or template["destination"], f"consulta del conector {name}", classification, approved, secure_channel, retention, Path(audit_output) if audit_output else None)
    result["connector"] = name
    return result
