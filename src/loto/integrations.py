"""Plantillas declarativas de integraciones externas, deshabilitadas por defecto."""
from __future__ import annotations
from typing import Any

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


def request(name: str, indicator: str, classification: str, destination: str | None = None, approved: bool = False, retention: str = "not-defined", secure_channel: bool = False) -> dict[str, Any]:
    template = connector(name)
    if not indicator.strip():
        raise ValueError("El indicador no puede estar vacío.")
    if not approved:
        return {"status": "approval-required", "connector": name, "indicator": indicator, "classification": classification, "destination": destination or template["destination"], "data_minimized": True, "retention": retention, "network_used": False, "approval": {"required": True, "provided": False}, "result": "not-executed"}
    if classification not in {"Pública", "Interna"}:
        raise ValueError("Solo se admite un indicador minimizado Público o Interno explícitamente aprobado.")
    if not secure_channel:
        return {"status": "secure-channel-required", "connector": name, "indicator": indicator, "classification": classification, "destination": destination or template["destination"], "data_minimized": True, "retention": retention, "network_used": False, "approval": {"required": True, "provided": True}, "result": "not-executed", "note": "El host no proporcionó un canal seguro; la consulta no se ejecutó."}
    return {"status": "ready-not-executed", "connector": name, "indicator": indicator, "classification": classification, "destination": destination or template["destination"], "data_minimized": True, "retention": retention, "network_used": False, "approval": {"required": True, "provided": True}, "result": "not-executed", "note": "El canal seguro debe ser ejecutado por el host; esta CLI no realiza la consulta."}
