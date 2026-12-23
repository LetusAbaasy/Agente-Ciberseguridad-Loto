"""Gateway local de decisión para operaciones externas; nunca realiza red."""
from __future__ import annotations

import ipaddress
import pathlib
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

PUBLIC = "Pública"
INTERNAL = "Interna"
BLOCKED = {"Confidencial", "Restringida"}
_HOOK_SCOPE = ["web_fetch when the host executes it"]
_NOT_INTERCEPTED = ["shell", "processes", "other MCP", "other tools"]


def classify(indicator: str, declared: str = "unknown", internal_domains: set[str] | None = None) -> dict[str, Any]:
    value = indicator.strip()
    if not value:
        return {"classification": "unknown", "shareable": False, "reason": "empty-indicator"}
    internal_domains = {item.lower().lstrip(".") for item in (internal_domains or set())}
    host = ""
    if "://" in value:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return {"classification": "blocked", "shareable": False, "reason": "url-contains-credentials-query-or-fragment"}
    else:
        try:
            host = ipaddress.ip_address(value).compressed
        except ValueError:
            host = value.lower().rstrip(".")
    if host in internal_domains or any(host.endswith("." + domain) for domain in internal_domains):
        return {"classification": INTERNAL, "shareable": False, "reason": "internal-domain"}
    if declared not in {"unknown", PUBLIC, INTERNAL, "Confidencial", "Restringida"}:
        declared = "unknown"
    if declared in BLOCKED:
        return {"classification": "blocked", "shareable": False, "reason": "restricted-classification"}
    return {"classification": declared, "shareable": declared == PUBLIC, "reason": "public-provenance-must-be-established-separately", "host": host}


def minimize(indicator: str) -> str:
    value = indicator.strip()
    if "://" not in value:
        return value
    parsed = urlsplit(value)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def request_external(indicator: str, destination: str, purpose: str, classification: str = "unknown", approved: bool = False, secure_channel: bool = False, retention: str = "not-defined", audit_path: pathlib.Path | None = None) -> dict[str, Any]:
    check = classify(indicator, classification)
    data = {"indicator": minimize(indicator), "destination": destination, "purpose": purpose, "classification": check["classification"], "data_minimized": True, "retention": retention, "network_used": False, "hook_scope": _HOOK_SCOPE, "not_intercepted": _NOT_INTERCEPTED, "public_provenance_from_url_syntax": False}
    if check["classification"] == "blocked" or (classification == "unknown" and not approved):
        status = "blocked" if check["classification"] == "blocked" else "approval-required"
        data.update({"status": status, "approval": {"required": True, "provided": approved}, "result": "not-executed", "reason": check["reason"]})
    elif not approved:
        data.update({"status": "approval-required", "approval": {"required": True, "provided": False}, "result": "not-executed"})
    elif not secure_channel:
        data.update({"status": "secure-channel-required", "approval": {"required": True, "provided": True}, "result": "not-executed"})
    else:
        data.update({"status": "ready-not-executed", "approval": {"required": True, "provided": True}, "result": "not-executed", "note": "La ejecución corresponde al host autorizado; este gateway no realiza la consulta."})
    if audit_path:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with audit_path.open("a", encoding="utf-8", newline="\n") as stream:
            import json
            stream.write(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n")
    return data
