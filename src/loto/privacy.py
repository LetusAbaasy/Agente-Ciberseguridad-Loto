"""Gateway local de decisión para operaciones externas; nunca realiza red."""
from __future__ import annotations

import datetime as _datetime
import ipaddress
import json
import pathlib
from collections.abc import Mapping, Sequence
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


def _canonical_destination(destination: str) -> str:
    value = destination.strip()
    parsed = urlsplit(value if "://" in value else "//" + value)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port is not None and port not in {80, 443}:
        return f"{host}:{port}"
    return host


def _canonical_scope(scope: Any) -> str:
    return json.dumps(scope, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _scope_matches(approved_scope: Any, requested_scope: Any) -> bool:
    """Match a reusable approval without allowing it to escape its declared bounds."""
    if isinstance(approved_scope, Mapping) and isinstance(requested_scope, Mapping):
        if set(approved_scope) != set(requested_scope):
            return False
        return all(
            (key == "indicator" and approved_scope[key] == "*")
            or _canonical_scope(approved_scope[key]) == _canonical_scope(requested_scope[key])
            for key in approved_scope
        )
    return _canonical_scope(approved_scope) == _canonical_scope(requested_scope)


def validate_approval(approval: Mapping[str, Any] | None, *, identity: str | None, case: str | None = None,
                     case_id: str | None = None, scope: Any, destination: str, now: _datetime.datetime | None = None) -> dict[str, Any]:
    """Validate a current approval bound to the operation being requested."""
    case = case if case is not None else case_id
    errors: list[str] = []
    record = dict(approval or {})
    record.setdefault("identity", record.get("approved_by"))
    record.setdefault("case", record.get("case_id"))
    for field, expected in (("identity", identity), ("case", case), ("scope", scope), ("destination", destination)):
        actual = record.get(field)
        if expected is None or actual is None:
            errors.append(f"missing-{field}")
        elif field == "scope":
            if not _scope_matches(actual, expected):
                errors.append("scope-mismatch")
        elif field == "destination":
            if _canonical_destination(str(actual)) != _canonical_destination(destination):
                errors.append("destination-mismatch")
        elif str(actual).strip() != str(expected).strip():
            errors.append(f"{field}-mismatch")
    expiry = record.get("expires_at", record.get("expiry", record.get("expires")))
    if not expiry:
        errors.append("missing-expiry")
    else:
        try:
            expires_at = _datetime.datetime.fromisoformat(str(expiry).replace("Z", "+00:00"))
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=_datetime.timezone.utc)
            current = now or _datetime.datetime.now(_datetime.timezone.utc)
            if current.tzinfo is None:
                current = current.replace(tzinfo=_datetime.timezone.utc)
            if expires_at <= current:
                errors.append("expired")
        except ValueError:
            errors.append("invalid-expiry")
    return {"valid": not errors, "errors": errors}


def request_external(indicator: str, destination: str, purpose: str, classification: str = "unknown", approved: bool = False, secure_channel: bool = False, retention: str = "not-defined", audit_path: pathlib.Path | None = None, *, approval: Mapping[str, Any] | None = None, identity: str | None = None, case: str | None = None, case_id: str | None = None, scope: Any = None, allowed_destinations: Sequence[str] | None = None, now: _datetime.datetime | None = None) -> dict[str, Any]:
    case = case if case is not None else case_id
    check = classify(indicator, classification)
    canonical_destination = _canonical_destination(destination)
    allowlist = {_canonical_destination(item) for item in (allowed_destinations or set())}
    destination_allowed = not allowed_destinations or canonical_destination in allowlist
    approval_check = validate_approval(approval, identity=identity, case=case, scope=scope, destination=destination, now=now) if approval is not None else None
    reusable_scope = isinstance(approval, Mapping) and isinstance(approval.get("scope"), Mapping) and approval["scope"].get("indicator") == "*"
    data = {"indicator": minimize(indicator), "destination": destination, "purpose": purpose, "classification": check["classification"], "data_minimized": True, "retention": retention, "network_used": False, "hook_scope": _HOOK_SCOPE, "not_intercepted": _NOT_INTERCEPTED, "public_provenance_from_url_syntax": False, "approval_reuse": {"enabled": reusable_scope, "bound_to": ["identity", "case", "scope", "destination", "expiry"] if reusable_scope else []}}
    if not destination_allowed:
        data.update({"status": "destination-not-allowlisted", "approval": {"required": True, "provided": bool(approved or approval)}, "result": "not-executed", "reason": "external-destination-not-allowlisted"})
    elif approval_check is not None and not approval_check["valid"]:
        data.update({"status": "approval-required", "approval": {"required": True, "provided": True, "validation": approval_check}, "result": "not-executed", "reason": "approval-binding-invalid"})
    elif approval_check is None and (identity is not None or case is not None or scope is not None):
        data.update({"status": "approval-required", "approval": {"required": True, "provided": False}, "result": "not-executed", "reason": "bound-approval-required"})
    elif check["classification"] == "blocked" or (classification == "unknown" and not (approved or approval_check and approval_check["valid"])):
        status = "blocked" if check["classification"] == "blocked" else "approval-required"
        data.update({"status": status, "approval": {"required": True, "provided": approved or bool(approval)}, "result": "not-executed", "reason": check["reason"]})
    elif not (approved or approval_check and approval_check["valid"]):
        data.update({"status": "approval-required", "approval": {"required": True, "provided": False}, "result": "not-executed"})
    elif not secure_channel:
        data.update({"status": "secure-channel-required", "approval": {"required": True, "provided": True}, "result": "not-executed"})
    else:
        data.update({"status": "ready-not-executed", "approval": {"required": True, "provided": True}, "result": "not-executed", "note": "La ejecución corresponde al host autorizado; este gateway no realiza la consulta."})
    if audit_path:
        from .observability import append_event
        append_event(audit_path, "external.request", **data)
    return data
