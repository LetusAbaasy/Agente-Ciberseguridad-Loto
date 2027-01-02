"""Gateway local de decisión para operaciones externas; nunca realiza red."""
from __future__ import annotations

import datetime as _datetime
import ipaddress
import json
import pathlib
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .profiles import evaluate_operation_policy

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
                     case_id: str | None = None, scope: Any, destination: str, now: _datetime.datetime | None = None,
                     signature_public_key: pathlib.Path | None = None, require_signature: bool = False) -> dict[str, Any]:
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
    signature_validation: dict[str, Any] | None = None
    if require_signature or signature_public_key is not None:
        if signature_public_key is None:
            errors.append("missing-signature-verifier")
        else:
            from .signing import verify_approval

            signature_validation = verify_approval(record, signature_public_key)
            if not signature_validation["valid"]:
                errors.append(f"signature-{signature_validation['reason']}")
    result: dict[str, Any] = {"valid": not errors, "errors": errors}
    if signature_validation is not None:
        result["signature"] = signature_validation
    return result


def request_external(indicator: str, destination: str, purpose: str, classification: str = "unknown", approved: bool = False, secure_channel: bool = False, retention: str = "not-defined", audit_path: pathlib.Path | None = None, *, approval: Mapping[str, Any] | None = None, identity: str | None = None, case: str | None = None, case_id: str | None = None, scope: Any = None, allowed_destinations: Sequence[str] | None = None, now: _datetime.datetime | None = None, signature_public_key: pathlib.Path | None = None, require_signature: bool = False, profile: str = "fast-triage") -> dict[str, Any]:
    case = case if case is not None else case_id
    check = classify(indicator, classification)
    canonical_destination = _canonical_destination(destination)
    allowlist = {_canonical_destination(item) for item in (allowed_destinations or set())}
    destination_allowed = not allowed_destinations or canonical_destination in allowlist
    approval_check = validate_approval(
        approval,
        identity=identity,
        case=case,
        scope=scope,
        destination=destination,
        now=now,
        signature_public_key=signature_public_key,
        require_signature=require_signature,
    ) if approval is not None or require_signature or signature_public_key is not None else None
    signature_validation = approval_check.get("signature") if approval_check is not None else None
    signed_lab_approval = isinstance(signature_validation, Mapping) and signature_validation.get("valid") is True
    policy_decision = evaluate_operation_policy(
        profile,
        "external_queries",
        approved=approved or bool(approval_check and approval_check["valid"]),
        authorized_lab=signed_lab_approval,
    )
    reusable_scope = isinstance(approval, Mapping) and isinstance(approval.get("scope"), Mapping) and approval["scope"].get("indicator") == "*"
    data = {"indicator": minimize(indicator), "destination": destination, "purpose": purpose, "classification": check["classification"], "profile": profile, "policy_decision": policy_decision, "data_minimized": True, "retention": retention, "network_used": False, "hook_scope": _HOOK_SCOPE, "not_intercepted": _NOT_INTERCEPTED, "public_provenance_from_url_syntax": False, "approval_reuse": {"enabled": reusable_scope, "bound_to": ["identity", "case", "scope", "destination", "expiry"] if reusable_scope else []}}
    if not destination_allowed:
        data.update({"status": "destination-not-allowlisted", "approval": {"required": True, "provided": bool(approved or approval)}, "result": "not-executed", "reason": "external-destination-not-allowlisted"})
    elif approval_check is not None and not approval_check["valid"]:
        data.update({"status": "approval-required", "approval": {"required": True, "provided": True, "validation": approval_check}, "result": "not-executed", "reason": "approval-binding-invalid"})
    elif check["classification"] == "blocked":
        data.update({"status": "blocked", "approval": {"required": True, "provided": bool(approved or approval)}, "result": "not-executed", "reason": check["reason"]})
    elif not policy_decision["allowed"]:
        status = "blocked" if policy_decision["policy"] == "blocked" else "approval-required"
        data.update({"status": status, "approval": {"required": True, "provided": bool(approved or approval)}, "result": "not-executed", "reason": policy_decision["reason"]})
    elif approval_check is None and (identity is not None or case is not None or scope is not None):
        data.update({"status": "approval-required", "approval": {"required": True, "provided": False}, "result": "not-executed", "reason": "bound-approval-required"})
    elif classification == "unknown" and not (approved or approval_check and approval_check["valid"]):
        data.update({"status": "approval-required", "approval": {"required": True, "provided": approved or bool(approval)}, "result": "not-executed", "reason": check["reason"]})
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


_INTERNAL_SUFFIXES = ("local", "localhost", "internal", "test", "invalid", "example")
_NETWORK_TOOL_NAMES = {
    "web_fetch",
    "functions.web_fetch",
    "fetch",
    "http_request",
    "browser_action",
    "use_mcp_tool",
}
_URL_PARAM_KEYS = ("url", "uri", "endpoint", "target_url")


def _is_global_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _is_external_host(hostname: str, internal_domains: Sequence[str] | None = None) -> bool:
    host = hostname.strip().rstrip(".").strip("[]").lower()
    if not host:
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        return _is_global_ip(ip_obj)
    except ValueError:
        pass
    if len(host) > 253 or "." not in host:
        return False
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    blocked_suffixes = list(_INTERNAL_SUFFIXES) + [
        item.strip().strip(".").lower()
        for item in (internal_domains or ())
        if item and item.strip()
    ]
    return not any(host == suffix or host.endswith("." + suffix) for suffix in blocked_suffixes)


def evaluate_url_indicator(
    url: str,
    *,
    internal_domains: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Evalúa localmente si una URL es segura sintácticamente para revisión humana; nunca usa red."""
    value = url.strip()
    if not value or len(value) > 2048 or "\r" in value or "\n" in value:
        return {"allowed_for_prompt": False, "reason": "invalid_indicator", "indicator": None, "host": None}
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"}:
        return {"allowed_for_prompt": False, "reason": "unsupported_scheme", "indicator": None, "host": None}
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return {"allowed_for_prompt": False, "reason": "url_contains_credentials_query_or_fragment", "indicator": None, "host": None}
    host = (parsed.hostname or "").lower()
    if not _is_external_host(host, internal_domains=internal_domains):
        return {"allowed_for_prompt": False, "reason": "internal_or_invalid_host", "indicator": None, "host": host or None}
    minimized = urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path, "", ""))
    return {
        "allowed_for_prompt": True,
        "reason": "public_provenance_not_verified",
        "indicator": minimized,
        "host": host,
    }


def _extract_tool_name_and_args(event: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    nested = event.get("preToolUse")
    if isinstance(nested, Mapping):
        tool_name = str(nested.get("toolName") or nested.get("tool") or "").strip()
        raw_args = nested.get("parameters", nested.get("toolArgs", nested.get("args", {})))
    else:
        tool_name = str(event.get("toolName") or event.get("tool") or "").strip()
        raw_args = event.get("toolArgs", event.get("parameters", event.get("args", {})))
    if isinstance(raw_args, str):
        try:
            parsed_args = json.loads(raw_args)
            raw_args = parsed_args if isinstance(parsed_args, Mapping) else {}
        except json.JSONDecodeError:
            raw_args = {}
    if not isinstance(raw_args, Mapping):
        raw_args = {}
    return tool_name, raw_args


def _extract_urls(args: Mapping[str, Any]) -> list[str]:
    urls: list[str] = []
    for key in _URL_PARAM_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            urls.append(val)
    nested_args = args.get("arguments")
    if isinstance(nested_args, Mapping):
        urls.extend(_extract_urls(nested_args))
    elif isinstance(nested_args, str):
        try:
            parsed = json.loads(nested_args)
            if isinstance(parsed, Mapping):
                urls.extend(_extract_urls(parsed))
        except json.JSONDecodeError:
            pass
    return urls


def evaluate_pre_tool_use(
    event: Mapping[str, Any],
    *,
    internal_domains: Sequence[str] | None = None,
    host: str = "cline",
) -> dict[str, Any]:
    """Evalúa un evento PreToolUse para Cline o Copilot y bloquea URLs internas o sensibles."""
    if host not in {"cline", "copilot"}:
        raise ValueError(f"Host no soportado: {host}")
    tool_name, args = _extract_tool_name_and_args(event)
    urls = _extract_urls(args)
    is_network_tool = tool_name in _NETWORK_TOOL_NAMES

    if not urls and not is_network_tool:
        if host == "cline":
            return {"cancel": False, "contextModification": "", "errorMessage": ""}
        return {}

    if is_network_tool and not urls:
        reason = "Privacidad Loto: la herramienta de red no proporcionó una URL verificable."
        if host == "cline":
            return {"cancel": True, "contextModification": "", "errorMessage": reason}
        return {"permissionDecision": "deny", "permissionDecisionReason": reason}

    contexts: list[str] = []
    for candidate in urls:
        verdict = evaluate_url_indicator(candidate, internal_domains=internal_domains)
        if not verdict["allowed_for_prompt"]:
            reason = (
                "Privacidad Loto: URL interna, inválida o con datos sensibles; "
                f"no se envió ({verdict['reason']}). Revisa localmente el destino "
                "y usa una consulta pública minimizada."
            )
            if host == "cline":
                return {"cancel": True, "contextModification": "", "errorMessage": reason}
            return {"permissionDecision": "deny", "permissionDecisionReason": reason}
        contexts.append(
            "Privacidad Loto: consulta externa pendiente de aprobación. "
            f"Indicador minimizado: {verdict['indicator']}. "
            f"Destino: {verdict['host']}. "
            "Clasificación declarada: Pública no verificada. "
            "Datos enviados: solo el indicador; sin procedencia pública demostrada por la sintaxis. "
            "El hook solo examina URLs cuando el host lo ejecuta; no intercepta shell, procesos ni herramientas sin URL."
        )

    combined = " | ".join(contexts)
    if host == "cline":
        return {"cancel": False, "contextModification": combined, "errorMessage": ""}
    return {
        "permissionDecision": "ask",
        "permissionDecisionReason": combined,
        "additionalContext": combined,
    }


def session_start_warning() -> dict[str, Any]:
    """Devuelve la advertencia de cobertura para el evento sessionStart."""
    message = (
        "Privacidad Loto: el hook solo examina URLs de herramientas compatibles cuando el host lo ejecuta. "
        "No intercepta procesos, shell, otros MCP ni herramientas diferentes. "
        "Antes de cada consulta externa clasifica y minimiza datos, muestra indicador y destino, "
        "y solicita aprobación aplicable. La sintaxis no demuestra procedencia pública."
    )
    return {"additionalContext": message, "contextModification": message}
