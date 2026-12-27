"""Redacción offline de secretos, tokens, correos e IPs internas antes de compartir o enviar a un LLM."""
from __future__ import annotations

import copy
import re
from typing import Any

_PRIVATE_IPV4_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GH_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_KV_SECRET_RE = re.compile(r"(?i)\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?)([^'\"\s,;]{4,})")
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL)


def sanitize_text(
    text: str,
    *,
    redact_emails: bool = True,
    redact_private_ips: bool = True,
    redact_secrets: bool = True,
) -> tuple[str, dict[str, int]]:
    """Enmascara patrones sensibles en una cadena y devuelve (texto_sanitizado, conteos)."""
    counts: dict[str, int] = {
        "secrets": 0,
        "emails": 0,
        "private_ips": 0,
    }
    out = str(text)

    if redact_secrets:
        for pat, repl in (
            (_PEM_RE, "[REDACTED-PRIVATE-KEY]"),
            (_AWS_KEY_RE, "[REDACTED-AWS-KEY]"),
            (_GH_TOKEN_RE, "[REDACTED-GH-TOKEN]"),
            (_JWT_RE, "[REDACTED-JWT]"),
            (_BEARER_RE, r"\1[REDACTED-TOKEN]"),
            (_KV_SECRET_RE, r"\1[REDACTED]"),
        ):
            out, n = pat.subn(repl, out)
            counts["secrets"] += n

    if redact_emails:
        out, n = _EMAIL_RE.subn("[REDACTED-EMAIL]", out)
        counts["emails"] += n

    if redact_private_ips:
        out, n = _PRIVATE_IPV4_RE.subn("[REDACTED-PRIVATE-IP]", out)
        counts["private_ips"] += n

    return out, counts


def sanitize_assessment(
    doc: dict[str, Any],
    *,
    redact_emails: bool = True,
    redact_private_ips: bool = True,
    redact_secrets: bool = True,
) -> tuple[dict[str, Any], dict[str, int]]:
    """Sanitiza en memoria un diccionario assessment sin mutar el original."""
    totals: dict[str, int] = {"secrets": 0, "emails": 0, "private_ips": 0}

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            clean, c = sanitize_text(
                obj,
                redact_emails=redact_emails,
                redact_private_ips=redact_private_ips,
                redact_secrets=redact_secrets,
            )
            for k, v in c.items():
                totals[k] += v
            return clean
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        if isinstance(obj, dict):
            return {k: _walk(v) for k, v in obj.items()}
        return obj

    cloned = copy.deepcopy(doc)
    sanitized = _walk(cloned)
    return sanitized, totals
