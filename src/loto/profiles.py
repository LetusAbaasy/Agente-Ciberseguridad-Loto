"""Perfiles de trabajo y límites visibles para el usuario."""
from __future__ import annotations

from typing import Any, Literal

Operation = Literal["external_queries", "active_scans", "mutations", "deletions"]

PROFILES: dict[str, dict[str, Any]] = {
    "lab": {
        "label": "Tutor / Aprendizaje",
        "external_queries": "allowed-within-authorized-lab",
        "active_scans": "allowed-within-authorized-lab",
        "mutations": "allowed-within-authorized-lab",
        "deletions": "allowed-within-authorized-lab",
        "description": "Automatización amplia dentro de un laboratorio aislado, autorizado y reversible; no se extiende a producción ni terceros.",
    },
    "fast-triage": {
        "label": "Revisión Rápida",
        "external_queries": "approval-required",
        "active_scans": "blocked",
        "mutations": "blocked",
        "deletions": "blocked",
        "description": "Lectura local, validación, catálogos locales y correlación offline.",
    },
    "production": {
        "label": "Auditoría Formal",
        "external_queries": "approval-required",
        "active_scans": "approval-required",
        "mutations": "approval-required",
        "deletions": "approval-required",
        "description": "Flujo formal con autorización explícita, trazabilidad y sellado de evidencia.",
    },
}


def policy(name: str) -> dict[str, Any]:
    if name not in PROFILES:
        raise ValueError(f"Perfil no soportado: {name}")
    return {"name": name, **PROFILES[name]}


def evaluate_operation_policy(
    profile: str,
    operation: Operation,
    *,
    approved: bool = False,
    authorized_lab: bool = False,
) -> dict[str, Any]:
    """Evalúa un perfil sin afirmar que una aprobación declarada esté autenticada."""
    if profile not in PROFILES:
        raise ValueError(f"Perfil no soportado: {profile}")
    mode = PROFILES[profile].get(operation)
    if mode == "blocked":
        allowed = False
        reason = "profile-blocked"
    elif mode == "approval-required":
        allowed = approved
        reason = "allowed-by-declared-approval" if approved else "approval-required"
    elif mode == "allowed-within-authorized-lab":
        allowed = authorized_lab
        reason = "allowed-by-signed-lab-approval" if authorized_lab else "signed-lab-approval-required"
    else:
        allowed = False
        reason = "policy-undefined"
    return {
        "allowed": allowed,
        "profile": profile,
        "operation": operation,
        "policy": mode if isinstance(mode, str) else "undefined",
        "reason": reason,
    }
