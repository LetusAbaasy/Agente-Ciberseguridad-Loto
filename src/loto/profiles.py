"""Perfiles de trabajo y límites visibles para el usuario."""
from __future__ import annotations
from typing import Any

PROFILES: dict[str, dict[str, Any]] = {
    "lab": {
        "label": "Tutor / Aprendizaje",
        "external_queries": "blocked",
        "active_scans": "blocked",
        "mutations": "blocked",
        "deletions": "blocked",
        "description": "Explicaciones paso a paso con datos locales; no crea falsos hallazgos.",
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
