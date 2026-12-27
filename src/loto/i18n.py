"""Diccionario centralizado de internacionalización (es/en) para Loto."""
from __future__ import annotations

from typing import Literal

Lang = Literal["es", "en"]

TRANSLATIONS: dict[str, dict[str, str]] = {
    # General
    "app.offline_only": {
        "es": "Solo offline; sin ejecución externa ni red.",
        "en": "Offline only; no external execution or network.",
    },
    "app.human_review_required": {
        "es": "Requiere revisión humana antes de cualquier decisión operativa.",
        "en": "Requires human review before any operational decision.",
    },
    "app.limitations": {
        "es": "Limitaciones",
        "en": "Limitations",
    },
    # Graph
    "graph.title": {
        "es": "Grafo de rutas de ataque",
        "en": "Attack Path Graph",
    },
    "graph.subtitle": {
        "es": "Visualización offline y auditable de activos, hallazgos, identidades y rutas críticas.",
        "en": "Offline, auditable visualization of assets, findings, identities, and critical paths.",
    },
    "graph.nodes": {
        "es": "Nodos",
        "en": "Nodes",
    },
    "graph.edges": {
        "es": "Aristas",
        "en": "Edges",
    },
    "graph.choke_points": {
        "es": "Puntos de estrangulamiento",
        "en": "Choke points",
    },
    "graph.critical_paths": {
        "es": "Rutas críticas más cortas",
        "en": "Shortest critical paths",
    },
    "graph.critical_paths_empty": {
        "es": "No se detectaron rutas críticas desde nodos expuestos o de bajo privilegio hacia objetivos críticos.",
        "en": "No critical paths detected from exposed or low-privilege nodes to critical targets.",
    },
    "graph.path_cost": {
        "es": "Costo ponderado",
        "en": "Weighted cost",
    },
    "graph.path_risk": {
        "es": "Riesgo estimado",
        "en": "Estimated risk",
    },
    "graph.path_hops": {
        "es": "Saltos",
        "en": "Hops",
    },
    "graph.path_source": {
        "es": "Origen",
        "en": "Source",
    },
    "graph.path_target": {
        "es": "Objetivo",
        "en": "Target",
    },
    "graph.source_label": {
        "es": "Datos ingeridos offline",
        "en": "Offline ingested data",
    },
    # Charts
    "charts.severity_distribution": {
        "es": "Distribución por severidad",
        "en": "Severity distribution",
    },
    "charts.ssvc_distribution": {
        "es": "Decisiones SSVC",
        "en": "SSVC decisions",
    },
    "charts.cvss_vs_epss": {
        "es": "CVSS vs EPSS",
        "en": "CVSS vs EPSS",
    },
    "charts.top_assets": {
        "es": "Activos con más hallazgos",
        "en": "Top affected assets",
    },
    "charts.sla_trend": {
        "es": "Proyección de vencimientos SLA",
        "en": "SLA expiration forecast",
    },
    "charts.empty": {
        "es": "Sin datos suficientes para graficar.",
        "en": "Insufficient data to render chart.",
    },
    "charts.severity.critical": {"es": "Crítica", "en": "Critical"},
    "charts.severity.high": {"es": "Alta", "en": "High"},
    "charts.severity.medium": {"es": "Media", "en": "Medium"},
    "charts.severity.low": {"es": "Baja", "en": "Low"},
    "charts.severity.info": {"es": "Informativa", "en": "Info"},
    # Diff / MTTR / SLA
    "diff.title": {
        "es": "Comparación histórica de assessments",
        "en": "Historical Assessment Diff",
    },
    "diff.added": {
        "es": "Hallazgos nuevos",
        "en": "Added findings",
    },
    "diff.changed": {
        "es": "Hallazgos modificados",
        "en": "Changed findings",
    },
    "diff.removed": {
        "es": "No observados (cierre no demostrado)",
        "en": "Not observed (closure not proven)",
    },
    "diff.unchanged": {
        "es": "Sin cambios",
        "en": "Unchanged",
    },
    "diff.regressions": {
        "es": "Regresiones (hallazgos reabiertos)",
        "en": "Regressions (reopened findings)",
    },
    "diff.mttr": {
        "es": "MTTR (días)",
        "en": "MTTR (days)",
    },
    "diff.sla_projection": {
        "es": "Vencimientos SLA próximos",
        "en": "Upcoming SLA expirations",
    },
    # VEX
    "vex.suppressed_note": {
        "es": "Estado VEX aplicado ({status}): {justification}",
        "en": "VEX status applied ({status}): {justification}",
    },
    # Audience profiles
    "audience.executive": {
        "es": "Ejecutivo",
        "en": "Executive",
    },
    "audience.soc": {
        "es": "SOC / Operaciones",
        "en": "SOC / Operations",
    },
    "audience.dev": {
        "es": "Desarrollo / Ingeniería",
        "en": "Development / Engineering",
    },
    "audience.auditor": {
        "es": "Auditoría / Cumplimiento",
        "en": "Audit / Compliance",
    },
    # Reports
    "report.title": {
        "es": "Reporte de Assessment Loto",
        "en": "Loto Assessment Report",
    },
    "report.findings": {
        "es": "Hallazgos",
        "en": "Findings",
    },
    "report.active_findings": {
        "es": "Hallazgos activos",
        "en": "Active findings",
    },
    "report.suppressed_vex": {
        "es": "Suprimidos / no aplicables (VEX)",
        "en": "Suppressed / not applicable (VEX)",
    },
    "report.owner": {
        "es": "Responsable",
        "en": "Owner",
    },
    "report.severity": {
        "es": "Severidad",
        "en": "Severity",
    },
    "report.sla_due": {
        "es": "Vencimiento SLA",
        "en": "SLA due date",
    },
    "report.evidence": {
        "es": "Evidencia",
        "en": "Evidence",
    },
    "report.remediation": {
        "es": "Remediación",
        "en": "Remediation",
    },
    "report.ssvc_decision": {
        "es": "Decisión SSVC",
        "en": "SSVC decision",
    },
    # Doctor
    "doctor.title": {
        "es": "Diagnóstico local de Loto",
        "en": "Loto Local Diagnostics",
    },
    "doctor.offline_note": {
        "es": "No se ejecutaron herramientas, escaneos ni consultas externas.",
        "en": "No external tools, scans, or network queries were executed.",
    },
    # Tickets
    "tickets.title_prefix": {
        "es": "[Loto]",
        "en": "[Loto]",
    },
    "tickets.human_review_banner": {
        "es": "Plantilla offline sanitizada. Requiere revisión humana antes de importar al gestor de tickets.",
        "en": "Sanitized offline template. Requires human review before importing into the ticketing system.",
    },
}


def normalize_lang(lang: str | None) -> Lang:
    """Normaliza cualquier valor de idioma a 'es' o 'en'."""
    if isinstance(lang, str) and lang.strip().lower().startswith("en"):
        return "en"
    return "es"


def t(key: str, lang: str | None = "es", **kwargs: object) -> str:
    """Obtiene una cadena localizada para `key` en español o inglés."""
    resolved = normalize_lang(lang)
    entry = TRANSLATIONS.get(key)
    if entry is None:
        return key
    template = entry.get(resolved) or entry.get("es") or key
    if kwargs:
        try:
            return template.format(**kwargs)
        except (KeyError, ValueError, IndexError):
            return template
    return template
