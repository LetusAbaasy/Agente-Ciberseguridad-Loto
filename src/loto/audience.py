"""Perfiles de audiencia (--audience) para adaptar reportes Markdown, PDF, DOCX y dashboard HTML."""
from __future__ import annotations

from typing import Any, Literal

from .i18n import normalize_lang, t
from .vex import active_findings, suppressed_findings

Audience = Literal["executive", "soc", "dev", "auditor"]
AUDIENCES: tuple[Audience, ...] = ("executive", "soc", "dev", "auditor")

AUDIENCE_CONFIG: dict[Audience, dict[str, Any]] = {
    "executive": {
        "show_kpis": True,
        "show_sla": True,
        "show_attack_paths": False,
        "show_remediation_detail": False,
        "show_evidence": False,
        "show_vex_audit": False,
        "max_findings_preview": 10,
        "columns": ("severity", "ssvc_decision", "owner", "sla_due"),
    },
    "soc": {
        "show_kpis": True,
        "show_sla": True,
        "show_attack_paths": True,
        "show_remediation_detail": True,
        "show_evidence": True,
        "show_vex_audit": False,
        "max_findings_preview": 100,
        "columns": ("finding_id", "severity", "ssvc_decision", "asset", "owner", "sla_due"),
    },
    "dev": {
        "show_kpis": False,
        "show_sla": True,
        "show_attack_paths": False,
        "show_remediation_detail": True,
        "show_evidence": True,
        "show_vex_audit": False,
        "max_findings_preview": 200,
        "columns": ("finding_id", "severity", "asset", "remediation", "evidence"),
    },
    "auditor": {
        "show_kpis": True,
        "show_sla": True,
        "show_attack_paths": True,
        "show_remediation_detail": False,
        "show_evidence": True,
        "show_vex_audit": True,
        "max_findings_preview": 500,
        "columns": ("finding_id", "severity", "ssvc_decision", "owner", "sla_due", "vex_status", "evidence"),
    },
}


def normalize_audience(audience: str | None) -> Audience:
    """Normaliza el perfil de audiencia solicitado."""
    raw = str(audience or "soc").strip().lower()
    if raw in ("executive", "exec", "dir", "direccion", "dirección"):
        return "executive"
    if raw in ("dev", "developer", "engineering", "ingenieria", "ingeniería"):
        return "dev"
    if raw in ("auditor", "audit", "compliance", "cumplimiento"):
        return "auditor"
    return "soc"


def get_audience_profile(audience: str | None) -> dict[str, Any]:
    """Devuelve la configuración efectiva para el perfil de audiencia."""
    resolved = normalize_audience(audience)
    cfg = dict(AUDIENCE_CONFIG[resolved])
    cfg["name"] = resolved
    return cfg


def filter_findings_for_audience(doc: dict[str, Any], audience: str | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Devuelve `(hallazgos_visibles, hallazgos_suprimidos_vex)` según la audiencia."""
    resolved = normalize_audience(audience)
    active = active_findings(doc)
    suppressed = suppressed_findings(doc)
    if resolved == "executive":
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        ordered = sorted(active, key=lambda f: sev_rank.get(str(f.get("severity") or "info").lower(), 9))
        return ordered[: AUDIENCE_CONFIG["executive"]["max_findings_preview"]], suppressed
    if resolved == "auditor":
        return active + suppressed, suppressed
    return active, suppressed


def render_audience_markdown_header(
    doc: dict[str, Any],
    audience: str | None = "soc",
    lang: str | None = "es",
) -> str:
    """Genera un bloque introductorio Markdown adaptado al perfil de audiencia y lenguaje."""
    resolved = normalize_audience(audience)
    l_code = normalize_lang(lang)
    visible, suppressed = filter_findings_for_audience(doc, resolved)
    active_count = len(active_findings(doc))
    lines = [
        f"# {t('report.title', l_code)}: {doc.get('title') or doc.get('assessment_id') or 'Loto'}",
        "",
        f"- **{t(f'audience.{resolved}', l_code)}** · `{resolved}` · `{l_code}`",
        f"- **{t('report.active_findings', l_code)}**: {active_count}",
        f"- **{t('report.suppressed_vex', l_code)}**: {len(suppressed)}",
        f"- **{t('app.human_review_required', l_code)}**",
        "",
    ]
    if resolved == "executive":
        counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in active_findings(doc):
            sev = str(f.get("severity") or "info").lower()
            if sev in counts:
                counts[sev] += 1
        title = "KPIs Ejecutivos" if l_code == "es" else "Executive KPIs"
        lines.extend([
            f"## {title}",
            f"- Critical: **{counts['critical']}** | High: **{counts['high']}** | Medium: **{counts['medium']}** | Low: **{counts['low']}**",
            "",
        ])
    elif resolved == "soc":
        title = "Enfoque SOC: Triage y Rutas de Ataque" if l_code == "es" else "SOC Focus: Triage & Attack Paths"
        lines.extend([
            f"## {title}",
            f"- {len(visible)} " + ("hallazgos activos priorizados por SSVC/SLA." if l_code == "es" else "active findings prioritized by SSVC/SLA."),
            "",
        ])
    elif resolved == "dev":
        title = "Enfoque Ingeniería: Remediación Técnica" if l_code == "es" else "Engineering Focus: Technical Remediation"
        lines.extend([
            f"## {title}",
            f"- {len(visible)} " + ("ítems accionables con ubicación y guía de corrección." if l_code == "es" else "actionable items with location and fix guidance."),
            "",
        ])
    else:
        title = "Enfoque Auditoría: Evidencia y Trazabilidad VEX" if l_code == "es" else "Audit Focus: Evidence & VEX Traceability"
        lines.extend([
            f"## {title}",
            f"- {len(visible)} " + ("registros totales (incluye supresiones VEX auditables)." if l_code == "es" else "total records (including auditable VEX suppressions)."),
            "",
        ])
    return "\n".join(lines)
