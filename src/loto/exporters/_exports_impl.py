"""Exportaciones offline reproducibles sin recursos remotos."""
from __future__ import annotations

import html
import http.server
import json
import pathlib
import re
import textwrap
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from typing import Any

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "not_determined")
SEVERITY_COLORS_HEX = {
    "critical": "#B42318",
    "high": "#D92D20",
    "medium": "#DC6803",
    "low": "#1570EF",
    "info": "#475467",
    "not_determined": "#667085",
}
SEVERITY_COLORS_RGB = {
    "critical": (0.706, 0.137, 0.094),
    "high": (0.851, 0.176, 0.125),
    "medium": (0.863, 0.408, 0.012),
    "low": (0.082, 0.439, 0.937),
    "info": (0.278, 0.329, 0.404),
    "not_determined": (0.400, 0.439, 0.522),
}
TRIAGE_DECISIONS = (
    "pending",
    "confirmed",
    "false_positive",
    "accepted_risk",
    "remediated",
    "needs_info",
)

_UNICODE_FALLBACKS = str.maketrans({
    "\u2192": "->",
    "\u2190": "<-",
    "\u2194": "<->",
    "\u2265": ">=",
    "\u2264": "<=",
    "\u2260": "!=",
    "\u00d7": "x",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "--",
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2026": "...",
    "\u2022": "*",
    "\u25aa": "*",
    "\u25cf": "*",
    "\u2713": "[ok]",
    "\u2714": "[ok]",
    "\u2715": "[x]",
    "\u2717": "[x]",
    "\u00a0": " ",
})

_I18N: dict[str, dict[str, str]] = {
    "es": {
        "title": "Evaluación de seguridad Loto",
        "dashboard_title": "Panel dual de Loto",
        "dashboard_heading": "Panel de evaluación Loto",
        "offline_notice": "Informe offline. Se requiere revisión humana.",
        "classification": "Clasificación",
        "profile": "Perfil",
        "assessment_id": "ID de evaluación",
        "schema_version": "Versión de esquema",
        "created_at": "Fecha de creación",
        "objective": "Objetivo",
        "findings": "Hallazgos",
        "finding": "Hallazgo",
        "summary": "Resumen ejecutivo por severidad",
        "metadata": "Metadatos de clasificación",
        "severity": "Severidad",
        "status": "Estado",
        "confidence": "Confianza",
        "kev": "KEV",
        "evidence": "Referencias de evidencia",
        "recommendations": "Recomendaciones",
        "what_to_do": "Qué hacer",
        "review_required": "Se requiere revisión humana",
        "not_determined": "no determinada",
        "not_determined_m": "no determinado",
        "unverified": "sin verificar",
        "untitled": "Sin título",
        "unidentified": "sin-id",
        "count": "Cantidad",
        "percentage": "Porcentaje",
        "total": "Total",
        "details": "Detalle técnico de hallazgos",
        "limitations": "Limitaciones",
        "pending_decisions": "Decisiones pendientes de revisión humana",
        "graph_section": "Diagrama de relaciones (Attack Path Graph)",
        "case_artifacts": "Artefactos del caso",
        "artifacts_tab": "Artefactos",
        "artifacts_empty": "No hay artefactos enlazables.",
        "artifacts_search": "Filtrar artefactos por nombre, ruta o formato...",
        "artifacts_open": "Abrir",
        "artifacts_preview": "Vista previa",
        "artifacts_close": "Cerrar",
        "skip_to_main": "Saltar al contenido principal",
        "art_cat_report": "Informes",
        "art_cat_graph": "Grafos de ataque",
        "art_cat_chart": "Gráficos",
        "art_cat_data": "Datos y exportaciones",
        "art_cat_rules": "Reglas de detección",
        "art_cat_other": "Otros",
        "graph_source": "Fuente del grafo:",
        "page": "Página",
        "of": "de",
        "simple_view": "Vista simple",
        "technical_view": "Vista técnica",
        "diff_view": "Comparación (Diff)",
        "graph_view": "Grafo",
        "search_placeholder": "Buscar por ID, título, CVE, activo o evidencia...",
        "filter_severity": "Severidad",
        "filter_status": "Estado",
        "filter_kev": "KEV",
        "filter_confidence": "Confianza",
        "all": "Todos",
        "clear_filters": "Limpiar filtros",
        "showing": "Mostrando",
        "no_findings": "No hay hallazgos que coincidan con los filtros actuales.",
        "chart_severity": "Distribución por severidad",
        "chart_status": "Distribución por estado",
        "chart_kev": "Estado KEV",
        "kev_listed": "En KEV",
        "kev_not_listed": "No listado",
        "kev_na": "No aplica",
        "diff_heading": "Comparación entre assessments",
        "diff_load_label": "Cargar assessment base (.json) para comparar localmente:",
        "diff_baseline_loaded": "Base cargada",
        "diff_no_baseline": "Carga un archivo JSON base (o usa --diff) para ver cambios entre dos assessments.",
        "diff_added": "Agregados",
        "diff_removed": "Eliminados",
        "diff_changed": "Modificados",
        "diff_unchanged": "Sin cambios",
        "diff_changes": "Cambios detectados",
        "triage": "Triage local",
        "triage_decision": "Decisión",
        "triage_owner": "Responsable",
        "triage_notes": "Notas",
        "triage_save": "Guardar",
        "triage_saved": "Guardado localmente",
        "triage_export": "Exportar triage JSON",
        "triage_pending": "Pendiente",
        "triage_confirmed": "Confirmado",
        "triage_false_positive": "Falso positivo",
        "triage_accepted_risk": "Riesgo aceptado",
        "triage_remediated": "Remediado",
        "triage_needs_info": "Requiere info",
        "serve_active": "Modo local activo (127.0.0.1)",
        "browser_storage": "Almacenamiento local del navegador (offline)",
        "description": "Descripción",
        "asset": "Activo",
        "owner": "Responsable",
        "sla": "SLA",
        "frameworks": "Marcos de cumplimiento",
        "filter_asset": "Activo",
        "filter_owner": "Responsable",
        "filter_sla": "SLA",
        "filter_framework": "Marco",
        "sla_overdue": "Vencido",
        "sla_due_soon": "Próximo (≤7 días)",
        "sla_on_track": "Vigente",
        "sla_none": "Sin SLA",
        "export_filtered_json": "Exportar filtrado (JSON)",
        "export_filtered_csv": "Exportar filtrado (CSV)",
        "history_heading": "Historial entre múltiples snapshots (t0 → t1 → t2)",
        "history_load_label": "Añadir snapshots (.json, selección múltiple) offline:",
        "history_clear": "Limpiar snapshots extra",
        "history_trend_title": "Tendencia por snapshot",
        "history_transitions": "Transiciones entre snapshots",
        "history_lifecycle": "Ciclo de vida de hallazgos",
        "history_persistent": "Persistentes",
        "history_new": "Nuevos",
        "history_resolved": "Ausentes / Remediados",
        "history_reopened": "Reabiertos",
        "history_snapshot": "Snapshot",
        "history_crit_high": "Críticos/Altos",
        "history_kev_count": "KEV",
        "history_overdue_count": "SLA vencidos",
        "history_no_extra": "Agrega uno o más archivos JSON históricos (o usa --snapshot) para visualizar la evolución t0 → t1 → t2.",
        "theme_toggle": "Tema oscuro",
        "theme_light": "Tema claro",
        "download_svg": "↓ SVG",
        "chart_sla_donut": "Estado SLA",
        "chart_funnel": "Embudo de triage",
        "chart_scatter": "Dispersión CVSS vs EPSS",
        "chart_heatmap": "Mapa de calor Activo × Severidad",
        "chart_owner_stack": "Backlog por responsable",
        "chart_cwe_pareto": "Pareto de CWE",
        "funnel_detected": "Detectados",
        "funnel_confirmed": "Confirmados",
        "funnel_assigned": "Asignados",
        "funnel_remediated": "Remediados",
        "no_cvss_epss": "Sin datos CVSS/EPSS suficientes.",
        "no_cwe_data": "Sin identificadores CWE.",
        "no_owner_data": "Sin responsables asignados.",
        "no_asset_data": "Sin activos registrados.",
        "sev_critical": "Crítica",
        "sev_high": "Alta",
        "sev_medium": "Media",
        "sev_low": "Baja",
        "sev_info": "Informativa",
        "sev_not_determined": "No determinada",
    },
    "en": {
        "title": "Loto Security Assessment",
        "dashboard_title": "Loto dual dashboard",
        "dashboard_heading": "Loto assessment dashboard",
        "offline_notice": "Offline report. Human review required.",
        "classification": "Classification",
        "profile": "Profile",
        "assessment_id": "Assessment ID",
        "schema_version": "Schema version",
        "created_at": "Created at",
        "objective": "Objective",
        "findings": "Findings",
        "finding": "Finding",
        "summary": "Executive summary by severity",
        "metadata": "Classification metadata",
        "severity": "Severity",
        "status": "Status",
        "confidence": "Confidence",
        "kev": "KEV",
        "evidence": "Evidence references",
        "recommendations": "Recommendations",
        "what_to_do": "What to do",
        "review_required": "Human review required",
        "not_determined": "not determined",
        "not_determined_m": "not determined",
        "unverified": "unverified",
        "untitled": "Untitled",
        "unidentified": "unidentified",
        "count": "Count",
        "percentage": "Percentage",
        "total": "Total",
        "details": "Technical finding details",
        "limitations": "Limitations",
        "pending_decisions": "Pending human review decisions",
        "graph_section": "Relationship diagram (Attack Path Graph)",
        "case_artifacts": "Case artifacts",
        "artifacts_tab": "Artifacts",
        "artifacts_empty": "No linkable artifacts found.",
        "artifacts_search": "Filter artifacts by name, path, or format...",
        "artifacts_open": "Open",
        "artifacts_preview": "Preview",
        "artifacts_close": "Close",
        "skip_to_main": "Skip to main content",
        "art_cat_report": "Reports",
        "art_cat_graph": "Attack Graphs",
        "art_cat_chart": "Charts",
        "art_cat_data": "Data & Exports",
        "art_cat_rules": "Detection Rules",
        "art_cat_other": "Other",
        "graph_source": "Graph source:",
        "page": "Page",
        "of": "of",
        "simple_view": "Simple view",
        "technical_view": "Technical view",
        "diff_view": "Diff comparison",
        "graph_view": "Graph",
        "search_placeholder": "Search by ID, title, CVE, asset, or evidence...",
        "filter_severity": "Severity",
        "filter_status": "Status",
        "filter_kev": "KEV",
        "filter_confidence": "Confidence",
        "all": "All",
        "clear_filters": "Clear filters",
        "showing": "Showing",
        "no_findings": "No findings match the current filters.",
        "chart_severity": "Distribution by severity",
        "chart_status": "Distribution by status",
        "chart_kev": "KEV status",
        "kev_listed": "In KEV",
        "kev_not_listed": "Not listed",
        "kev_na": "Not applicable",
        "diff_heading": "Comparison between assessments",
        "diff_load_label": "Load baseline assessment (.json) to compare locally:",
        "diff_baseline_loaded": "Baseline loaded",
        "diff_no_baseline": "Load a baseline JSON file (or pass --diff) to compare two assessments.",
        "diff_added": "Added",
        "diff_removed": "Removed",
        "diff_changed": "Changed",
        "diff_unchanged": "Unchanged",
        "diff_changes": "Detected changes",
        "triage": "Local triage",
        "triage_decision": "Decision",
        "triage_owner": "Owner",
        "triage_notes": "Notes",
        "triage_save": "Save",
        "triage_saved": "Saved locally",
        "triage_export": "Export triage JSON",
        "triage_pending": "Pending",
        "triage_confirmed": "Confirmed",
        "triage_false_positive": "False positive",
        "triage_accepted_risk": "Accepted risk",
        "triage_remediated": "Remediated",
        "triage_needs_info": "Needs info",
        "serve_active": "Local mode active (127.0.0.1)",
        "browser_storage": "Local browser storage (offline)",
        "description": "Description",
        "asset": "Asset",
        "owner": "Owner",
        "sla": "SLA",
        "frameworks": "Compliance frameworks",
        "filter_asset": "Asset",
        "filter_owner": "Owner",
        "filter_sla": "SLA",
        "filter_framework": "Framework",
        "sla_overdue": "Overdue",
        "sla_due_soon": "Due soon (≤7d)",
        "sla_on_track": "On track",
        "sla_none": "No SLA",
        "export_filtered_json": "Export filtered (JSON)",
        "export_filtered_csv": "Export filtered (CSV)",
        "history_heading": "Multi-snapshot history (t0 → t1 → t2)",
        "history_load_label": "Add snapshots (.json, multi-select) offline:",
        "history_clear": "Clear extra snapshots",
        "history_trend_title": "Trend by snapshot",
        "history_transitions": "Snapshot transitions",
        "history_lifecycle": "Finding lifecycle",
        "history_persistent": "Persistent",
        "history_new": "New",
        "history_resolved": "Absent / Remediated",
        "history_reopened": "Reopened",
        "history_snapshot": "Snapshot",
        "history_crit_high": "Critical/High",
        "history_kev_count": "KEV",
        "history_overdue_count": "Overdue SLA",
        "history_no_extra": "Add one or more historical JSON files (or pass --snapshot) to visualize the t0 → t1 → t2 progression.",
        "theme_toggle": "Dark theme",
        "theme_light": "Light theme",
        "download_svg": "↓ SVG",
        "chart_sla_donut": "SLA status",
        "chart_funnel": "Triage funnel",
        "chart_scatter": "CVSS vs EPSS scatter",
        "chart_heatmap": "Asset × Severity heatmap",
        "chart_owner_stack": "Backlog by owner",
        "chart_cwe_pareto": "CWE Pareto",
        "funnel_detected": "Detected",
        "funnel_confirmed": "Confirmed",
        "funnel_assigned": "Assigned",
        "funnel_remediated": "Remediated",
        "no_cvss_epss": "Insufficient CVSS/EPSS data.",
        "no_cwe_data": "No CWE identifiers.",
        "no_owner_data": "No owners assigned.",
        "no_asset_data": "No assets recorded.",
        "sev_critical": "Critical",
        "sev_high": "High",
        "sev_medium": "Medium",
        "sev_low": "Low",
        "sev_info": "Info",
        "sev_not_determined": "Not determined",
    },
}


def _labels(lang: str) -> dict[str, str]:
    return _I18N["es" if lang == "es" else "en"]


def _normalize_severity(raw: Any) -> str:
    value = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    mapping = {
        "critical": "critical",
        "critica": "critical",
        "crítica": "critical",
        "high": "high",
        "alta": "high",
        "error": "high",
        "medium": "medium",
        "media": "medium",
        "warning": "medium",
        "warn": "medium",
        "low": "low",
        "baja": "low",
        "info": "info",
        "informational": "info",
        "informativa": "info",
        "note": "info",
    }
    return mapping.get(value, "not_determined")


def _extract_kev_status(finding: dict[str, Any]) -> str:
    candidates: list[Any] = [finding.get("kev_status")]
    risk_adj = finding.get("risk_adjustment")
    if isinstance(risk_adj, dict):
        candidates.append(risk_adj.get("kev_status"))
    source_rec = finding.get("source_record")
    if isinstance(source_rec, dict):
        candidates.append(source_rec.get("kev_status"))
    for item in candidates:
        if item is not None and str(item).strip() != "":
            text = str(item).strip().lower()
            if text in {"listed", "yes", "true", "in_kev", "kev"}:
                return "listed"
            if text in {"not_listed", "no", "false"}:
                return "not_listed"
            if text in {"not_applicable", "na", "n/a", "none"}:
                return "not_applicable"
            return text
    return "not_applicable"


def _extract_recommendations(finding: dict[str, Any], default: str) -> list[str]:
    recs = finding.get("recommendations")
    if isinstance(recs, list) and recs:
        return [str(x) for x in recs if str(x).strip()]
    if isinstance(recs, str) and recs.strip():
        return [recs.strip()]
    remediation = finding.get("remediation")
    if isinstance(remediation, dict):
        definitive = remediation.get("definitive_recommendation")
        if definitive:
            return [str(definitive)]
    return [default]


def _extract_evidence(finding: dict[str, Any]) -> list[str]:
    refs = finding.get("source_refs")
    if isinstance(refs, list) and refs:
        return [str(x) for x in refs]
    if isinstance(refs, str) and refs.strip():
        return [refs.strip()]
    return []


def _extract_asset(finding: dict[str, Any]) -> str:
    asset = finding.get("asset")
    if isinstance(asset, str) and asset.strip():
        return asset.strip()
    refs = finding.get("asset_refs")
    if isinstance(refs, list) and refs:
        return ", ".join(str(r.get("asset_id") if isinstance(r, dict) else r) for r in refs)
    likelihood = finding.get("likelihood_scope")
    if isinstance(likelihood, dict) and likelihood.get("affected_asset_refs"):
        return ", ".join(map(str, likelihood["affected_asset_refs"]))
    return ""


def _extract_owner(finding: dict[str, Any]) -> str:
    for container in (finding, finding.get("governance"), finding.get("remediation"), finding.get("ownership")):
        if isinstance(container, dict):
            for key in ("owner", "remediation_owner", "assigned_to", "responsible"):
                val = container.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return ""


def _extract_sla_due_date(finding: dict[str, Any]) -> str:
    for container in (finding, finding.get("governance"), finding.get("remediation"), finding.get("ssvc")):
        if isinstance(container, dict):
            for key in ("sla_due_date", "due_date", "sla_deadline", "remediation_due_date"):
                val = container.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()[:10]
    return ""


def _compute_sla_state(due_date: str, status: str) -> str:
    closed = {"remediated", "closed", "mitigated", "false_positive", "accepted_risk", "resolved"}
    if not due_date:
        return "no_sla"
    if status.strip().lower() in closed:
        return "on_track"
    try:
        parsed = datetime.strptime(due_date[:10], "%Y-%m-%d").date()
    except ValueError:
        return "no_sla"
    today = datetime.now(timezone.utc).date()
    delta = (parsed - today).days
    if delta < 0:
        return "overdue"
    if delta <= 7:
        return "due_soon"
    return "on_track"


def _extract_compliance_frameworks(finding: dict[str, Any]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(item: Any) -> None:
        if isinstance(item, str):
            val = item.strip()
            if val and val.lower() not in seen:
                seen.add(val.lower())
                found.append(val)
        elif isinstance(item, dict):
            for key in ("framework", "standard", "name", "id"):
                v = item.get(key)
                if isinstance(v, str) and v.strip():
                    _add(v)
                    break

    for key in ("compliance_frameworks", "frameworks", "compliance"):
        raw = finding.get(key)
        if isinstance(raw, list):
            for entry in raw:
                _add(entry)
        elif isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(v, (list, str, dict, bool)) and v:
                    _add(k)
        elif isinstance(raw, str):
            for part in re.split(r"[,;]", raw):
                _add(part)
    gov = finding.get("governance")
    if isinstance(gov, dict):
        g_comp = gov.get("compliance") or gov.get("frameworks")
        if isinstance(g_comp, list):
            for entry in g_comp:
                _add(entry)
        elif isinstance(g_comp, dict):
            for k, v in g_comp.items():
                if v:
                    _add(k)
    return found


def _severity_counts(doc: dict[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in doc.get("findings", []):
        if isinstance(finding, dict):
            sev = _normalize_severity(finding.get("severity"))
            counts[sev] = counts.get(sev, 0) + 1
    return counts


def _report_text(value: Any, fallback: str = "No proporcionado") -> str:
    if value is None or value == "":
        return fallback
    if isinstance(value, bool):
        return "Sí" if value else "No"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value).replace("\r\n", " ").replace("\n", " ").strip()


def _append_report_details(lines: list[str], value: Any, level: int = 3) -> None:
    if value is None or value == "":
        lines.append("Sin elementos registrados.")
        lines.append("")
        return
    if isinstance(value, dict):
        for name, item in value.items():
            title = str(name).replace("_", " ").capitalize()
            if isinstance(item, (dict, list)):
                lines.extend([f"{'#' * min(level, 6)} {title}", ""])
                _append_report_details(lines, item, level + 1)
            else:
                lines.append(f"- **{title}:** {_report_text(item)}")
        lines.append("")
        return
    if isinstance(value, list):
        if not value:
            lines.append("Sin elementos registrados.")
        for index, item in enumerate(value, 1):
            if isinstance(item, (dict, list)):
                lines.extend([f"{'#' * min(level, 6)} Elemento {index}", ""])
                _append_report_details(lines, item, level + 1)
            else:
                lines.append(f"- {_report_text(item)}")
        lines.append("")
        return
    lines.append(f"- {_report_text(value)}")
    lines.append("")


def _append_report_list(lines: list[str], title: str, items: Any) -> None:
    lines.extend([f"#### {title}", ""])
    values = items if isinstance(items, list) else ([] if items is None else [items])
    if not values:
        lines.append("Sin elementos registrados.")
    else:
        lines.extend(f"- {_report_text(item)}" for item in values)
    lines.append("")


def _lines(doc: dict[str, Any], technical: bool = False, lang: str = "en") -> list[str]:
    lb = _labels(lang)
    findings = [f for f in doc.get("findings", []) if isinstance(f, dict)]
    lines = [
        lb["title"],
        "",
        f"{_report_text(doc.get('title'))}",
        f"{lb['classification']}: {_report_text(doc.get('classification'), lb['not_determined'])} | Assessment: {_report_text(doc.get('assessment_id'))} | Creado: {_report_text(doc.get('created_at'))}",
        "",
        f"## {lb['summary']}",
        "",
        _report_text(doc.get("objective")),
        "",
        "La severidad del hallazgo es la del registro; no equivale por sí sola a CVSS ni al riesgo residual.",
        "Los estados originales se conservan; los valores desconocidos permanecen como no determinados.",
        "",
        f"## {lb['findings']}",
        "",
        f"| ID | {lb['finding']} | {lb['severity']} | {lb['status']} |",
        "|---|---|---:|---|",
    ]
    for finding in findings:
        lines.append(f"| {_report_text(finding.get('finding_id'))} | {_report_text(finding.get('title')).replace('|', '/')} | {_report_text(finding.get('severity'))} | {_report_text(finding.get('status'))} |")
    lines.extend(["", "## Hallazgos y acciones"])
    for finding in findings:
        lines.extend([
            "",
            f"### {_report_text(finding.get('finding_id'))}: {_report_text(finding.get('title'))}",
            "",
            f"**Estado:** {_report_text(finding.get('status'))} · **Confianza:** {_report_text(finding.get('confidence'))}",
            "",
            f"**Fundamento de confianza:** {_report_text(finding.get('confidence_rationale'))}",
            "",
        ])
        _append_report_list(lines, "Hechos y observaciones", finding.get("facts"))
        _append_report_list(lines, "Inferencias y limitaciones", finding.get("inferences"))
        lines.extend(["#### Trazabilidad y pendientes", "", f"- **Fuentes:** {_report_text(', '.join(finding.get('source_refs', [])))}", f"- **Evidencia:** {_report_text(', '.join(_extract_evidence(finding)))}"])
        raw_reporting = finding.get("reporting")
        reporting: dict[str, Any] = raw_reporting if isinstance(raw_reporting, dict) else {}
        raw_trace = reporting.get("traceability")
        trace: dict[str, Any] = raw_trace if isinstance(raw_trace, dict) else {}
        lines.extend([f"- **Método:** {_report_text(trace.get('detection_method'))}", f"- **Herramientas y versiones:** {_report_text(trace.get('tools'))}", ""])
        _append_report_list(lines, "Recomendaciones", finding.get("recommendations"))
    lines.extend(["## Limitaciones y riesgo residual", ""])
    _append_report_list(lines, "Limitaciones", doc.get("limitations"))
    lines.extend([f"**Riesgo residual:** {_report_text(doc.get('residual_risk'))}", ""])
    raw_human = doc.get("human_review")
    human: dict[str, Any] = raw_human if isinstance(raw_human, dict) else {}
    _append_report_list(lines, "Decisiones pendientes de revisión humana", human.get("pending_decisions"))
    lines.extend(["## Detalle de activos", ""])
    for asset in doc.get("asset_context", []):
        lines.extend([f"### {_report_text(asset.get('asset_id') if isinstance(asset, dict) else asset)}", ""])
        _append_report_details(lines, asset, 4)
    lines.extend(["## Detalle de hallazgos", ""])
    for finding in findings:
        lines.extend([f"### {_report_text(finding.get('finding_id'))}: {_report_text(finding.get('title'))}", ""])
        _append_report_details(lines, finding, 4)
    for title, value in (("Alcance", doc.get("scope")), ("Fuentes", {"sources": doc.get("sources", [])}), ("Detecciones y controles", {"detections": doc.get("detections", []), "control_validations": doc.get("control_validations", [])}), ("Revisión humana", human)):
        lines.extend([f"## {title}", ""])
        _append_report_details(lines, value, 3)
    lines.append("El assessment JSON conserva los campos y valores estructurados completos para su validación y reutilización.")
    return lines


def diff_assessments(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Calcula diferencias estructurales entre dos assessments por finding_id."""
    curr_map = {
        str(f.get("finding_id") or f"idx-{i}"): f
        for i, f in enumerate(current.get("findings", []))
        if isinstance(f, dict)
    }
    base_map = {
        str(f.get("finding_id") or f"idx-{i}"): f
        for i, f in enumerate(baseline.get("findings", []))
        if isinstance(f, dict)
    }
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged_ids: list[str] = []

    fields = ("title", "severity", "status", "confidence")
    for fid, f in curr_map.items():
        if fid not in base_map:
            added.append({
                "finding_id": fid,
                "title": str(f.get("title") or ""),
                "severity": _normalize_severity(f.get("severity")),
                "status": str(f.get("status") or ""),
            })
            continue
        old = base_map[fid]
        diffs: dict[str, dict[str, str]] = {}
        for field in fields:
            v_old = str(old.get(field) or "")
            v_new = str(f.get(field) or "")
            if v_old != v_new:
                diffs[field] = {"before": v_old, "after": v_new}
        k_old = _extract_kev_status(old)
        k_new = _extract_kev_status(f)
        if k_old != k_new:
            diffs["kev_status"] = {"before": k_old, "after": k_new}
        if diffs:
            changed.append({
                "finding_id": fid,
                "title": str(f.get("title") or ""),
                "changes": diffs,
            })
        else:
            unchanged_ids.append(fid)

    for fid, old in base_map.items():
        if fid not in curr_map:
            removed.append({
                "finding_id": fid,
                "title": str(old.get("title") or ""),
                "severity": _normalize_severity(old.get("severity")),
                "status": str(old.get("status") or ""),
            })

    return {
        "baseline_id": str(baseline.get("assessment_id") or "baseline"),
        "current_id": str(current.get("assessment_id") or "current"),
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": len(unchanged_ids),
    }


def _normalize_dashboard_findings(doc: dict[str, Any], lang: str) -> list[dict[str, Any]]:
    lb = _labels(lang)
    items: list[dict[str, Any]] = []
    for index, raw in enumerate(doc.get("findings", []), 1):
        if not isinstance(raw, dict):
            continue
        tech_desc = ""
        reporting = raw.get("reporting")
        if isinstance(reporting, dict):
            ta = reporting.get("technical_analysis")
            if isinstance(ta, dict):
                tech_desc = str(ta.get("description") or "")
        status_val = str(raw.get("status") or lb["unverified"]).lower()
        due_date = _extract_sla_due_date(raw)
        cvss_raw = raw.get("cvss_score")
        epss_raw = raw.get("epss_score")
        raw_risk_adj = raw.get("risk_adjustment")
        risk_adj: dict[str, Any] = raw_risk_adj if isinstance(raw_risk_adj, dict) else {}
        if cvss_raw is None:
            cvss_raw = risk_adj.get("cvss_score") or (raw.get("cvss") if isinstance(raw.get("cvss"), (int, float)) else None)
            if cvss_raw is None and isinstance(raw.get("cvss"), dict):
                cvss_raw = raw["cvss"].get("base_score") or raw["cvss"].get("score")
        if epss_raw is None:
            epss_raw = risk_adj.get("epss_score")
            if epss_raw is None and isinstance(raw.get("epss"), dict):
                epss_raw = raw["epss"].get("score") or raw["epss"].get("epss")
        try:
            cvss_val = float(cvss_raw) if cvss_raw is not None and str(cvss_raw).strip() != "" else None
        except (TypeError, ValueError):
            cvss_val = None
        try:
            epss_val = float(epss_raw) if epss_raw is not None and str(epss_raw).strip() != "" else None
        except (TypeError, ValueError):
            epss_val = None
        items.append({
            "finding_id": str(raw.get("finding_id") or f"F-{index:04d}"),
            "title": str(raw.get("title") or lb["untitled"]),
            "severity": _normalize_severity(raw.get("severity")),
            "severity_raw": str(raw.get("severity") or lb["not_determined"]),
            "status": status_val,
            "confidence": str(raw.get("confidence") or lb["not_determined"]).lower(),
            "kev_status": _extract_kev_status(raw),
            "cvss_score": cvss_val,
            "epss_score": epss_val,
            "source_refs": _extract_evidence(raw),
            "recommendations": _extract_recommendations(raw, lb["review_required"]),
            "asset": _extract_asset(raw),
            "owner": _extract_owner(raw),
            "sla_due_date": due_date,
            "sla_state": _compute_sla_state(due_date, status_val),
            "compliance_frameworks": _extract_compliance_frameworks(raw),
            "description": tech_desc or str(raw.get("description") or ""),
            "cve_ids": [str(c) for c in (raw.get("cve_ids") or [])],
            "cwe_ids": [str(c) for c in (raw.get("cwe_ids") or [])],
        })
    return items


def _mermaid_to_elements(graph_text: str) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    nodes: dict[str, dict[str, str]] = {}
    edges: list[dict[str, str]] = []
    node_pat = re.compile(r'^\s*([A-Za-z0-9_.\-]+)\s*\[\s*"?([^"\]]*)"?\s*\]')
    edge_pat = re.compile(
        r'^\s*([A-Za-z0-9_.\-]+)(?:\s*\[[^\]]*\])?\s*-->\s*(?:\|([^|]*)\|)?\s*([A-Za-z0-9_.\-]+)'
    )
    for line in graph_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("%%") or stripped.lower().startswith(("flowchart", "graph", "subgraph", "end")):
            continue
        em = edge_pat.match(line)
        if em:
            src, rel, dst = em.group(1), (em.group(2) or "").strip(), em.group(3)
            nodes.setdefault(src, {"id": src, "label": src})
            nodes.setdefault(dst, {"id": dst, "label": dst})
            edges.append({"from": src, "to": dst, "relationship": rel})
            continue
        nm = node_pat.match(line)
        if nm:
            nid, label = nm.group(1), nm.group(2).strip() or nm.group(1)
            nodes[nid] = {"id": nid, "label": label}
    return list(nodes.values()), edges


def _parse_graph_svg(graph_text: str) -> dict[str, Any]:
    """Convierte Mermaid o SVG en primitivas vectoriales simples para PDF/HTML."""
    text = (graph_text or "").strip()
    if not text:
        return {"kind": "empty", "nodes": [], "edges": [], "elements": []}
    if "<svg" in text.lower():
        try:
            root = ET.fromstring(text)
            vb = root.attrib.get("viewBox", "")
            parts = [float(x) for x in re.split(r"[\s,]+", vb.strip()) if x] if vb.strip() else []
            width = float(re.sub(r"[^0-9.]", "", root.attrib.get("width", "600")) or 600)
            height = float(re.sub(r"[^0-9.]", "", root.attrib.get("height", "240")) or 240)
            if len(parts) == 4:
                width, height = parts[2], parts[3]
            elements: list[dict[str, Any]] = []
            for elem in root.iter():
                tag = elem.tag.split("}")[-1].lower()
                if tag in {"rect", "circle", "ellipse", "line", "text"}:
                    item: dict[str, Any] = {"tag": tag, "attrib": dict(elem.attrib), "text": (elem.text or "").strip()}
                    elements.append(item)
            return {"kind": "svg", "width": max(width, 1.0), "height": max(height, 1.0), "elements": elements}
        except ET.ParseError:
            pass
    nodes, edges = _mermaid_to_elements(text)
    if nodes or edges:
        return {"kind": "mermaid", "nodes": nodes, "edges": edges}
    return {"kind": "text", "text": text}


def _safe_json_for_script(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False).replace("</", "<\\/")


def _snapshot_entry(doc: dict[str, Any], lang: str, label: str = "") -> dict[str, Any]:
    lb = _labels(lang)
    return {
        "assessment_id": str(doc.get("assessment_id") or label or lb["not_determined_m"]),
        "title": str(doc.get("title") or lb["title"]),
        "created_at": str(doc.get("created_at") or ""),
        "findings": _normalize_dashboard_findings(doc, lang),
    }


def _render_dashboard_html(
    doc: dict[str, Any],
    lang: str = "en",
    baseline_doc: dict[str, Any] | None = None,
    history_docs: list[dict[str, Any]] | None = None,
    graph_text: str = "",
    serve_mode: bool = False,
    artifact_links: list[dict[str, str]] | None = None,
) -> str:
    lb = _labels(lang)
    findings = _normalize_dashboard_findings(doc, lang)
    initial_diff = diff_assessments(doc, baseline_doc) if baseline_doc else None
    parsed_graph = _parse_graph_svg(graph_text)
    history_entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    if history_docs:
        for idx, hdoc in enumerate(history_docs):
            if not isinstance(hdoc, dict):
                continue
            entry = _snapshot_entry(hdoc, lang, f"t{idx}")
            history_entries.append(entry)
            seen_ids.add(entry["assessment_id"])
    if baseline_doc and isinstance(baseline_doc, dict):
        base_entry = _snapshot_entry(baseline_doc, lang, "baseline")
        if base_entry["assessment_id"] not in seen_ids:
            history_entries.append(base_entry)
            seen_ids.add(base_entry["assessment_id"])
    curr_entry = _snapshot_entry(doc, lang, "current")
    if curr_entry["assessment_id"] not in seen_ids:
        history_entries.append(curr_entry)
    state = {
        "lang": "es" if lang == "es" else "en",
        "meta": {
            "assessment_id": str(doc.get("assessment_id") or lb["not_determined_m"]),
            "title": str(doc.get("title") or lb["title"]),
            "classification": str(doc.get("classification") or lb["not_determined"]),
            "profile": str(doc.get("profile") or lb["not_determined_m"]),
            "schema_version": str(doc.get("schema_version") or "1.1"),
            "created_at": str(doc.get("created_at") or ""),
        },
        "findings": findings,
        "initial_diff": initial_diff,
        "history_snapshots": history_entries,
        "graph": parsed_graph,
        "artifacts": artifact_links or [],
        "serve_mode": serve_mode,
        "labels": lb,
        "severity_colors": SEVERITY_COLORS_HEX,
    }
    payload_str = _safe_json_for_script(state)
    html_lang = "es" if lang == "es" else "en"
    t_esc = html.escape

    return f'''<!doctype html>
<html lang="{html_lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t_esc(lb['dashboard_title'])}</title>
<style>
:root{{--bg:#f8fafc;--card:#ffffff;--ink:#101828;--muted:#475467;--border:#d0d5dd;--accent:#175cd3;--accent-bg:#eff8ff;--crit:#b42318;--high:#d92d20;--med:#dc6803;--low:#1570ef;--ok:#027a48;--warn-bg:#fffaeb;--bar-track:#eaecf0;--plot-bg:#fcfcfd;--plot-empty:#f2f4f7;--th-bg:#f2f4f7;--badge-bg:#f2f4f7;--badge-ink:#344054;--input-bg:#ffffff}}
[data-theme="dark"]{{--bg:#0f172a;--card:#1e293b;--ink:#f1f5f9;--muted:#cbd5e1;--border:#334155;--accent:#60a5fa;--accent-bg:#1e3a5f;--bar-track:#334155;--plot-bg:#0f172a;--plot-empty:#1e293b;--th-bg:#0f172a;--badge-bg:#334155;--badge-ink:#e2e8f0;--input-bg:#0f172a}}
@media (prefers-color-scheme: dark){{:root:not([data-theme="light"]){{--bg:#0f172a;--card:#1e293b;--ink:#f1f5f9;--muted:#cbd5e1;--border:#334155;--accent:#60a5fa;--accent-bg:#1e3a5f;--bar-track:#334155;--plot-bg:#0f172a;--plot-empty:#1e293b;--th-bg:#0f172a;--badge-bg:#334155;--badge-ink:#e2e8f0;--input-bg:#0f172a}}}}
*{{box-sizing:border-box}}
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:var(--bg);color:var(--ink)}}
:focus{{outline:3px solid var(--accent);outline-offset:2px}}
.wrap{{max-width:1240px;margin:0 auto;padding:1.5rem}}
header{{background:var(--card);border-bottom:1px solid var(--border);padding:1rem 1.5rem}}
header .inner{{max-width:1240px;margin:0 auto;display:flex;flex-wrap:wrap;gap:1rem;justify-content:space-between;align-items:center}}
h1{{margin:0;font-size:1.5rem}}
h2{{margin:0 0 .75rem;font-size:1.15rem}}
.sub{{color:var(--muted);margin:.2rem 0 0;font-size:.9rem}}
.badges{{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center}}
.badge{{display:inline-block;padding:.18rem .55rem;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--border);background:var(--badge-bg);color:var(--badge-ink)}}
.badge.serve{{background:#ecfdf3;border-color:#abefc6;color:var(--ok)}}
.sev{{color:#fff;border:none;text-transform:uppercase;letter-spacing:.02em;font-size:.72rem}}
.tabs{{display:flex;flex-wrap:wrap;gap:.4rem;margin:1rem 0}}
.tabs button,.btn{{background:var(--card);color:var(--ink);border:1px solid var(--border);border-radius:6px;padding:.45rem .85rem;font-weight:600;cursor:pointer;font-size:.88rem}}
.tabs button[aria-pressed="true"]{{background:var(--accent);color:#fff;border-color:var(--accent)}}
.btn.primary{{background:var(--accent);color:#fff;border-color:var(--accent)}}
.btn:hover{{filter:brightness(.97)}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:1rem}}
.charts{{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:1rem;margin-bottom:1rem}}
.chart-card{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:.75rem;margin:0;position:relative;display:flex;flex-direction:column;gap:.35rem}}
.chart-card svg{{width:100%;height:auto;display:block}}
.chart-hdr{{display:flex;justify-content:space-between;align-items:center;gap:.5rem}}
.chart-hdr strong{{font-size:.86rem;color:var(--ink)}}
.dl-svg{{background:transparent;color:var(--muted);border:1px solid var(--border);border-radius:5px;padding:.15rem .45rem;font-size:.72rem;font-weight:600;cursor:pointer}}
.dl-svg:hover{{color:var(--ink);border-color:var(--accent)}}
.cf-item{{cursor:pointer;transition:opacity .15s ease}}
.cf-item:hover,.cf-item:focus{{opacity:.8;outline:none}}
#svg-tooltip{{position:fixed;z-index:9999;pointer-events:none;background:#0f172a;color:#f8fafc;padding:.35rem .6rem;border-radius:6px;font-size:.78rem;box-shadow:0 4px 12px rgba(0,0,0,.25);max-width:260px;display:none;white-space:pre-line}}
.controls{{display:grid;grid-template-columns:2fr repeat(4,1fr);gap:.6rem;align-items:end}}
.controls-row2{{display:grid;grid-template-columns:repeat(4,1fr) auto;gap:.6rem;align-items:end;margin-top:.6rem}}
.export-bar{{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.75rem;align-items:center}}
.pill{{display:inline-block;padding:.1rem .45rem;border-radius:999px;font-size:.72rem;font-weight:600;background:var(--badge-bg);color:var(--badge-ink);margin:.1rem .15rem 0 0}}
.pill.overdue{{background:#fef3f2;color:#b42318;border:1px solid #fecdca}}
.pill.soon{{background:#fffaeb;color:#b54708;border:1px solid #fedf89}}
.pill.ok{{background:#ecfdf3;color:#027a48;border:1px solid #abefc6}}
.history-box{{margin-top:1.5rem;padding-top:1rem;border-top:1px solid var(--border)}}
@media(max-width:900px){{.controls,.controls-row2{{grid-template-columns:1fr 1fr}}}}
label.fld{{display:flex;flex-direction:column;gap:.25rem;font-size:.78rem;font-weight:600;color:var(--muted)}}
input[type="search"],input[type="text"],select,textarea{{padding:.45rem .6rem;border:1px solid var(--border);border-radius:6px;font:inherit;font-size:.88rem;background:var(--input-bg);color:var(--ink);width:100%}}
table{{border-collapse:collapse;width:100%;font-size:.88rem}}
th,td{{border-bottom:1px solid var(--border);padding:.55rem .5rem;text-align:left;vertical-align:top}}
th{{background:var(--th-bg);font-weight:600;white-space:nowrap}}
.scroll{{overflow-x:auto}}
.meta-row{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.5rem;margin-bottom:.6rem;font-size:.85rem;color:var(--muted)}}
.diff-kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.75rem;margin:1rem 0}}
.kpi{{padding:.75rem;border:1px solid var(--border);border-radius:8px;background:var(--plot-bg)}}
.kpi .num{{font-size:1.5rem;font-weight:700}}
.triage-grid{{display:flex;flex-direction:column;gap:.35rem;min-width:190px}}
.triage-status{{font-size:.75rem;color:var(--ok);font-weight:600}}
.empty{{padding:1.25rem;text-align:center;color:var(--muted)}}
.graph-box svg{{width:100%;height:auto;border:1px solid var(--border);border-radius:6px;background:var(--plot-bg)}}
.hidden{{display:none}}
footer{{text-align:center;color:var(--muted);font-size:.8rem;padding:1.5rem}}
.skip-link{{position:absolute;left:-9999px;top:0;background:#0f172a;color:#fff;padding:.45rem .8rem;border-radius:6px;z-index:1000}}
.skip-link:focus{{left:12px;top:12px}}
.art-head{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.75rem;margin-bottom:.75rem}}
.art-head h2{{margin:0;font-size:1.15rem}}
.art-search{{max-width:300px}}
.art-chips{{display:flex;flex-wrap:wrap;gap:.45rem;margin-bottom:1rem}}
.art-chip{{cursor:pointer;border:1px solid var(--border);background:var(--card);color:var(--ink);border-radius:999px;padding:.28rem .75rem;font-size:.82rem;font-weight:600}}
.art-chip.active{{background:#175cd3;color:#fff;border-color:#175cd3}}
.art-group{{margin-bottom:1.1rem}}
.art-group-title{{margin:.4rem 0 .55rem;font-size:.9rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}}
.art-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:.7rem}}
.art-card{{border:1px solid var(--border);border-radius:8px;padding:.75rem;background:var(--plot-bg);display:flex;flex-direction:column;gap:.35rem}}
.art-card-top{{display:flex;justify-content:space-between;align-items:center;gap:.4rem}}
.art-badge{{background:#175cd3;color:#fff;font-size:.7rem;font-weight:700;padding:.12rem .45rem;border-radius:4px;letter-spacing:.03em}}
.art-size{{font-size:.75rem;color:var(--muted)}}
.art-card-title{{font-weight:600;font-size:.92rem;word-break:break-word}}
.art-card-path{{font-size:.76rem;color:var(--muted);word-break:break-all}}
.art-card-actions{{display:flex;flex-wrap:wrap;gap:.4rem;margin-top:auto;padding-top:.35rem}}
.art-open-btn{{text-decoration:none;display:inline-flex;align-items:center}}
.art-dialog{{width:min(92vw,1080px);height:min(86vh,760px);border:1px solid var(--border);border-radius:10px;padding:.75rem;background:var(--card);color:var(--ink)}}
.art-dialog::backdrop{{background:rgba(15,23,42,.55)}}
.art-dlg-head{{display:flex;justify-content:space-between;align-items:center;gap:.75rem;margin-bottom:.6rem}}
.art-dlg-actions{{display:flex;gap:.4rem;align-items:center}}
.art-dialog iframe{{width:100%;height:calc(100% - 44px);border:1px solid var(--border);border-radius:6px;background:#fff}}
.art-dialog pre{{width:100%;height:calc(100% - 44px);overflow:auto;margin:0;padding:.75rem;border:1px solid var(--border);border-radius:6px;background:var(--plot-bg);color:var(--ink);font-size:.8rem;white-space:pre-wrap;word-break:break-word}}
.art-card-desc{{font-size:.78rem;color:var(--muted);line-height:1.35}}
.art-meta-row{{display:flex;flex-wrap:wrap;gap:.35rem;align-items:center}}
.art-hash{{font-family:ui-monospace,Consolas,monospace;font-size:.68rem;background:var(--th-bg);border:1px solid var(--border);border-radius:4px;padding:.08rem .35rem;cursor:pointer}}
.art-stale{{background:#fffaeb;color:#b54708;border:1px solid #fedf89;font-size:.68rem;font-weight:700;padding:.08rem .38rem;border-radius:4px}}
.exec-kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:.65rem;margin-bottom:1rem}}
.exec-kpi{{cursor:pointer;border:1px solid var(--border);border-radius:10px;padding:.75rem .9rem;background:var(--card);color:var(--ink);text-align:left;display:flex;flex-direction:column;gap:.2rem}}
.exec-kpi:hover{{border-color:#175cd3}}
.exec-kpi strong{{font-size:1.45rem;line-height:1.1}}
.exec-kpi span{{font-size:.78rem;color:var(--muted);font-weight:600}}
.exec-kpi.crit strong{{color:#b42318}}
.exec-kpi.warn strong{{color:#b54708}}
.comp-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.65rem;margin-top:.5rem}}
.comp-item{{border:1px solid var(--border);border-radius:8px;padding:.6rem .75rem;background:var(--plot-bg)}}
.comp-bar{{height:8px;border-radius:999px;background:var(--bar-track,#eaecf0);overflow:hidden;margin-top:.35rem}}
.comp-fill{{height:100%;background:#175cd3}}
.dirty-badge{{display:none;background:#fffaeb;color:#b54708;border:1px solid #fedf89;border-radius:999px;padding:.2rem .55rem;font-size:.72rem;font-weight:700}}
.dirty-badge.show{{display:inline-flex;align-items:center}}
@media print{{.tabs,.controls,.controls-row2,.export-bar,.dl-svg,.art-chips,.art-search,.art-card-actions,.no-print{{display:none!important}}body{{background:#fff;color:#000}}}}
</style>
</head>
<body>
<a class="skip-link no-print" href="#main-content">{t_esc(lb['skip_to_main'])}</a>
<div id="svg-tooltip" role="tooltip"></div>
<header role="banner">
  <div class="inner">
    <div>
      <h1 id="hdr-title">{t_esc(lb['dashboard_heading'])}</h1>
      <p class="sub" id="hdr-sub">{t_esc(lb['offline_notice'])}</p>
    </div>
    <div class="badges" id="hdr-badges"></div>
  </div>
</header>
<main id="main-content" class="wrap" role="main">
  <div class="tabs no-print" role="tablist">
    <button id="tab-simple" role="tab" aria-controls="view" aria-pressed="true">{t_esc(lb['simple_view'])}</button>
    <button id="tab-technical" role="tab" aria-controls="view" aria-pressed="false">{t_esc(lb['technical_view'])}</button>
    <button id="tab-diff" role="tab" aria-controls="diff-panel" aria-pressed="false">{t_esc(lb['diff_view'])}</button>
    <button id="tab-graph" role="tab" aria-controls="graph-panel" aria-pressed="false" class="hidden">{t_esc(lb['graph_view'])}</button>
    <button id="tab-artifacts" type="button" class="btn" aria-controls="artifacts-panel">{t_esc(lb['artifacts_tab'])}</button>
    <button id="btn-export-triage" type="button" class="btn">{t_esc(lb['triage_export'])}</button>
    <button id="btn-import-triage" type="button" class="btn">Importar triage</button>
    <input id="input-import-triage" type="file" accept="application/json,.json" class="hidden" aria-label="Importar triage JSON">
    <span id="triage-dirty-badge" class="dirty-badge">Cambios sin exportar</span>
    <button id="btn-theme" type="button" class="btn">{t_esc(lb['theme_toggle'])}</button>
  </div>

  <nav id="anchor-bar" class="art-chips no-print" aria-label="Navegación rápida">
    <a class="art-chip" href="#kpi-bar" style="text-decoration:none">KPIs</a>
    <a class="art-chip" href="#charts-section" style="text-decoration:none">Gráficos</a>
    <a class="art-chip" href="#compliance-panel" style="text-decoration:none">Cumplimiento</a>
    <a class="art-chip" href="#view" style="text-decoration:none">Hallazgos</a>
    <a class="art-chip" href="#diff-panel" style="text-decoration:none">Diff</a>
    <a class="art-chip" href="#graph-panel" style="text-decoration:none">Grafo</a>
    <a class="art-chip" href="#artifacts-panel" style="text-decoration:none">Artefactos</a>
  </nav>
  <section class="exec-kpis" id="kpi-bar" aria-label="KPIs"></section>
  <section class="charts" id="charts-section" aria-label="Charts"></section>
  <section class="card hidden" id="compliance-panel" aria-label="Compliance"></section>

  <section class="card no-print" id="filters-card">
    <div class="controls">
      <label class="fld">
        <span>{t_esc(lb['search_placeholder'].split('...')[0])}</span>
        <input id="f-search" type="search" placeholder="{t_esc(lb['search_placeholder'])}">
      </label>
      <label class="fld">
        <span>{t_esc(lb['filter_severity'])}</span>
        <select id="f-severity"></select>
      </label>
      <label class="fld">
        <span>{t_esc(lb['filter_status'])}</span>
        <select id="f-status"></select>
      </label>
      <label class="fld">
        <span>{t_esc(lb['filter_kev'])}</span>
        <select id="f-kev"></select>
      </label>
      <label class="fld">
        <span>{t_esc(lb['filter_confidence'])}</span>
        <select id="f-confidence"></select>
      </label>
    </div>
    <div class="controls-row2">
      <label class="fld">
        <span>{t_esc(lb['filter_asset'])}</span>
        <select id="f-asset"></select>
      </label>
      <label class="fld">
        <span>{t_esc(lb['filter_owner'])}</span>
        <select id="f-owner"></select>
      </label>
      <label class="fld">
        <span>{t_esc(lb['filter_sla'])}</span>
        <select id="f-sla"></select>
      </label>
      <label class="fld">
        <span>{t_esc(lb['filter_framework'])}</span>
        <select id="f-framework"></select>
      </label>
      <button id="f-clear" class="btn">{t_esc(lb['clear_filters'])}</button>
    </div>
    <div class="export-bar">
      <button id="btn-export-filtered-json" type="button" class="btn">{t_esc(lb['export_filtered_json'])}</button>
      <button id="btn-export-filtered-csv" type="button" class="btn">{t_esc(lb['export_filtered_csv'])}</button>
    </div>
  </section>

  <section class="card" id="view" aria-live="polite"></section>
  <section class="card hidden" id="diff-panel" aria-live="polite"></section>
  <section class="card hidden graph-box" id="graph-panel" aria-live="polite"></section>
  <section class="card" id="artifacts-panel" aria-live="polite"></section>
  <dialog id="artifact-preview-dialog" class="art-dialog no-print" aria-labelledby="art-dlg-title">
    <div class="art-dlg-head">
      <strong id="art-dlg-title"></strong>
      <div class="art-dlg-actions">
        <button id="art-dlg-copy" type="button" class="btn hidden">Copiar</button>
        <a id="art-dlg-open" class="btn" href="#" target="_blank" rel="noopener">{t_esc(lb['artifacts_open'])}</a>
        <button id="art-dlg-close" type="button" class="btn">{t_esc(lb['artifacts_close'])}</button>
      </div>
    </div>
    <iframe id="art-dlg-frame" sandbox="" title="{t_esc(lb['artifacts_preview'])}" src="about:blank"></iframe>
    <pre id="art-dlg-pre" class="hidden"></pre>
  </dialog>
  <dialog id="finding-detail-dialog" class="art-dialog no-print" aria-labelledby="fd-dlg-title">
    <div class="art-dlg-head">
      <strong id="fd-dlg-title"></strong>
      <div class="art-dlg-actions">
        <button id="fd-dlg-copy" type="button" class="btn">Copiar resumen</button>
        <button id="fd-dlg-close" type="button" class="btn">{t_esc(lb['artifacts_close'])}</button>
      </div>
    </div>
    <pre id="fd-dlg-pre"></pre>
  </dialog>
</main>
<footer id="footer-text">{t_esc(lb['offline_notice'])}</footer>
<script>
const STATE = JSON.parse({json.dumps(payload_str)});
const L = STATE.labels;
const SEV_ORDER = ['critical','high','medium','low','info','not_determined'];
const SEV_LABEL = {{
  critical: L.sev_critical, high: L.sev_high, medium: L.sev_medium,
  low: L.sev_low, info: L.sev_info, not_determined: L.sev_not_determined
}};
const TRIAGE_OPTS = [
  ['pending', L.triage_pending], ['confirmed', L.triage_confirmed],
  ['false_positive', L.triage_false_positive], ['accepted_risk', L.triage_accepted_risk],
  ['remediated', L.triage_remediated], ['needs_info', L.triage_needs_info]
];
const STORAGE_KEY = 'loto-triage-' + (STATE.meta.assessment_id || 'default');
let currentTab = 'simple';
let currentDiff = STATE.initial_diff;
let triageMap = {{}};

function esc(x) {{
  return String(x ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}
function kevLabel(k) {{
  if (k === 'listed') return L.kev_listed;
  if (k === 'not_listed') return L.kev_not_listed;
  return L.kev_na;
}}
function initHeader() {{
  const badges = document.querySelector('#hdr-badges');
  let html = '<span class="badge">' + esc(L.assessment_id) + ': ' + esc(STATE.meta.assessment_id) + '</span>'
    + '<span class="badge">' + esc(L.classification) + ': ' + esc(STATE.meta.classification) + '</span>'
    + '<span class="badge">' + esc(L.profile) + ': ' + esc(STATE.meta.profile) + '</span>';
  if (STATE.serve_mode) {{
    html += '<span class="badge serve">' + esc(L.serve_active) + '</span>';
  }} else {{
    html += '<span class="badge">' + esc(L.browser_storage) + '</span>';
  }}
  if (STATE.graph && STATE.graph.kind && STATE.graph.kind !== 'empty') {{
    html += '<a class="btn art-open-btn no-print" href="graph/graph.html" target="_blank" rel="noopener">' + esc(L.graph_section) + ' (offline)</a>';
    document.querySelector('#tab-graph').classList.remove('hidden');
  }}
  badges.innerHTML = html;
}}
const FILTER_SELS = ['#f-search','#f-severity','#f-status','#f-kev','#f-confidence','#f-asset','#f-owner','#f-sla','#f-framework'];
const HISTORY_BASE = Array.isArray(STATE.history_snapshots) ? STATE.history_snapshots.slice() : [];
let historyExtra = [];
function effectiveOwner(f) {{
  const tr = triageMap[f.finding_id];
  return String((tr && tr.owner) || f.owner || '').trim();
}}
function slaLabel(st) {{
  if (st === 'overdue') return L.sla_overdue;
  if (st === 'due_soon') return L.sla_due_soon;
  if (st === 'on_track') return L.sla_on_track;
  return L.sla_none;
}}
function effectiveSlaState(f) {{
  const closed = new Set(['remediated','closed','mitigated','false_positive','accepted_risk','resolved']);
  const tr = triageMap[f.finding_id];
  const dec = tr && tr.decision ? String(tr.decision).toLowerCase() : '';
  if (closed.has(String(f.status||'').toLowerCase()) || closed.has(dec)) return f.sla_due_date ? 'on_track' : 'no_sla';
  if (!f.sla_due_date) return f.sla_state || 'no_sla';
  const due = new Date(String(f.sla_due_date).slice(0,10) + 'T00:00:00Z');
  if (isNaN(due.getTime())) return f.sla_state || 'no_sla';
  const now = new Date();
  const today = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const days = Math.floor((due - today) / 86400000);
  if (days < 0) return 'overdue';
  if (days <= 7) return 'due_soon';
  return 'on_track';
}}
function initFilters() {{
  const fill = (sel, opts) => {{
    const el = document.querySelector(sel);
    if (!el) return;
    const prev = el.value;
    el.innerHTML = '<option value="">' + esc(L.all) + '</option>'
      + opts.map(([v, t]) => '<option value="' + esc(v) + '">' + esc(t) + '</option>').join('');
    if ([...el.options].some(o => o.value === prev)) el.value = prev;
  }};
  fill('#f-severity', [['critical+high', 'Crítica + Alta'], ...SEV_ORDER.map(s => [s, SEV_LABEL[s] || s])]);
  const statuses = [...new Set(STATE.findings.map(f => f.status).filter(Boolean))].sort();
  fill('#f-status', statuses.map(s => [s, s]));
  fill('#f-kev', [['listed', L.kev_listed], ['not_listed', L.kev_not_listed], ['not_applicable', L.kev_na]]);
  const confs = [...new Set([...['high','medium','low','not_determined'], ...STATE.findings.map(f => f.confidence).filter(Boolean)])];
  fill('#f-confidence', confs.map(c => [c, c]));
  const assets = [...new Set(STATE.findings.map(f => String(f.asset||'').trim()).filter(Boolean))].sort();
  fill('#f-asset', assets.map(a => [a, a]));
  const owners = [...new Set(STATE.findings.map(effectiveOwner).filter(Boolean))].sort();
  fill('#f-owner', owners.map(o => [o, o]));
  fill('#f-sla', [['overdue', L.sla_overdue], ['due_soon', L.sla_due_soon], ['on_track', L.sla_on_track], ['no_sla', L.sla_none]]);
  const fws = [...new Set(STATE.findings.flatMap(f => Array.isArray(f.compliance_frameworks) ? f.compliance_frameworks : []).map(x => String(x).trim()).filter(Boolean))].sort();
  fill('#f-framework', fws.map(x => [x, x]));
}}
function activeFilters() {{
  return {{
    search: document.querySelector('#f-search').value.trim(),
    severity: document.querySelector('#f-severity').value,
    status: document.querySelector('#f-status').value,
    kev: document.querySelector('#f-kev').value,
    confidence: document.querySelector('#f-confidence').value,
    asset: document.querySelector('#f-asset').value,
    owner: document.querySelector('#f-owner').value,
    sla: document.querySelector('#f-sla').value,
    framework: document.querySelector('#f-framework').value,
  }};
}}
function filteredFindings() {{
  const af = activeFilters();
  const q = af.search.toLowerCase();
  return STATE.findings.filter(f => {{
    if (af.severity) {{
      if (af.severity === 'critical+high') {{
        if (f.severity !== 'critical' && f.severity !== 'high') return false;
      }} else if (f.severity !== af.severity) return false;
    }}
    if (af.status && f.status !== af.status) return false;
    if (af.kev && f.kev_status !== af.kev) return false;
    if (af.confidence && f.confidence !== af.confidence) return false;
    if (af.asset && String(f.asset||'').trim() !== af.asset) return false;
    if (af.owner && effectiveOwner(f) !== af.owner) return false;
    if (af.sla && effectiveSlaState(f) !== af.sla) return false;
    if (af.framework && !(f.compliance_frameworks||[]).includes(af.framework)) return false;
    if (q) {{
      const hay = [f.finding_id, f.title, f.description, f.asset, effectiveOwner(f), (f.compliance_frameworks||[]).join(' '), (f.source_refs||[]).join(' '), (f.recommendations||[]).join(' '), (f.cve_ids||[]).join(' '), (f.cwe_ids||[]).join(' ')].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
}}
function chartCard(id, title, svgBody) {{
  return '<div class="chart-card" data-chart-id="' + esc(id) + '">'
    + '<div class="chart-hdr"><strong>' + esc(title) + '</strong>'
    + '<button type="button" class="dl-svg no-print" data-dl-svg="' + esc(id) + '">' + esc(L.download_svg) + '</button></div>'
    + svgBody + '</div>';
}}
function applyCrossFilter(key, val) {{
  const map = {{
    severity: '#f-severity',
    status: '#f-status',
    kev: '#f-kev',
    sla: '#f-sla',
    asset: '#f-asset',
    owner: '#f-owner',
    search: '#f-search'
  }};
  const sel = map[key];
  if (!sel) return;
  const el = document.querySelector(sel);
  if (!el) return;
  el.value = (el.value === String(val)) ? '' : String(val);
  renderTable(currentTab === 'technical');
}}
function svgBarChart(id, title, entries, colorFn, filterKey) {{
  const max = Math.max(1, ...entries.map(e => e[1]));
  const rowH = 26, top = 8, h = top + entries.length * rowH + 8;
  let bars = '';
  entries.forEach(([label, val, rawKey], i) => {{
    const y = top + i * rowH;
    const w = Math.max(val > 0 ? 4 : 0, Math.round((val / max) * 165));
    const fk = rawKey !== undefined ? rawKey : label;
    const tip = label + ': ' + val;
    const cfAttrs = filterKey ? ' class="cf-item" tabindex="0" data-cf-key="' + esc(filterKey) + '" data-cf-val="' + esc(fk) + '"' : '';
    bars += '<g' + cfAttrs + ' data-tip="' + esc(tip) + '">'
      + '<text x="2" y="' + (y + 15) + '" font-size="11" fill="var(--muted)">' + esc(String(label).slice(0,16)) + '</text>'
      + '<rect x="115" y="' + (y + 3) + '" width="165" height="14" rx="3" fill="var(--bar-track)"/>'
      + '<rect x="115" y="' + (y + 3) + '" width="' + w + '" height="14" rx="3" fill="' + colorFn(label, i) + '"/>'
      + '<text x="288" y="' + (y + 15) + '" font-size="11" font-weight="600" fill="var(--ink)">' + val + '</text></g>';
  }});
  return chartCard(id, title, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 ' + h + '" role="img" aria-label="' + esc(title) + '">' + bars + '</svg>');
}}
function svgDonutChart(id, title, entries, filterKey) {{
  const total = entries.reduce((a, e) => a + e[1], 0);
  const cx = 74, cy = 78, r = 46, circ = 2 * Math.PI * r;
  let body = '<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="var(--bar-track)" stroke-width="18"/>';
  let offset = 0;
  entries.forEach(([label, val, color, rawKey]) => {{
    if (val <= 0 || total <= 0) return;
    const seg = (val / total) * circ;
    const pct = Math.round((val / total) * 100);
    const tip = label + ': ' + val + ' (' + pct + '%)';
    const cfAttrs = filterKey ? ' class="cf-item" tabindex="0" data-cf-key="' + esc(filterKey) + '" data-cf-val="' + esc(rawKey) + '"' : '';
    body += '<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="' + color + '" stroke-width="18"'
      + ' stroke-dasharray="' + seg.toFixed(2) + ' ' + (circ - seg).toFixed(2) + '" stroke-dashoffset="' + (-offset).toFixed(2) + '"'
      + ' transform="rotate(-90 ' + cx + ' ' + cy + ')"' + cfAttrs + ' data-tip="' + esc(tip) + '"/>';
    offset += seg;
  }});
  body += '<text x="' + cx + '" y="' + (cy + 5) + '" font-size="16" font-weight="700" text-anchor="middle" fill="var(--ink)">' + total + '</text>'
    + '<text x="' + cx + '" y="' + (cy + 18) + '" font-size="9" text-anchor="middle" fill="var(--muted)">' + esc(L.total) + '</text>';
  let ly = 40;
  entries.forEach(([label, val, color, rawKey]) => {{
    const pct = total > 0 ? Math.round((val / total) * 100) : 0;
    const cfAttrs = filterKey ? ' class="cf-item" tabindex="0" data-cf-key="' + esc(filterKey) + '" data-cf-val="' + esc(rawKey) + '"' : '';
    body += '<g' + cfAttrs + ' data-tip="' + esc(label + ': ' + val) + '">'
      + '<rect x="148" y="' + (ly - 9) + '" width="10" height="10" rx="2" fill="' + color + '"/>'
      + '<text x="164" y="' + ly + '" font-size="11" fill="var(--ink)">' + esc(label.slice(0,14)) + ' (' + val + ' · ' + pct + '%)</text></g>';
    ly += 24;
  }});
  return chartCard(id, title, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 156" role="img" aria-label="' + esc(title) + '">' + body + '</svg>');
}}
function svgFunnelChart(id, title, stages) {{
  const max = Math.max(1, ...stages.map(s => s[1]));
  const colors = ['#175cd3','#2e90fa','#dc6803','#027a48'];
  const rowH = 30, innerW = 190;
  let body = '';
  stages.forEach(([label, val], i) => {{
    const y = 8 + i * rowH;
    const w = Math.max(val > 0 ? 28 : 6, Math.round((val / max) * innerW));
    const x = 118 + (innerW - w) / 2;
    body += '<g data-tip="' + esc(label + ': ' + val) + '">'
      + '<text x="2" y="' + (y + 16) + '" font-size="11" fill="var(--muted)">' + esc(label.slice(0,16)) + '</text>'
      + '<rect x="' + x.toFixed(1) + '" y="' + (y + 3) + '" width="' + w + '" height="20" rx="4" fill="' + colors[i % colors.length] + '"/>'
      + '<text x="' + (x + w / 2).toFixed(1) + '" y="' + (y + 17) + '" font-size="11" font-weight="700" text-anchor="middle" fill="#fff">' + val + '</text></g>';
  }});
  return chartCard(id, title, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 ' + (stages.length * rowH + 16) + '" role="img" aria-label="' + esc(title) + '">' + body + '</svg>');
}}
function svgScatterChart(id, title, rows) {{
  const pts = rows.filter(f => f.cvss_score !== null && f.cvss_score !== undefined && f.epss_score !== null && f.epss_score !== undefined);
  if (!pts.length) {{
    return chartCard(id, title, '<div class="empty" style="padding:.8rem;font-size:.82rem">' + esc(L.no_cvss_epss) + '</div>');
  }}
  const W = 320, H = 190, pL = 38, pR = 14, pT = 12, pB = 30;
  const pW = W - pL - pR, pH = H - pT - pB;
  let body = '<rect x="' + pL + '" y="' + pT + '" width="' + pW + '" height="' + pH + '" fill="var(--plot-bg)" stroke="var(--border)"/>';
  [0, 25, 50, 75, 100].forEach(pct => {{
    const y = pT + pH - (pct / 100) * pH;
    body += '<line x1="' + pL + '" y1="' + y.toFixed(1) + '" x2="' + (pL + pW) + '" y2="' + y.toFixed(1) + '" stroke="var(--bar-track)"/>'
      + '<text x="' + (pL - 5) + '" y="' + (y + 3).toFixed(1) + '" font-size="9" text-anchor="end" fill="var(--muted)">' + pct + '%</text>';
  }});
  [0, 2, 4, 6, 8, 10].forEach(cv => {{
    const x = pL + (cv / 10) * pW;
    body += '<text x="' + x.toFixed(1) + '" y="' + (pT + pH + 12) + '" font-size="9" text-anchor="middle" fill="var(--muted)">' + cv + '</text>';
  }});
  body += '<text x="' + (pL + pW / 2).toFixed(1) + '" y="' + (H - 4) + '" font-size="9" text-anchor="middle" fill="var(--muted)">CVSS (0–10) vs EPSS</text>';
  pts.forEach(f => {{
    const cv = Math.max(0, Math.min(10, Number(f.cvss_score)));
    let ep = Number(f.epss_score);
    if (ep > 1) ep = ep / 100;
    ep = Math.max(0, Math.min(1, ep));
    const x = pL + (cv / 10) * pW;
    const y = pT + pH - ep * pH;
    const isKev = f.kev_status === 'listed';
    const col = isKev ? '#b42318' : '#175cd3';
    const tip = f.finding_id + '\\nCVSS: ' + cv.toFixed(1) + ' | EPSS: ' + (ep * 100).toFixed(1) + '%' + (isKev ? ' [KEV]' : '');
    body += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + (isKev ? 5.5 : 4.2) + '" fill="' + col + '" fill-opacity="0.85" stroke="#fff" stroke-width="1"'
      + ' class="cf-item" tabindex="0" data-cf-key="search" data-cf-val="' + esc(f.finding_id) + '" data-tip="' + esc(tip) + '"/>';
  }});
  return chartCard(id, title, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(title) + '">' + body + '</svg>');
}}
function svgHeatmapChart(id, title, rows) {{
  const sevs = ['critical','high','medium','low'];
  const map = new Map();
  rows.forEach(f => {{
    const a = String(f.asset || '').trim();
    if (!a) return;
    const rec = map.get(a) || {{critical:0, high:0, medium:0, low:0, total:0}};
    if (rec[f.severity] !== undefined) rec[f.severity]++;
    rec.total++;
    map.set(a, rec);
  }});
  const assets = [...map.entries()].sort((a, b) => b[1].total - a[1].total).slice(0, 6);
  if (!assets.length) {{
    return chartCard(id, title, '<div class="empty" style="padding:.8rem;font-size:.82rem">' + esc(L.no_asset_data) + '</div>');
  }}
  let maxV = 1;
  assets.forEach(([, r]) => sevs.forEach(s => {{ if (r[s] > maxV) maxV = r[s]; }}));
  const pL = 112, pT = 22, cw = 50, ch = 24;
  const W = pL + sevs.length * cw + 6;
  const H = pT + assets.length * ch + 8;
  let body = '';
  sevs.forEach((s, c) => {{
    body += '<text x="' + (pL + c * cw + cw / 2) + '" y="14" font-size="9" font-weight="600" text-anchor="middle" fill="var(--muted)">' + esc((SEV_LABEL[s] || s).slice(0,7)) + '</text>';
  }});
  const heatCol = ratio => {{
    if (ratio <= 0) return 'var(--plot-empty)';
    if (ratio < 0.35) return '#bfdbfe';
    if (ratio < 0.65) return '#fdba74';
    if (ratio < 0.85) return '#f97316';
    return '#b42318';
  }};
  assets.forEach(([asset, rec], r) => {{
    const y = pT + r * ch;
    body += '<text x="2" y="' + (y + 16) + '" font-size="10" fill="var(--ink)">' + esc(asset.slice(0,16)) + '</text>';
    sevs.forEach((s, c) => {{
      const v = rec[s] || 0;
      const ratio = v / maxV;
      const fill = heatCol(ratio);
      const tcol = ratio >= 0.65 ? '#fff' : '#101828';
      const x = pL + c * cw;
      const tip = asset + ' × ' + (SEV_LABEL[s] || s) + ': ' + v;
      body += '<g class="cf-item" tabindex="0" data-cf-asset="' + esc(asset) + '" data-cf-sev="' + esc(s) + '" data-tip="' + esc(tip) + '">'
        + '<rect x="' + (x + 1) + '" y="' + (y + 1) + '" width="' + (cw - 2) + '" height="' + (ch - 2) + '" rx="3" fill="' + fill + '"/>'
        + '<text x="' + (x + cw / 2) + '" y="' + (y + 16) + '" font-size="10" font-weight="600" text-anchor="middle" fill="' + tcol + '">' + v + '</text></g>';
    }});
  }});
  return chartCard(id, title, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(title) + '">' + body + '</svg>');
}}
function svgOwnerStackedChart(id, title, rows) {{
  const map = new Map();
  rows.forEach(f => {{
    const ow = effectiveOwner(f);
    if (!ow) return;
    const rec = map.get(ow) || {{ch:0, ml:0, other:0, total:0}};
    if (f.severity === 'critical' || f.severity === 'high') rec.ch++;
    else if (f.severity === 'medium' || f.severity === 'low') rec.ml++;
    else rec.other++;
    rec.total++;
    map.set(ow, rec);
  }});
  const items = [...map.entries()].sort((a, b) => b[1].total - a[1].total).slice(0, 6);
  if (!items.length) {{
    return chartCard(id, title, '<div class="empty" style="padding:.8rem;font-size:.82rem">' + esc(L.no_owner_data) + '</div>');
  }}
  const maxT = Math.max(1, ...items.map(([, r]) => r.total));
  const rowH = 26, barX = 112, barW = 165, top = 22;
  let body = '<rect x="4" y="4" width="9" height="9" rx="2" fill="#b42318"/><text x="16" y="12" font-size="9" fill="var(--muted)">Crit/High</text>'
    + '<rect x="78" y="4" width="9" height="9" rx="2" fill="#dc6803"/><text x="90" y="12" font-size="9" fill="var(--muted)">Med/Low</text>'
    + '<rect x="150" y="4" width="9" height="9" rx="2" fill="#667085"/><text x="162" y="12" font-size="9" fill="var(--muted)">Info</text>';
  items.forEach(([ow, r], i) => {{
    const y = top + i * rowH;
    const w1 = (r.ch / maxT) * barW;
    const w2 = (r.ml / maxT) * barW;
    const w3 = (r.other / maxT) * barW;
    const tip = ow + ': ' + r.total + ' (' + r.ch + ' C/H, ' + r.ml + ' M/L)';
    body += '<g class="cf-item" tabindex="0" data-cf-key="owner" data-cf-val="' + esc(ow) + '" data-tip="' + esc(tip) + '">'
      + '<text x="2" y="' + (y + 15) + '" font-size="11" fill="var(--muted)">' + esc(ow.slice(0,15)) + '</text>'
      + '<rect x="' + barX + '" y="' + (y + 3) + '" width="' + barW + '" height="14" rx="3" fill="var(--bar-track)"/>'
      + (w1 > 0 ? '<rect x="' + barX + '" y="' + (y + 3) + '" width="' + w1.toFixed(1) + '" height="14" fill="#b42318"/>' : '')
      + (w2 > 0 ? '<rect x="' + (barX + w1).toFixed(1) + '" y="' + (y + 3) + '" width="' + w2.toFixed(1) + '" height="14" fill="#dc6803"/>' : '')
      + (w3 > 0 ? '<rect x="' + (barX + w1 + w2).toFixed(1) + '" y="' + (y + 3) + '" width="' + w3.toFixed(1) + '" height="14" fill="#667085"/>' : '')
      + '<text x="' + (barX + barW + 6) + '" y="' + (y + 15) + '" font-size="11" font-weight="600" fill="var(--ink)">' + r.total + '</text></g>';
  }});
  return chartCard(id, title, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 ' + (top + items.length * rowH + 8) + '" role="img" aria-label="' + esc(title) + '">' + body + '</svg>');
}}
function svgParetoCweChart(id, title, rows) {{
  const counts = new Map();
  rows.forEach(f => (f.cwe_ids || []).forEach(c => {{
    const k = String(c).trim();
    if (k) counts.set(k, (counts.get(k) || 0) + 1);
  }}));
  const entries = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  if (!entries.length) {{
    return chartCard(id, title, '<div class="empty" style="padding:.8rem;font-size:.82rem">' + esc(L.no_cwe_data) + '</div>');
  }}
  const total = entries.reduce((a, e) => a + e[1], 0) || 1;
  const maxV = Math.max(1, ...entries.map(e => e[1]));
  const W = 320, H = 178, pL = 26, pR = 32, pT = 12, pB = 34;
  const pW = W - pL - pR, pH = H - pT - pB;
  const slot = pW / entries.length, bw = Math.max(14, slot * 0.6);
  let body = '', cum = 0, pts = [];
  entries.forEach(([cwe, val], i) => {{
    cum += val;
    const bh = (val / maxV) * pH;
    const bx = pL + i * slot + (slot - bw) / 2;
    const by = pT + pH - bh;
    const pct = Math.round((cum / total) * 100);
    const cx = bx + bw / 2, cy = pT + pH - (pct / 100) * pH;
    pts.push(cx.toFixed(1) + ',' + cy.toFixed(1));
    body += '<g class="cf-item" tabindex="0" data-cf-key="search" data-cf-val="' + esc(cwe) + '" data-tip="' + esc(cwe + ': ' + val + ' (' + pct + '%)') + '">'
      + '<rect x="' + bx.toFixed(1) + '" y="' + by.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + bh.toFixed(1) + '" rx="2" fill="#175cd3"/>'
      + '<text x="' + cx.toFixed(1) + '" y="' + (pT + pH + 12) + '" font-size="8" text-anchor="middle" fill="var(--muted)">' + esc(cwe.slice(0,9)) + '</text></g>';
  }});
  body += '<polyline fill="none" stroke="#dc6803" stroke-width="2" points="' + pts.join(' ') + '"/>'
    + '<text x="' + (pL + pW + 3) + '" y="' + (pT + 8) + '" font-size="8" fill="#dc6803">100%</text>'
    + '<text x="' + (pL + pW + 3) + '" y="' + (pT + pH) + '" font-size="8" fill="#dc6803">0%</text>';
  return chartCard(id, title, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(title) + '">' + body + '</svg>');
}}
function bindChartInteractions() {{
  const tip = document.querySelector('#svg-tooltip');
  document.querySelectorAll('#charts-section [data-tip]').forEach(el => {{
    const show = ev => {{
      if (!tip) return;
      tip.textContent = el.getAttribute('data-tip') || '';
      tip.style.display = 'block';
      const x = (ev.clientX !== undefined ? ev.clientX : el.getBoundingClientRect().left) + 12;
      const y = (ev.clientY !== undefined ? ev.clientY : el.getBoundingClientRect().top) + 12;
      tip.style.left = Math.min(window.innerWidth - 270, Math.max(8, x)) + 'px';
      tip.style.top = Math.min(window.innerHeight - 60, Math.max(8, y)) + 'px';
    }};
    const hide = () => {{ if (tip) tip.style.display = 'none'; }};
    el.addEventListener('mousemove', show);
    el.addEventListener('mouseenter', show);
    el.addEventListener('mouseleave', hide);
    el.addEventListener('focus', show);
    el.addEventListener('blur', hide);
  }});
  document.querySelectorAll('#charts-section .cf-item').forEach(el => {{
    const activate = () => {{
      if (el.hasAttribute('data-cf-asset')) {{
        const aEl = document.querySelector('#f-asset');
        const sEl = document.querySelector('#f-severity');
        const aVal = el.getAttribute('data-cf-asset');
        const sVal = el.getAttribute('data-cf-sev');
        if (aEl && sEl) {{
          const same = aEl.value === aVal && sEl.value === sVal;
          aEl.value = same ? '' : aVal;
          sEl.value = same ? '' : sVal;
          renderTable(currentTab === 'technical');
        }}
        return;
      }}
      applyCrossFilter(el.getAttribute('data-cf-key'), el.getAttribute('data-cf-val'));
    }};
    el.addEventListener('click', activate);
    el.addEventListener('keydown', ev => {{ if (ev.key === 'Enter' || ev.key === ' ') {{ ev.preventDefault(); activate(); }} }});
  }});
  document.querySelectorAll('[data-dl-svg]').forEach(btn => {{
    btn.onclick = () => {{
      const cid = btn.getAttribute('data-dl-svg');
      const svg = document.querySelector('[data-chart-id="' + cid + '"] svg');
      if (!svg) return;
      const xml = new XMLSerializer().serializeToString(svg);
      downloadBlob(xml, (STATE.meta.assessment_id || 'loto') + '-' + cid + '.svg', 'image/svg+xml;charset=utf-8');
    }};
  }});
}}
function renderCharts(rows) {{
  const sevCounts = {{}};
  SEV_ORDER.forEach(s => sevCounts[s] = 0);
  const stCounts = {{}};
  const kevCounts = {{listed:0, not_listed:0, not_applicable:0}};
  const slaCounts = {{overdue:0, due_soon:0, on_track:0, no_sla:0}};
  let confirmed = 0, assigned = 0, remediated = 0;
  rows.forEach(f => {{
    sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;
    stCounts[f.status || 'unknown'] = (stCounts[f.status || 'unknown'] || 0) + 1;
    if (f.kev_status === 'listed') kevCounts.listed++;
    else if (f.kev_status === 'not_listed') kevCounts.not_listed++;
    else kevCounts.not_applicable++;
    const sl = effectiveSlaState(f);
    slaCounts[sl] = (slaCounts[sl] || 0) + 1;
    const st = String(f.status || '').toLowerCase();
    if (st === 'confirmed' || st === 'open' || st === 'active') confirmed++;
    if (effectiveOwner(f)) assigned++;
    if (st === 'remediated' || st === 'closed' || st === 'mitigated' || st === 'resolved') remediated++;
  }});
  const sevEntries = SEV_ORDER.map(s => [SEV_LABEL[s] || s, sevCounts[s] || 0, s]);
  const stEntries = Object.entries(stCounts).sort((a,b) => b[1]-a[1]).slice(0,6).map(([k, v]) => [k, v, k]);
  if (!stEntries.length) stEntries.push([L.unverified, 0, '']);
  const kevEntries = [
    [L.kev_listed, kevCounts.listed, 'listed'],
    [L.kev_not_listed, kevCounts.not_listed, 'not_listed'],
    [L.kev_na, kevCounts.not_applicable, 'not_applicable']
  ];
  const slaEntries = [
    [L.sla_overdue, slaCounts.overdue, '#b42318', 'overdue'],
    [L.sla_due_soon, slaCounts.due_soon, '#dc6803', 'due_soon'],
    [L.sla_on_track, slaCounts.on_track, '#027a48', 'on_track'],
    [L.sla_none, slaCounts.no_sla, '#667085', 'no_sla']
  ];
  const funnelStages = [
    [L.funnel_detected, rows.length],
    [L.funnel_confirmed, confirmed],
    [L.funnel_assigned, assigned],
    [L.funnel_remediated, remediated]
  ];
  document.querySelector('#charts-section').innerHTML =
    svgBarChart('severity', L.chart_severity, sevEntries, (_, i) => STATE.severity_colors[SEV_ORDER[i]] || '#667085', 'severity')
    + svgBarChart('status', L.chart_status, stEntries, () => '#175cd3', 'status')
    + svgBarChart('kev', L.chart_kev, kevEntries, (_, i) => ['#b42318','#027a48','#667085'][i] || '#667085', 'kev')
    + svgDonutChart('sla-donut', L.chart_sla_donut, slaEntries, 'sla')
    + svgFunnelChart('triage-funnel', L.chart_funnel, funnelStages)
    + svgScatterChart('cvss-epss', L.chart_scatter, rows)
    + svgHeatmapChart('asset-heatmap', L.chart_heatmap, rows)
    + svgOwnerStackedChart('owner-backlog', L.chart_owner_stack, rows)
    + svgParetoCweChart('cwe-pareto', L.chart_cwe_pareto, rows);
  bindChartInteractions();
}}
function triageCell(fid) {{
  const rec = triageMap[fid] || {{decision:'pending', owner:'', notes:''}};
  const opts = TRIAGE_OPTS.map(([v, t]) => '<option value="' + esc(v) + '"' + (rec.decision===v?' selected':'') + '>' + esc(t) + '</option>').join('');
  return '<div class="triage-grid" data-fid="' + esc(fid) + '">'
    + '<select class="tr-dec" aria-label="' + esc(L.triage_decision) + '">' + opts + '</select>'
    + '<input type="text" class="tr-owner" placeholder="' + esc(L.triage_owner) + '" value="' + esc(rec.owner||'') + '">'
    + '<input type="text" class="tr-notes" placeholder="' + esc(L.triage_notes) + '" value="' + esc(rec.notes||'') + '">'
    + '<button type="button" class="btn tr-save">' + esc(L.triage_save) + '</button>'
    + '<span class="triage-status"></span>'
    + '</div>';
}}
function bindTriageHandlers() {{
  document.querySelectorAll('.tr-save').forEach(btn => {{
    btn.onclick = async () => {{
      const box = btn.closest('.triage-grid');
      const fid = box.dataset.fid;
      const entry = {{
        finding_id: fid,
        decision: box.querySelector('.tr-dec').value,
        owner: box.querySelector('.tr-owner').value.trim(),
        notes: box.querySelector('.tr-notes').value.trim(),
        updated_at: new Date().toISOString()
      }};
      triageMap[fid] = entry;
      const stEl = box.querySelector('.triage-status');
      if (STATE.serve_mode) {{
        try {{
          const resp = await fetch('/api/triage', {{
            method: 'POST',
            headers: {{'Content-Type':'application/json'}},
            body: JSON.stringify(entry)
          }});
          if (resp.ok) {{
            stEl.textContent = L.triage_saved;
          }} else {{
            stEl.textContent = 'Error ' + resp.status;
          }}
        }} catch (e) {{
          stEl.textContent = String(e);
        }}
      }} else {{
        try {{ localStorage.setItem(STORAGE_KEY, JSON.stringify(triageMap)); }} catch (e) {{}}
        stEl.textContent = L.triage_saved;
      }}
    }};
  }});
}}
function renderTable(tech) {{
  const rows = filteredFindings();
  renderCharts(rows);
  const view = document.querySelector('#view');
  let html = '<div class="meta-row"><strong>' + esc(tech ? L.technical_view : L.simple_view) + '</strong>'
    + '<span>' + esc(L.showing) + ' ' + rows.length + ' ' + esc(L.of) + ' ' + STATE.findings.length + '</span></div>';
  if (!rows.length) {{
    view.innerHTML = html + '<div class="empty">' + esc(L.no_findings) + '</div>';
    return;
  }}
  const head = tech
    ? '<th>ID</th><th>' + esc(L.finding) + '</th><th>' + esc(L.severity) + '</th><th>' + esc(L.status) + '</th><th>' + esc(L.confidence) + '</th><th>' + esc(L.kev) + '</th><th>' + esc(L.evidence) + '</th><th>' + esc(L.triage) + '</th>'
    : '<th>ID</th><th>' + esc(L.finding) + '</th><th>' + esc(L.severity) + '</th><th>' + esc(L.what_to_do) + '</th><th>' + esc(L.triage) + '</th>';
  const body = rows.map(f => {{
    const bg = STATE.severity_colors[f.severity] || '#667085';
    const sevBadge = '<span class="badge sev" style="background:' + bg + '">' + esc(SEV_LABEL[f.severity] || f.severity_raw) + '</span>';
    if (tech) {{
      const ow = effectiveOwner(f);
      const slaSt = effectiveSlaState(f);
      const slaCls = slaSt === 'overdue' ? 'overdue' : (slaSt === 'due_soon' ? 'soon' : (slaSt === 'on_track' ? 'ok' : ''));
      const fws = (f.compliance_frameworks||[]).map(x => '<span class="pill">' + esc(x) + '</span>').join('');
      const meta = (f.asset ? '<div class="sub">' + esc(L.asset) + ': ' + esc(f.asset) + '</div>' : '')
        + (ow ? '<div class="sub">' + esc(L.owner) + ': ' + esc(ow) + '</div>' : '')
        + (f.sla_due_date || slaSt === 'overdue' ? '<div><span class="pill ' + slaCls + '">' + esc(L.sla) + ': ' + esc(slaLabel(slaSt)) + (f.sla_due_date ? ' (' + esc(f.sla_due_date) + ')' : '') + '</span></div>' : '')
        + (fws ? '<div>' + fws + '</div>' : '');
      return '<tr><td><strong>' + esc(f.finding_id) + '</strong></td>'
        + '<td>' + esc(f.title) + meta + '</td>'
        + '<td>' + sevBadge + '</td>'
        + '<td>' + esc(f.status) + '</td>'
        + '<td>' + esc(f.confidence) + '</td>'
        + '<td>' + esc(kevLabel(f.kev_status)) + '</td>'
        + '<td>' + esc((f.source_refs||[]).join(', ')) + '</td>'
        + '<td>' + triageCell(f.finding_id) + '</td></tr>';
    }}
    return '<tr><td><strong>' + esc(f.finding_id) + '</strong></td>'
      + '<td>' + esc(f.title) + '</td>'
      + '<td>' + sevBadge + '</td>'
      + '<td>' + esc((f.recommendations||[]).join(' ')) + '</td>'
      + '<td>' + triageCell(f.finding_id) + '</td></tr>';
  }}).join('');
  view.innerHTML = html + '<div class="scroll"><table><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table></div>';
  bindTriageHandlers();
}}
function computeDiff(currFindings, baseDoc) {{
  const norm = list => {{
    const m = {{}};
    (list || []).forEach((f, i) => {{
      if (!f || typeof f !== 'object') return;
      const fid = String(f.finding_id || ('idx-' + i));
      const kev = (f.kev_status ?? (f.risk_adjustment && f.risk_adjustment.kev_status) ?? 'not_applicable') || 'not_applicable';
      m[fid] = {{finding_id: fid, title: String(f.title||''), severity: String(f.severity||'not_determined').toLowerCase(), status: String(f.status||''), confidence: String(f.confidence||''), kev_status: String(kev).toLowerCase()}};
    }});
    return m;
  }};
  const cm = norm(currFindings), bm = norm(baseDoc.findings || []);
  const added = [], removed = [], changed = [];
  let unchanged = 0;
  Object.keys(cm).forEach(fid => {{
    if (!bm[fid]) {{ added.push(cm[fid]); return; }}
    const diffs = {{}};
    ['title','severity','status','confidence','kev_status'].forEach(k => {{
      if (cm[fid][k] !== bm[fid][k]) diffs[k] = {{before: bm[fid][k], after: cm[fid][k]}};
    }});
    if (Object.keys(diffs).length) changed.push({{finding_id: fid, title: cm[fid].title, changes: diffs}});
    else unchanged++;
  }});
  Object.keys(bm).forEach(fid => {{ if (!cm[fid]) removed.push(bm[fid]); }});
  return {{baseline_id: baseDoc.assessment_id || 'baseline', current_id: STATE.meta.assessment_id, added, removed, changed, unchanged_count: unchanged}};
}}
function renderDiff() {{
  const panel = document.querySelector('#diff-panel');
  let html = '<h2>' + esc(L.diff_heading) + '</h2>'
    + '<label class="fld no-print" style="max-width:460px"><span>' + esc(L.diff_load_label) + '</span>'
    + '<input type="file" id="diff-file" accept=".json"></label>';
  if (!currentDiff) {{
    html += '<p class="sub" style="margin-top:.75rem">' + esc(L.diff_no_baseline) + '</p>';
  }} else {{
    const d = currentDiff;
    html += '<p class="sub" style="margin-top:.6rem">' + esc(L.diff_baseline_loaded) + ': <strong>' + esc(d.baseline_id) + '</strong> &rarr; <strong>' + esc(d.current_id) + '</strong></p>'
      + '<div class="diff-kpis">'
      + '<div class="kpi"><div class="num" style="color:#027a48">+' + d.added.length + '</div><div>' + esc(L.diff_added) + '</div></div>'
      + '<div class="kpi"><div class="num" style="color:#b42318">-' + d.removed.length + '</div><div>' + esc(L.diff_removed) + '</div></div>'
      + '<div class="kpi"><div class="num" style="color:#dc6803">' + d.changed.length + '</div><div>' + esc(L.diff_changed) + '</div></div>'
      + '<div class="kpi"><div class="num">' + d.unchanged_count + '</div><div>' + esc(L.diff_unchanged) + '</div></div>'
      + '</div>';
    if (d.added.length) {{
      html += '<h3>' + esc(L.diff_added) + '</h3><ul>' + d.added.map(f => '<li><strong>' + esc(f.finding_id) + '</strong>: ' + esc(f.title) + ' (' + esc(f.severity) + ')</li>').join('') + '</ul>';
    }}
    if (d.removed.length) {{
      html += '<h3>' + esc(L.diff_removed) + '</h3><ul>' + d.removed.map(f => '<li><strong>' + esc(f.finding_id) + '</strong>: ' + esc(f.title) + ' (' + esc(f.severity) + ')</li>').join('') + '</ul>';
    }}
    if (d.changed.length) {{
      html += '<h3>' + esc(L.diff_changed) + '</h3><div class="scroll"><table><thead><tr><th>ID</th><th>' + esc(L.finding) + '</th><th>' + esc(L.diff_changes) + '</th></tr></thead><tbody>'
        + d.changed.map(c => '<tr><td><strong>' + esc(c.finding_id) + '</strong></td><td>' + esc(c.title) + '</td><td>'
          + Object.entries(c.changes).map(([k, v]) => '<div><strong>' + esc(k) + '</strong>: ' + esc(v.before) + ' &rarr; ' + esc(v.after) + '</div>').join('')
          + '</td></tr>').join('') + '</tbody></table></div>';
    }}
  }}
  html += renderHistorySection();
  panel.innerHTML = html;
  const fi = document.querySelector('#diff-file');
  if (fi) {{
    fi.onchange = async (ev) => {{
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      try {{
        const parsed = JSON.parse(await file.text());
        currentDiff = computeDiff(STATE.findings, parsed);
        renderDiff();
      }} catch (err) {{
        alert('JSON invalid: ' + err);
      }}
    }};
  }}
  const hi = document.querySelector('#history-files');
  if (hi) {{
    hi.onchange = async (ev) => {{
      const files = [...(ev.target.files || [])];
      for (const file of files) {{
        try {{
          const parsed = JSON.parse(await file.text());
          if (parsed && typeof parsed === 'object') {{
            historyExtra.push({{
              assessment_id: String(parsed.assessment_id || file.name.replace(/\.json$/i, '')),
              title: String(parsed.title || file.name),
              created_at: String(parsed.created_at || ''),
              findings: Array.isArray(parsed.findings) ? parsed.findings : []
            }});
          }}
        }} catch (err) {{
          alert(file.name + ': JSON invalid: ' + err);
        }}
      }}
      renderDiff();
    }};
  }}
  const hclr = document.querySelector('#history-clear');
  if (hclr) hclr.onclick = () => {{ historyExtra = []; renderDiff(); }};
}}
function allSnapshots() {{
  const byId = new Map();
  [...HISTORY_BASE, ...historyExtra].forEach((snap, idx) => {{
    if (!snap || typeof snap !== 'object') return;
    const id = String(snap.assessment_id || ('t' + idx));
    if (!byId.has(id)) byId.set(id, snap);
  }});
  const arr = [...byId.values()];
  arr.sort((a, b) => {{
    const ta = a.created_at ? Date.parse(a.created_at) : NaN;
    const tb = b.created_at ? Date.parse(b.created_at) : NaN;
    if (!isNaN(ta) && !isNaN(tb)) return ta - tb;
    if (!isNaN(ta)) return -1;
    if (!isNaN(tb)) return 1;
    return 0;
  }});
  return arr;
}}
function snapStats(snap) {{
  const list = snap.findings || [];
  let critHigh = 0, kev = 0, overdue = 0;
  list.forEach(f => {{
    const sev = String(f.severity || '').toLowerCase();
    if (sev === 'critical' || sev === 'high') critHigh++;
    const kv = String((f.kev_status ?? (f.risk_adjustment && f.risk_adjustment.kev_status) ?? '')).toLowerCase();
    if (kv === 'listed' || kv === 'yes' || kv === 'true') kev++;
    if (effectiveSlaState(f) === 'overdue') overdue++;
  }});
  return {{total: list.length, critHigh, kev, overdue}};
}}
function renderHistoryTrendSvg(snaps) {{
  const W = 680, H = 200, padL = 42, padR = 24, padT = 22, padB = 46;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const stats = snaps.map(snapStats);
  const maxV = Math.max(1, ...stats.flatMap(s => [s.total, s.critHigh, s.kev]));
  const xOf = i => snaps.length === 1 ? padL + plotW / 2 : padL + (i / (snaps.length - 1)) * plotW;
  const yOf = v => padT + plotH - (v / maxV) * plotH;
  const poly = (vals, color) => {{
    const pts = vals.map((v, i) => xOf(i).toFixed(1) + ',' + yOf(v).toFixed(1)).join(' ');
    return '<polyline fill="none" stroke="' + color + '" stroke-width="2.2" points="' + pts + '"/>';
  }};
  let svg = '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;max-width:760px;height:auto;border:1px solid var(--border);border-radius:6px;background:#fcfcfd" role="img" aria-label="' + esc(L.history_trend_title) + '">';
  for (let g = 0; g <= 4; g++) {{
    const y = padT + (g / 4) * plotH;
    const val = Math.round(maxV * (1 - g / 4));
    svg += '<line x1="' + padL + '" y1="' + y.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + y.toFixed(1) + '" stroke="#eaecf0"/>'
      + '<text x="' + (padL - 6) + '" y="' + (y + 4).toFixed(1) + '" font-size="10" text-anchor="end" fill="#475467">' + val + '</text>';
  }}
  svg += poly(stats.map(s => s.total), '#175cd3')
    + poly(stats.map(s => s.critHigh), '#b42318')
    + poly(stats.map(s => s.kev), '#dc6803');
  snaps.forEach((s, i) => {{
    const x = xOf(i), st = stats[i];
    svg += '<circle cx="' + x.toFixed(1) + '" cy="' + yOf(st.total).toFixed(1) + '" r="3.5" fill="#175cd3"/>'
      + '<circle cx="' + x.toFixed(1) + '" cy="' + yOf(st.critHigh).toFixed(1) + '" r="3.5" fill="#b42318"/>'
      + '<circle cx="' + x.toFixed(1) + '" cy="' + yOf(st.kev).toFixed(1) + '" r="3.5" fill="#dc6803"/>'
      + '<text x="' + x.toFixed(1) + '" y="' + (H - 22) + '" font-size="10" text-anchor="middle" fill="#101828">t' + i + '</text>'
      + '<text x="' + x.toFixed(1) + '" y="' + (H - 8) + '" font-size="9" text-anchor="middle" fill="#475467">' + esc(String(s.assessment_id).slice(0,14)) + '</text>';
  }});
  svg += '<text x="' + padL + '" y="14" font-size="10" fill="#175cd3">&#9679; ' + esc(L.total) + '</text>'
    + '<text x="' + (padL + 90) + '" y="14" font-size="10" fill="#b42318">&#9679; ' + esc(L.history_crit_high) + '</text>'
    + '<text x="' + (padL + 210) + '" y="14" font-size="10" fill="#dc6803">&#9679; ' + esc(L.history_kev_count) + '</text></svg>';
  return svg;
}}
function computeLifecycle(snaps) {{
  const seen = new Map();
  snaps.forEach((s, i) => {{
    (s.findings || []).forEach((f, idx) => {{
      const fid = String(f.finding_id || ('idx-' + idx));
      const arr = seen.get(fid) || [];
      if (!arr.includes(i)) arr.push(i);
      seen.set(fid, arr);
    }});
  }});
  const last = snaps.length - 1;
  let persistent = 0, newlyAdded = 0, resolved = 0, reopened = 0;
  seen.forEach(idxs => {{
    const inLast = idxs.includes(last);
    const inFirst = idxs.includes(0);
    let gaps = false;
    for (let k = 1; k < idxs.length; k++) if (idxs[k] - idxs[k - 1] > 1) gaps = true;
    if (gaps && inLast) reopened++;
    else if (inFirst && inLast && idxs.length === snaps.length) persistent++;
    else if (!inLast) resolved++;
    else newlyAdded++;
  }});
  return {{persistent, newlyAdded, resolved, reopened}};
}}
function renderHistorySection() {{
  const snaps = allSnapshots();
  let out = '<div class="history-box"><h2>' + esc(L.history_heading) + '</h2>'
    + '<div style="display:flex;flex-wrap:wrap;gap:.6rem;align-items:end" class="no-print">'
    + '<label class="fld" style="max-width:460px"><span>' + esc(L.history_load_label) + '</span>'
    + '<input type="file" id="history-files" accept=".json" multiple></label>'
    + '<button type="button" id="history-clear" class="btn">' + esc(L.history_clear) + '</button></div>';
  if (snaps.length < 2) {{
    return out + '<p class="sub" style="margin-top:.75rem">' + esc(L.history_no_extra) + '</p></div>';
  }}
  const lc = computeLifecycle(snaps);
  out += '<div style="margin-top:.85rem">' + renderHistoryTrendSvg(snaps) + '</div>'
    + '<div class="diff-kpis">'
    + '<div class="kpi"><div class="num">' + lc.persistent + '</div><div>' + esc(L.history_persistent) + '</div></div>'
    + '<div class="kpi"><div class="num" style="color:#027a48">+' + lc.newlyAdded + '</div><div>' + esc(L.history_new) + '</div></div>'
    + '<div class="kpi"><div class="num" style="color:#1570ef">' + lc.resolved + '</div><div>' + esc(L.history_resolved) + '</div></div>'
    + '<div class="kpi"><div class="num" style="color:#b42318">' + lc.reopened + '</div><div>' + esc(L.history_reopened) + '</div></div>'
    + '</div>'
    + '<h3>' + esc(L.history_transitions) + '</h3><div class="scroll"><table><thead><tr>'
    + '<th>' + esc(L.history_snapshot) + '</th><th>' + esc(L.total) + '</th><th>' + esc(L.history_crit_high) + '</th><th>' + esc(L.history_kev_count) + '</th><th>' + esc(L.history_overdue_count) + '</th><th>+' + esc(L.diff_added) + '</th><th>-' + esc(L.diff_removed) + '</th><th>~' + esc(L.diff_changed) + '</th><th>=</th></tr></thead><tbody>';
  for (let i = 0; i < snaps.length; i++) {{
    const s = snaps[i], st = snapStats(s);
    const label = 't' + i + ' (' + s.assessment_id + ')';
    let a = '-', r = '-', c = '-', u = '-';
    if (i > 0) {{
      const d = computeDiff(s.findings, snaps[i - 1]);
      a = '+' + d.added.length;
      r = '-' + d.removed.length;
      c = String(d.changed.length);
      u = String(d.unchanged_count);
    }}
    out += '<tr><td><strong>' + esc(label) + '</strong>' + (s.created_at ? '<div class="sub">' + esc(s.created_at) + '</div>' : '') + '</td>'
      + '<td>' + st.total + '</td><td>' + st.critHigh + '</td><td>' + st.kev + '</td><td>' + st.overdue + '</td>'
      + '<td>' + a + '</td><td>' + r + '</td><td>' + c + '</td><td>' + u + '</td></tr>';
  }}
  return out + '</tbody></table></div></div>';
}}
function fmtBytes(raw) {{
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1048576).toFixed(1) + ' MB';
}}
function inferArtifactCategory(a) {{
  if (a.category) return String(a.category).toLowerCase();
  const p = String(a.path || '').toLowerCase();
  const ext = p.includes('.') ? p.split('.').pop() : '';
  if ((p.includes('attack-graph') || p.includes('attack_graph') || p.includes('graph') || p.includes('grafo')) && ['html','svg','mmd','json'].includes(ext)) return 'graph';
  if (p.includes('pareto') || p.includes('heatmap') || p.includes('scatter') || p.includes('funnel') || p.includes('donut') || p.includes('chart') || p.includes('grafico') || ext === 'svg') return 'chart';
  if (['pdf','docx','md','txt'].includes(ext) || p.includes('report') || p.includes('informe')) return 'report';
  if (['yml','yaml','yar','yara','rules'].includes(ext) || p.includes('regla') || p.includes('rule')) return 'rules';
  if (['json','jsonl','csv','sarif','xml'].includes(ext)) return 'data';
  return 'other';
}}
function renderArtifacts() {{
  const panel = document.querySelector('#artifacts-panel');
  const artifacts = Array.isArray(STATE.artifacts) ? STATE.artifacts : [];
  const tabBtn = document.querySelector('#tab-artifacts');
  if (tabBtn) tabBtn.textContent = L.artifacts_tab + ' (' + artifacts.length + ')';
  const hdrBadges = document.querySelector('#hdr-badges');
  if (hdrBadges && !hdrBadges.querySelector('[data-quick-art]')) {{
    const quick = artifacts.filter(a => /(?:case-bundle\.zip|brief\.(?:txt|md)|report\.pdf|retest\.html|deck\.html)$/i.test(String(a.path || ''))).slice(0, 3);
    quick.forEach(q => {{
      const link = document.createElement('a');
      link.href = String(q.path || '#');
      link.target = '_blank';
      link.rel = 'noopener';
      link.className = 'btn art-open-btn no-print';
      link.setAttribute('data-quick-art', '1');
      link.textContent = String(q.label || q.path || '');
      hdrBadges.appendChild(link);
    }});
  }}
  if (!artifacts.length) {{
    panel.innerHTML = '<h2>' + esc(L.case_artifacts) + '</h2><p class="sub">' + esc(L.artifacts_empty) + '</p>';
    return;
  }}
  const catNames = {{
    report: L.art_cat_report,
    graph: L.art_cat_graph,
    chart: L.art_cat_chart,
    data: L.art_cat_data,
    rules: L.art_cat_rules,
    other: L.art_cat_other
  }};
  const catOrder = ['report', 'graph', 'chart', 'data', 'rules', 'other'];
  const normalized = artifacts.map(a => {{
    const p = String(a.path || '');
    const ext = String(a.ext || (p.includes('.') ? p.split('.').pop() : '')).toLowerCase();
    return {{
      path: p,
      label: String(a.label || p),
      category: inferArtifactCategory(a),
      ext,
      size_bytes: a.size_bytes || '',
      description: String(a.description || ''),
      sha256: String(a.sha256 || ''),
      stale: String(a.stale || 'false') === 'true'
    }};
  }});
  const catsPresent = catOrder.filter(c => normalized.some(x => x.category === c));
  const chips = ['<button type="button" class="art-chip active" data-art-cat="all" aria-pressed="true">' + esc(L.all) + ' (' + normalized.length + ')</button>']
    .concat(catsPresent.map(c => {{
      const cnt = normalized.filter(x => x.category === c).length;
      return '<button type="button" class="art-chip" data-art-cat="' + esc(c) + '" aria-pressed="false">' + esc(catNames[c] || c) + ' (' + cnt + ')</button>';
    }})).join('');
  panel.innerHTML = '<div class="art-head"><h2>' + esc(L.case_artifacts) + ' (' + normalized.length + ')</h2>'
    + '<input type="search" id="art-search" class="art-search" placeholder="' + esc(L.artifacts_search) + '" aria-label="' + esc(L.artifacts_search) + '">'
    + '</div>'
    + '<div class="art-chips" role="group" aria-label="' + esc(L.case_artifacts) + '">' + chips + '</div>'
    + '<div id="art-groups"></div>';

  let activeCat = 'all';
  let query = '';
  const drawGroups = () => {{
    const q = query.trim().toLowerCase();
    const filtered = normalized.filter(x =>
      (activeCat === 'all' || x.category === activeCat) &&
      (!q || x.label.toLowerCase().includes(q) || x.path.toLowerCase().includes(q) || x.ext.includes(q) || x.description.toLowerCase().includes(q))
    );
    const holder = panel.querySelector('#art-groups');
    if (!filtered.length) {{
      holder.innerHTML = '<p class="sub">' + esc(L.artifacts_empty) + '</p>';
      return;
    }}
    let htmlOut = '';
    for (const c of catOrder) {{
      const group = filtered.filter(x => x.category === c);
      if (!group.length) continue;
      htmlOut += '<div class="art-group"><h3 class="art-group-title">' + esc(catNames[c] || c) + '</h3><div class="art-grid">';
      for (const a of group) {{
        const extBadge = a.ext ? '<span class="art-badge">' + esc(a.ext.toUpperCase()) + '</span>' : '';
        const sz = fmtBytes(a.size_bytes);
        const hashBadge = a.sha256 ? '<button type="button" class="art-hash" data-copy-hash="' + esc(a.sha256) + '" title="SHA-256">#' + esc(a.sha256) + '</button>' : '';
        const staleBadge = a.stale ? '<span class="art-stale">Desactualizado</span>' : '';
        const canPreview = ['svg', 'html', 'htm', 'md', 'txt', 'json', 'csv', 'yml', 'yaml'].includes(a.ext);
        const previewBtn = canPreview
          ? '<button type="button" class="btn art-preview-btn" data-preview-ext="' + esc(a.ext) + '" data-preview-path="' + esc(a.path) + '" data-preview-title="' + esc(a.label) + '">' + esc(L.artifacts_preview) + '</button>'
          : '';
        htmlOut += '<article class="art-card">'
          + '<div class="art-card-top">' + extBadge + (sz ? '<span class="art-size">' + esc(sz) + '</span>' : '') + '</div>'
          + '<div class="art-card-title" title="' + esc(a.path) + '">' + esc(a.label) + '</div>'
          + (a.description ? '<div class="art-card-desc">' + esc(a.description) + '</div>' : '')
          + '<div class="art-meta-row">' + hashBadge + staleBadge + '</div>'
          + '<div class="art-card-path">' + esc(a.path) + '</div>'
          + '<div class="art-card-actions">'
          + '<a class="btn art-open-btn" href="' + esc(a.path) + '" target="_blank" rel="noopener">' + esc(L.artifacts_open) + '</a>'
          + previewBtn
          + '</div></article>';
      }}
      htmlOut += '</div></div>';
    }}
    holder.innerHTML = htmlOut;
    holder.querySelectorAll('[data-copy-hash]').forEach(hb => {{
      hb.addEventListener('click', () => {{
        const val = hb.dataset.copyHash || '';
        if (navigator.clipboard) navigator.clipboard.writeText(val).catch(() => {{}});
        const prev = hb.textContent;
        hb.textContent = '✓ ' + val;
        setTimeout(() => {{ hb.textContent = prev; }}, 1200);
      }});
    }});
    holder.querySelectorAll('.art-preview-btn').forEach(btn => {{
      btn.addEventListener('click', async () => {{
        const dlg = document.querySelector('#artifact-preview-dialog');
        if (!dlg) return;
        const p = btn.dataset.previewPath || '';
        const ext = (btn.dataset.previewExt || '').toLowerCase();
        const frame = dlg.querySelector('#art-dlg-frame');
        const pre = dlg.querySelector('#art-dlg-pre');
        const copyBtn = dlg.querySelector('#art-dlg-copy');
        dlg.querySelector('#art-dlg-title').textContent = btn.dataset.previewTitle || p;
        dlg.querySelector('#art-dlg-open').setAttribute('href', p || '#');
        const isText = ['md', 'txt', 'json', 'csv', 'yml', 'yaml'].includes(ext);
        if (isText && pre && frame) {{
          try {{
            const resp = await fetch(p);
            if (!resp.ok) throw new Error('fetch');
            const text = await resp.text();
            pre.textContent = text;
            pre.classList.remove('hidden');
            frame.classList.add('hidden');
            frame.setAttribute('src', 'about:blank');
            if (copyBtn) {{
              copyBtn.classList.remove('hidden');
              copyBtn.onclick = () => {{ if (navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {{}}); }};
            }}
          }} catch (e) {{
            pre.classList.add('hidden');
            if (copyBtn) copyBtn.classList.add('hidden');
            frame.classList.remove('hidden');
            frame.setAttribute('src', p);
          }}
        }} else {{
          if (pre) pre.classList.add('hidden');
          if (copyBtn) copyBtn.classList.add('hidden');
          if (frame) {{
            frame.classList.remove('hidden');
            frame.setAttribute('src', p);
          }}
        }}
        if (typeof dlg.showModal === 'function') dlg.showModal();
        else dlg.setAttribute('open', 'open');
      }});
    }});
  }};
  panel.querySelectorAll('.art-chip').forEach(chip => {{
    chip.addEventListener('click', () => {{
      activeCat = chip.dataset.artCat || 'all';
      panel.querySelectorAll('.art-chip').forEach(x => {{
        const isAct = x === chip;
        x.classList.toggle('active', isAct);
        x.setAttribute('aria-pressed', String(isAct));
      }});
      drawGroups();
    }});
  }});
  const searchEl = panel.querySelector('#art-search');
  if (searchEl) searchEl.addEventListener('input', () => {{ query = searchEl.value || ''; drawGroups(); }});
  if (tabBtn) tabBtn.addEventListener('click', () => panel.scrollIntoView({{behavior: 'smooth', block: 'start'}}));
  const dlgClose = document.querySelector('#art-dlg-close');
  const dlg = document.querySelector('#artifact-preview-dialog');
  if (dlgClose && dlg) dlgClose.addEventListener('click', () => {{
    dlg.querySelector('#art-dlg-frame').setAttribute('src', 'about:blank');
    if (typeof dlg.close === 'function') dlg.close();
    else dlg.removeAttribute('open');
  }});
  drawGroups();
}}
function renderGraph() {{
  const panel = document.querySelector('#graph-panel');
  const g = STATE.graph;
  if (!g || g.kind === 'empty') {{ panel.innerHTML = ''; return; }}
  if (g.kind === 'mermaid') {{
    const nodes = g.nodes || [], edges = g.edges || [];
    const cols = Math.max(1, Math.min(4, nodes.length));
    const boxW = 190, boxH = 44, gapX = 60, gapY = 44, pad = 24;
    const rows = Math.max(1, Math.ceil(nodes.length / cols));
    const W = pad * 2 + cols * boxW + (cols - 1) * gapX;
    const H = pad * 2 + rows * boxH + (rows - 1) * gapY;
    const pos = {{}};
    nodes.forEach((n, i) => {{
      const r = Math.floor(i / cols), c = i % cols;
      pos[n.id] = {{x: pad + c * (boxW + gapX), y: pad + r * (boxH + gapY)}};
    }});
    let svg = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(L.graph_section) + '"><defs><marker id="arr" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0,8 3,0 6" fill="#475467"/></marker></defs>';
    edges.forEach(e => {{
      const a = pos[e.from], b = pos[e.to];
      if (!a || !b) return;
      const x1 = a.x + boxW, y1 = a.y + boxH / 2, x2 = b.x, y2 = b.y + boxH / 2;
      svg += '<line x1="' + x1 + '" y1="' + y1 + '" x2="' + x2 + '" y2="' + y2 + '" stroke="#475467" stroke-width="1.5" marker-end="url(#arr)"/>';
      if (e.relationship) svg += '<text x="' + ((x1+x2)/2) + '" y="' + ((y1+y2)/2 - 4) + '" font-size="10" text-anchor="middle" fill="#475467">' + esc(e.relationship) + '</text>';
    }});
    nodes.forEach(n => {{
      const p = pos[n.id];
      svg += '<rect x="' + p.x + '" y="' + p.y + '" width="' + boxW + '" height="' + boxH + '" rx="6" fill="#eff8ff" stroke="#175cd3" stroke-width="1.5"/>'
        + '<text x="' + (p.x + boxW / 2) + '" y="' + (p.y + boxH / 2 + 4) + '" font-size="11" font-weight="600" text-anchor="middle" fill="#101828">' + esc(n.label.slice(0,26)) + '</text>';
    }});
    svg += '</svg>';
    panel.innerHTML = '<h2>' + esc(L.graph_section) + '</h2>' + svg;
  }} else if (g.kind === 'text') {{
    panel.innerHTML = '<h2>' + esc(L.graph_section) + '</h2><pre>' + esc(g.text) + '</pre>';
  }}
}}
function switchTab(tab) {{
  currentTab = tab;
  ['simple','technical','diff','graph'].forEach(t => {{
    const btn = document.querySelector('#tab-' + t);
    if (btn) btn.setAttribute('aria-pressed', String(t === tab));
  }});
  const showTable = tab === 'simple' || tab === 'technical';
  document.querySelector('#view').classList.toggle('hidden', !showTable);
  document.querySelector('#filters-card').classList.toggle('hidden', !showTable);
  document.querySelector('#charts-section').classList.toggle('hidden', !showTable);
  document.querySelector('#diff-panel').classList.toggle('hidden', tab !== 'diff');
  document.querySelector('#graph-panel').classList.toggle('hidden', tab !== 'graph');
  if (showTable) renderTable(tab === 'technical');
  if (tab === 'diff') renderDiff();
  if (tab === 'graph') renderGraph();
}}
async function loadTriage() {{
  if (STATE.serve_mode) {{
    try {{
      const r = await fetch('/api/triage');
      if (r.ok) {{
        const data = await r.json();
        triageMap = data.decisions || {{}};
      }}
    }} catch (e) {{}}
  }} else {{
    try {{
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) triageMap = JSON.parse(saved) || {{}};
    }} catch (e) {{}}
  }}
}}
function downloadBlob(content, filename, mime) {{
  const blob = new Blob([content], {{type: mime}});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}}
function exportTriage() {{
  downloadBlob(
    JSON.stringify({{assessment_id: STATE.meta.assessment_id, exported_at: new Date().toISOString(), decisions: triageMap}}, null, 2),
    (STATE.meta.assessment_id || 'loto') + '.triage.json',
    'application/json'
  );
}}
function exportFilteredJson() {{
  const rows = filteredFindings().map(f => Object.assign({{}}, f, {{
    effective_owner: effectiveOwner(f),
    effective_sla_state: effectiveSlaState(f),
    triage: triageMap[f.finding_id] || null
  }}));
  downloadBlob(
    JSON.stringify({{
      assessment_id: STATE.meta.assessment_id,
      exported_at: new Date().toISOString(),
      filters: activeFilters(),
      total_findings: STATE.findings.length,
      filtered_count: rows.length,
      findings: rows
    }}, null, 2),
    (STATE.meta.assessment_id || 'loto') + '.filtered.json',
    'application/json'
  );
}}
function csvCell(v) {{
  const s = String(v ?? '');
  return /[",\\n\\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}}
function exportFilteredCsv() {{
  const cols = ['finding_id','title','severity','status','confidence','kev_status','asset','owner','sla_due_date','sla_state','frameworks','cve_ids','cwe_ids','triage_decision','triage_owner','triage_notes'];
  const lines = [cols.join(',')];
  filteredFindings().forEach(f => {{
    const tr = triageMap[f.finding_id] || {{}};
    const row = [
      f.finding_id, f.title, f.severity, f.status, f.confidence, f.kev_status,
      f.asset || '', effectiveOwner(f), f.sla_due_date || '', effectiveSlaState(f),
      (f.compliance_frameworks || []).join('; '),
      (f.cve_ids || []).join('; '), (f.cwe_ids || []).join('; '),
      tr.decision || '', tr.owner || '', tr.notes || ''
    ];
    lines.push(row.map(csvCell).join(','));
  }});
  downloadBlob('\uFEFF' + lines.join('\\r\\n'), (STATE.meta.assessment_id || 'loto') + '.filtered.csv', 'text/csv;charset=utf-8');
}}
initHeader();
renderArtifacts();
initFilters();
document.querySelector('#tab-simple').onclick = () => switchTab('simple');
document.querySelector('#tab-technical').onclick = () => switchTab('technical');
document.querySelector('#tab-diff').onclick = () => switchTab('diff');
document.querySelector('#tab-graph').onclick = () => switchTab('graph');
document.querySelector('#btn-export-triage').onclick = exportTriage;
const THEME_KEY = 'loto-theme';
function applyTheme(mode) {{
  const btn = document.querySelector('#btn-theme');
  if (mode === 'dark' || mode === 'light') {{
    document.documentElement.setAttribute('data-theme', mode);
    if (btn) btn.textContent = mode === 'dark' ? L.theme_light : L.theme_toggle;
  }}
}}
try {{ applyTheme(localStorage.getItem(THEME_KEY)); }} catch (e) {{}}
const themeBtn = document.querySelector('#btn-theme');
if (themeBtn) {{
  themeBtn.onclick = () => {{
    const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
    const next = cur === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    try {{ localStorage.setItem(THEME_KEY, next); }} catch (e) {{}}
  }};
}}
document.querySelector('#btn-export-filtered-json').onclick = exportFilteredJson;
document.querySelector('#btn-export-filtered-csv').onclick = exportFilteredCsv;
FILTER_SELS.forEach(sel => {{
  const el = document.querySelector(sel);
  if (!el) return;
  el.addEventListener('input', () => renderTable(currentTab === 'technical'));
  el.addEventListener('change', () => renderTable(currentTab === 'technical'));
}});
document.querySelector('#f-clear').onclick = () => {{
  FILTER_SELS.forEach(sel => {{ const el = document.querySelector(sel); if (el) el.value = ''; }});
  renderTable(currentTab === 'technical');
}};
// --- Executive KPIs, Compliance Panel, Import Triage, URL Hash Filters & Detail Dialog ---
(function initDashboardEnhancements() {{
  const findings = Array.isArray(STATE.findings) ? STATE.findings : [];
  const kpiBar = document.querySelector('#kpi-bar');
  const compPanel = document.querySelector('#compliance-panel');
  const dirtyBadge = document.querySelector('#triage-dirty-badge');
  const importBtn = document.querySelector('#btn-import-triage');
  const importInput = document.querySelector('#input-import-triage');
  const fdDlg = document.querySelector('#finding-detail-dialog');

  function setDirty(flag) {{
    if (dirtyBadge) dirtyBadge.classList.toggle('show', Boolean(flag));
  }}

  function renderExecKpis() {{
    if (!kpiBar) return;
    const total = findings.length;
    const critHigh = findings.filter(f => ['critical','high'].includes(String(f.severity || '').toLowerCase())).length;
    const kev = findings.filter(f => ['listed','true','yes','active'].includes(String(f.kev_status || '').toLowerCase())).length;
    const overdue = findings.filter(f => String(f.sla_state || '').toLowerCase() === 'overdue').length;
    const pending = findings.filter(f => {{
      const rec = triageMap[f.finding_id];
      return !rec || !rec.decision || rec.decision === 'pending';
    }}).length;
    kpiBar.innerHTML =
      '<button type="button" class="exec-kpi" data-kpi="all"><strong>' + total + '</strong><span>Total</span></button>'
      + '<button type="button" class="exec-kpi crit" data-kpi="crithigh"><strong>' + critHigh + '</strong><span>Críticos / Altos</span></button>'
      + '<button type="button" class="exec-kpi crit" data-kpi="kev"><strong>' + kev + '</strong><span>KEV</span></button>'
      + '<button type="button" class="exec-kpi warn" data-kpi="overdue"><strong>' + overdue + '</strong><span>SLA vencidos</span></button>'
      + '<button type="button" class="exec-kpi" data-kpi="pending"><strong>' + pending + '</strong><span>Triage pendiente</span></button>';
    kpiBar.querySelectorAll('[data-kpi]').forEach(btn => {{
      btn.addEventListener('click', () => {{
        const mode = btn.dataset.kpi;
        FILTER_SELS.forEach(s => {{ const el = document.querySelector(s); if (el) el.value = ''; }});
        if (mode === 'crithigh') {{ const s = document.querySelector('#f-severity'); if (s) s.value = 'critical+high'; }}
        if (mode === 'kev') {{ const s = document.querySelector('#f-kev'); if (s) s.value = 'listed'; }}
        if (mode === 'overdue') {{ const s = document.querySelector('#f-sla'); if (s) s.value = 'overdue'; }}
        renderTable(currentTab === 'technical');
        syncHash();
      }});
    }});
  }}

  function renderCompliance() {{
    if (!compPanel) return;
    const map = {{}};
    findings.forEach(f => {{
      const fws = Array.isArray(f.compliance_frameworks) ? f.compliance_frameworks : (Array.isArray(f.frameworks) ? f.frameworks : []);
      fws.forEach(raw => {{
        const name = String(raw || '').trim();
        if (!name) return;
        if (!map[name]) map[name] = {{ total: 0, done: 0 }};
        map[name].total += 1;
        if (['remediated','closed','mitigated','resolved'].includes(String(f.status || '').toLowerCase())) map[name].done += 1;
      }});
    }});
    const keys = Object.keys(map).sort();
    if (!keys.length) {{ compPanel.classList.add('hidden'); return; }}
    compPanel.classList.remove('hidden');
    compPanel.innerHTML = '<h2>Cumplimiento y marcos</h2><div class="comp-grid">'
      + keys.map(k => {{
        const pct = Math.round((map[k].done / Math.max(1, map[k].total)) * 100);
        return '<div class="comp-item"><strong>' + esc(k) + '</strong> <span class="sub">(' + map[k].done + '/' + map[k].total + ' · ' + pct + '%)</span>'
          + '<div class="comp-bar"><div class="comp-fill" style="width:' + pct + '%"></div></div></div>';
      }}).join('') + '</div>';
  }}

  function syncHash() {{
    const p = new URLSearchParams();
    FILTER_SELS.forEach(sel => {{
      const el = document.querySelector(sel);
      if (el && el.value) p.set(sel.replace('#', ''), el.value);
    }});
    const q = p.toString();
    try {{ history.replaceState(null, '', q ? '#' + q : location.pathname + location.search); }} catch (e) {{}}
  }}

  function loadHash() {{
    const raw = (location.hash || '').replace(/^#/, '');
    if (!raw || !raw.includes('=')) return;
    const p = new URLSearchParams(raw);
    FILTER_SELS.forEach(sel => {{
      const key = sel.replace('#', '');
      const el = document.querySelector(sel);
      if (el && p.has(key)) el.value = p.get(key) || '';
    }});
  }}

  FILTER_SELS.forEach(sel => {{
    const el = document.querySelector(sel);
    if (el) el.addEventListener('change', syncHash);
  }});

  if (importBtn && importInput) {{
    importBtn.addEventListener('click', () => importInput.click());
    importInput.addEventListener('change', async () => {{
      const file = importInput.files && importInput.files[0];
      if (!file) return;
      try {{
        const parsed = JSON.parse(await file.text());
        const map = parsed && parsed.triage ? parsed.triage : parsed;
        if (map && typeof map === 'object') {{
          Object.assign(triageMap, map);
          try {{ localStorage.setItem(STORAGE_KEY, JSON.stringify(triageMap)); }} catch (e) {{}}
          setDirty(false);
          renderExecKpis();
          renderTable(currentTab === 'technical');
        }}
      }} catch (e) {{}}
      importInput.value = '';
    }});
  }}
  document.addEventListener('click', e => {{
    if (e.target && e.target.classList && e.target.classList.contains('tr-save')) setDirty(true);
    if (e.target && e.target.id === 'btn-export-triage') setDirty(false);
  }});

  const view = document.querySelector('#view');
  if (view && fdDlg) {{
    view.addEventListener('dblclick', e => {{
      const tr = e.target && e.target.closest ? e.target.closest('tr') : null;
      if (!tr) return;
      const code = tr.querySelector('code');
      const fid = code ? code.textContent.trim() : '';
      const f = findings.find(x => String(x.finding_id || '') === fid);
      if (!f) return;
      const summary = [
        'ID: ' + (f.finding_id || ''),
        'Título: ' + (f.title || ''),
        'Severidad: ' + (f.severity || '') + ' | CVSS: ' + (f.cvss_score ?? 'N/A') + ' | EPSS: ' + (f.epss_score ?? 'N/A'),
        'Estado: ' + (f.status || '') + ' | KEV: ' + (f.kev_status || ''),
        'Activo: ' + (f.asset || '') + ' | Responsable: ' + (f.owner || '') + ' | SLA: ' + (f.sla_due_date || ''),
        'CWE: ' + (Array.isArray(f.cwe_ids) ? f.cwe_ids.join(', ') : ''),
        'Evidencia: ' + (f.evidence || ''),
        'Recomendación: ' + (Array.isArray(f.recommendations) ? f.recommendations.join(' | ') : (f.recommendations || ''))
      ].join('\\n');
      fdDlg.querySelector('#fd-dlg-title').textContent = (f.finding_id || '') + ' — ' + (f.title || '');
      fdDlg.querySelector('#fd-dlg-pre').textContent = summary;
      fdDlg.querySelector('#fd-dlg-copy').onclick = () => {{ if (navigator.clipboard) navigator.clipboard.writeText(summary).catch(() => {{}}); }};
      if (typeof fdDlg.showModal === 'function') fdDlg.showModal();
      else fdDlg.setAttribute('open', 'open');
    }});
    fdDlg.querySelector('#fd-dlg-close').onclick = () => {{
      if (typeof fdDlg.close === 'function') fdDlg.close();
      else fdDlg.removeAttribute('open');
    }};
  }}

  loadTriage().then(() => {{
    initFilters();
    loadHash();
    renderExecKpis();
    renderCompliance();
    switchTab('simple');
    const fdParam = new URLSearchParams((location.hash || '').replace(/^#/, '')).get('finding');
    if (fdParam && fdDlg) {{
      const match = findings.find(x => String(x.finding_id || '') === fdParam);
      if (match) {{
        const summary = [
          'ID: ' + (match.finding_id || ''),
          'Título: ' + (match.title || ''),
          'Severidad: ' + (match.severity || '') + ' | CVSS: ' + (match.cvss_score ?? 'N/A') + ' | EPSS: ' + (match.epss_score ?? 'N/A'),
          'Estado: ' + (match.status || '') + ' | KEV: ' + (match.kev_status || ''),
          'Activo: ' + (match.asset || '') + ' | Responsable: ' + (match.owner || '') + ' | SLA: ' + (match.sla_due_date || '')
        ].join('\\n');
        fdDlg.querySelector('#fd-dlg-title').textContent = (match.finding_id || '') + ' — ' + (match.title || '');
        fdDlg.querySelector('#fd-dlg-pre').textContent = summary;
        if (typeof fdDlg.showModal === 'function') fdDlg.showModal();
        else fdDlg.setAttribute('open', 'open');
      }}
    }}
  }});
  document.addEventListener('keydown', e => {{
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {{
      const s = document.querySelector('#f-search');
      if (s) {{ e.preventDefault(); s.focus(); }}
    }} else if (e.key === '/' && document.activeElement && !['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)) {{
      const s = document.querySelector('#f-search');
      if (s) {{ e.preventDefault(); s.focus(); }}
    }} else if (e.key === 'Escape') {{
      const fr = document.querySelector('#art-dlg-frame');
      if (fr) fr.setAttribute('src', 'about:blank');
    }}
  }});
}})();

// --- Offline Analyst Triage Workbench (localStorage + Audience Switcher + Multi-Snapshot SVG Trend) ---
(function initWorkbench() {{
  const WB_KEY = 'loto-workbench-' + (STATE.meta.assessment_id || 'default');
  let wbOverrides = {{}};
  try {{ wbOverrides = JSON.parse(localStorage.getItem(WB_KEY) || '{{}}') || {{}}; }} catch (e) {{ wbOverrides = {{}}; }}
  function saveWb() {{ try {{ localStorage.setItem(WB_KEY, JSON.stringify(wbOverrides)); }} catch (e) {{}} }}
  function applyWbToState() {{
    STATE.findings.forEach(f => {{
      const o = wbOverrides[f.finding_id];
      if (!o) return;
      if (o.status) f.status = o.status;
      if (o.owner !== undefined) f.owner = o.owner;
      if (o.sla_due !== undefined) f.sla_due_date = o.sla_due;
      if (o.ssvc_override) f.ssvc_decision = o.ssvc_override;
      if (o.vex_status) f.vex_status = o.vex_status;
      if (o.vex_justification !== undefined) f.vex_justification = o.vex_justification;
    }});
  }}
  applyWbToState();

  const panel = document.createElement('section');
  panel.id = 'loto-workbench-panel';
  panel.style.cssText = 'margin:16px 24px;padding:14px 16px;border:1px solid #cbd5e1;border-radius:10px;background:rgba(148,163,184,0.08);';
  panel.innerHTML = ''
    + '<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:10px;">'
    + '<strong>Workbench de Triaje Offline (localStorage)</strong>'
    + '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">'
    + '<label style="font-size:12px;">Audiencia: '
    + '<select id="wb-audience"><option value="soc">SOC / Técnica</option><option value="executive">Ejecutiva</option><option value="dev">Ingeniería</option><option value="auditor">Auditoría (incl. VEX)</option></select></label>'
    + '<button type="button" id="wb-export-json">Exportar assessment.json</button>'
    + '<button type="button" id="wb-export-vex">Exportar OpenVEX</button>'
    + '<button type="button" id="wb-reset">Limpiar overrides</button>'
    + '</div></div>'
    + '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;align-items:end;margin-bottom:10px;">'
    + '<label style="font-size:12px;">Hallazgo<select id="wb-finding-id" style="width:100%;"></select></label>'
    + '<label style="font-size:12px;">Estado<select id="wb-status" style="width:100%;"><option value="open">open</option><option value="in_progress">in_progress</option><option value="mitigated">mitigated</option><option value="accepted">accepted</option><option value="closed">closed</option></select></label>'
    + '<label style="font-size:12px;">Owner<input id="wb-owner" type="text" placeholder="equipo-soc" style="width:100%;"></label>'
    + '<label style="font-size:12px;">SLA Due<input id="wb-sla" type="date" style="width:100%;"></label>'
    + '<label style="font-size:12px;">SSVC Override<select id="wb-ssvc" style="width:100%;"><option value="">(auto)</option><option value="Act">Act</option><option value="Attend">Attend</option><option value="Track*">Track*</option><option value="Track">Track</option></select></label>'
    + '<label style="font-size:12px;">Estado VEX<select id="wb-vex" style="width:100%;"><option value="">(ninguno)</option><option value="affected">affected</option><option value="not_affected">not_affected</option><option value="fixed">fixed</option><option value="under_investigation">under_investigation</option></select></label>'
    + '<label style="font-size:12px;">Justificación VEX<input id="wb-vex-note" type="text" placeholder="component_not_present / mitigación" style="width:100%;"></label>'
    + '<button type="button" id="wb-save">Guardar cambio</button>'
    + '</div>'
    + '<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;border-top:1px solid rgba(148,163,184,0.35);padding-top:10px;">'
    + '<label style="font-size:12px;"><strong>Evolución temporal (cargar varios assessment.json):</strong> <input id="wb-snapshots" type="file" accept=".json" multiple></label>'
    + '<span id="wb-snapshot-summary" style="font-size:12px;opacity:0.85;"></span>'
    + '</div>'
    + '<div id="wb-trend-chart" style="margin-top:8px;"></div>';

  const host = document.querySelector('main') || document.body;
  host.insertBefore(panel, host.firstChild);

  const selFinding = panel.querySelector('#wb-finding-id');
  STATE.findings.forEach(f => {{
    const opt = document.createElement('option');
    opt.value = f.finding_id;
    opt.textContent = f.finding_id + ' — ' + String(f.title || '').slice(0, 48);
    selFinding.appendChild(opt);
  }});
  function syncForm() {{
    const fid = selFinding.value;
    const f = STATE.findings.find(x => x.finding_id === fid) || {{}};
    const o = wbOverrides[fid] || {{}};
    panel.querySelector('#wb-status').value = o.status || f.status || 'open';
    panel.querySelector('#wb-owner').value = o.owner ?? f.owner ?? '';
    panel.querySelector('#wb-sla').value = o.sla_due ?? f.sla_due_date ?? '';
    panel.querySelector('#wb-ssvc').value = o.ssvc_override || f.ssvc_decision || '';
    panel.querySelector('#wb-vex').value = o.vex_status || f.vex_status || '';
    panel.querySelector('#wb-vex-note').value = o.vex_justification ?? f.vex_justification ?? '';
  }}
  selFinding.addEventListener('change', syncForm);
  syncForm();

  panel.querySelector('#wb-save').onclick = () => {{
    const fid = selFinding.value;
    if (!fid) return;
    wbOverrides[fid] = {{
      status: panel.querySelector('#wb-status').value,
      owner: panel.querySelector('#wb-owner').value.trim(),
      sla_due: panel.querySelector('#wb-sla').value,
      ssvc_override: panel.querySelector('#wb-ssvc').value,
      vex_status: panel.querySelector('#wb-vex').value,
      vex_justification: panel.querySelector('#wb-vex-note').value.trim(),
      updated_at: new Date().toISOString()
    }};
    saveWb();
    applyWbToState();
    renderTable(currentTab === 'technical');
  }};

  panel.querySelector('#wb-audience').onchange = (ev) => {{
    const aud = ev.target.value;
    if (aud === 'executive') switchTab('simple');
    else if (aud === 'dev') switchTab('technical');
    else if (aud === 'auditor') switchTab('technical');
    else switchTab('simple');
  }};

  panel.querySelector('#wb-export-json').onclick = () => {{
    downloadBlob(JSON.stringify({{ meta: STATE.meta, findings: STATE.findings, workbench_overrides: wbOverrides }}, null, 2), (STATE.meta.assessment_id || 'loto') + '.workbench.json', 'application/json');
  }};

  panel.querySelector('#wb-export-vex').onclick = () => {{
    const stmts = Object.entries(wbOverrides).filter(([_, o]) => o && o.vex_status).map(([fid, o]) => ({{
      vulnerability: {{ name: fid }},
      status: o.vex_status,
      justification: o.vex_justification || 'inline_mitigations_already_exist',
      timestamp: o.updated_at || new Date().toISOString()
    }}));
    downloadBlob(JSON.stringify({{ '@context': 'https://openvex.dev/ns/v0.2.0', author: 'Loto Analyst Workbench', timestamp: new Date().toISOString(), version: 1, statements: stmts }}, null, 2), (STATE.meta.assessment_id || 'loto') + '.openvex.json', 'application/json');
  }};

  panel.querySelector('#wb-reset').onclick = () => {{
    wbOverrides = {{}};
    try {{ localStorage.removeItem(WB_KEY); }} catch (e) {{}}
    location.reload();
  }};

  panel.querySelector('#wb-snapshots').addEventListener('change', async (ev) => {{
    const files = Array.from(ev.target.files || []);
    if (!files.length) return;
    const points = [];
    for (const file of files) {{
      try {{
        const data = JSON.parse(await file.text());
        const arr = Array.isArray(data.findings) ? data.findings : [];
        const critHigh = arr.filter(x => ['critical', 'high'].includes(String(x.severity || '').toLowerCase())).length;
        points.push({{ label: file.name.replace(/\\.json$/i, ''), total: arr.length, critHigh, ts: data.created_at || data.generated_at || file.lastModified || 0 }});
      }} catch (e) {{}}
    }}
    points.sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    const summaryEl = panel.querySelector('#wb-snapshot-summary');
    const chartEl = panel.querySelector('#wb-trend-chart');
    if (!points.length) {{ summaryEl.textContent = 'Sin JSON válidos.'; chartEl.innerHTML = ''; return; }}
    const delta = points[points.length - 1].total - points[0].total;
    summaryEl.textContent = points.length + ' snapshots · Delta hallazgos: ' + (delta >= 0 ? '+' : '') + delta;
    const w = 640, h = 150, pad = 28;
    const maxVal = Math.max(1, ...points.map(p => p.total));
    const stepX = points.length > 1 ? (w - pad * 2) / (points.length - 1) : 0;
    const toPt = (val, idx) => (pad + idx * stepX) + ',' + (h - pad - (val / maxVal) * (h - pad * 2));
    const totalLine = points.map((p, i) => toPt(p.total, i)).join(' ');
    const chLine = points.map((p, i) => toPt(p.critHigh, i)).join(' ');
    const labels = points.map((p, i) => '<text x="' + (pad + i * stepX) + '" y="' + (h - 8) + '" font-size="10" text-anchor="middle" fill="#64748b">' + p.label.slice(0, 12) + ' (' + p.total + ')</text>').join('');
    chartEl.innerHTML = '<svg viewBox="0 0 ' + w + ' ' + h + '" width="100%" style="max-width:640px;border:1px solid #cbd5e1;border-radius:8px;background:#fff;">'
      + '<polyline fill="none" stroke="#2563eb" stroke-width="2.5" points="' + totalLine + '"/>'
      + '<polyline fill="none" stroke="#dc2626" stroke-width="2" stroke-dasharray="4 3" points="' + chLine + '"/>'
      + labels + '</svg>';
  }});
}})();
</script>
</body>
</html>'''


def dashboard_dual(
    doc: dict[str, Any],
    path: pathlib.Path,
    lang: str = "en",
    *,
    baseline_doc: dict[str, Any] | None = None,
    history_docs: list[dict[str, Any]] | None = None,
    graph_text: str = "",
    serve_mode: bool = False,
    artifact_links: list[dict[str, str]] | None = None,
) -> None:
    """Genera un dashboard dual HTML offline, bilingüe e interactivo."""
    page = _render_dashboard_html(
        doc,
        lang=lang,
        baseline_doc=baseline_doc,
        history_docs=history_docs,
        graph_text=graph_text,
        serve_mode=serve_mode,
        artifact_links=artifact_links,
    )
    path.write_text(page, encoding="utf-8")


def serve_dashboard(
    doc: dict[str, Any],
    path: pathlib.Path,
    lang: str = "en",
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    triage_path: pathlib.Path | None = None,
    baseline_doc: dict[str, Any] | None = None,
    history_docs: list[dict[str, Any]] | None = None,
    graph_text: str = "",
    artifact_links: list[dict[str, str]] | None = None,
) -> None:
    """Sirve el dashboard dual únicamente en 127.0.0.1 con persistencia local de triage."""
    loopback = "127.0.0.1"
    if host != loopback:
        raise ValueError("El modo --serve solo está permitido en 127.0.0.1 por seguridad.")
    triage_file = triage_path or path.with_suffix(path.suffix + ".triage.json")
    triage_file.parent.mkdir(parents=True, exist_ok=True)
    rendered = _render_dashboard_html(
        doc,
        lang=lang,
        baseline_doc=baseline_doc,
        history_docs=history_docs,
        graph_text=graph_text,
        serve_mode=True,
        artifact_links=artifact_links,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(rendered, encoding="utf-8")
    page_bytes = rendered.encode("utf-8")
    scheme = "http" + "://"

    def _read_triage() -> dict[str, Any]:
        if triage_file.is_file():
            try:
                loaded = json.loads(triage_file.read_text(encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    loaded.setdefault("decisions", {})
                    return loaded
            except (OSError, json.JSONDecodeError):
                pass
        return {"assessment_id": str(doc.get("assessment_id") or ""), "decisions": {}, "updated_at": None}

    def _write_triage(payload: dict[str, Any]) -> None:
        tmp = triage_file.with_suffix(triage_file.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(triage_file)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _valid_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            server_port = getattr(self.server, "server_port", 0)
            allowed = (
                f"{scheme}{loopback}:{server_port}",
                f"{scheme}localhost:{server_port}",
            )
            return any(origin.startswith(prefix) for prefix in allowed)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in {"/", "/index.html"}:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(page_bytes)
            elif self.path == "/api/triage":
                self._send_json(200, _read_triage())
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/triage":
                self._send_json(404, {"error": "not_found"})
                return
            if not self._valid_origin():
                self._send_json(403, {"error": "origin_forbidden"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if length <= 0 or length > 65536:
                self._send_json(400, {"error": "invalid_payload_size"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(body, dict) or not body.get("finding_id"):
                self._send_json(400, {"error": "finding_id_required"})
                return
            decision = str(body.get("decision") or "pending")
            if decision not in TRIAGE_DECISIONS:
                self._send_json(400, {"error": "invalid_decision"})
                return
            state = _read_triage()
            fid = str(body["finding_id"])
            now_iso = datetime.now(timezone.utc).isoformat()
            state["decisions"][fid] = {
                "finding_id": fid,
                "decision": decision,
                "owner": str(body.get("owner") or "")[:120],
                "notes": str(body.get("notes") or "")[:1000],
                "updated_at": now_iso,
            }
            state["updated_at"] = now_iso
            _write_triage(state)
            self._send_json(200, {"status": "saved", "triage_file": triage_file.as_posix(), "entry": state["decisions"][fid]})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer((loopback, port), _Handler)
    actual_port = server.server_port
    print(
        json.dumps(
            {
                "status": "serving",
                "url": f"{scheme}{loopback}:{actual_port}/",
                "bind": loopback,
                "triage_file": triage_file.as_posix(),
                "offline": True,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _governance_summary(doc: dict[str, Any], lang: str = "en") -> dict[str, Any]:
    """Calcula resúmenes de SLA, responsables y marcos de cumplimiento para Markdown, PDF y DOCX."""
    lb = _labels(lang)
    findings = _normalize_dashboard_findings(doc, lang)
    sla_counts = {"overdue": 0, "due_soon": 0, "on_track": 0, "no_sla": 0}
    owners: dict[str, int] = {}
    frameworks: dict[str, int] = {}
    for f in findings:
        st = f.get("sla_state") or "no_sla"
        sla_counts[st] = sla_counts.get(st, 0) + 1
        ow = str(f.get("owner") or "").strip()
        if ow:
            owners[ow] = owners.get(ow, 0) + 1
        for fw in f.get("compliance_frameworks") or []:
            fw_s = str(fw).strip()
            if fw_s:
                frameworks[fw_s] = frameworks.get(fw_s, 0) + 1
    return {
        "sla_counts": sla_counts,
        "owners": sorted(owners.items(), key=lambda kv: (-kv[1], kv[0])),
        "frameworks": sorted(frameworks.items(), key=lambda kv: (-kv[1], kv[0])),
        "labels": {
            "overdue": lb["sla_overdue"],
            "due_soon": lb["sla_due_soon"],
            "on_track": lb["sla_on_track"],
            "no_sla": lb["sla_none"],
        },
    }


def export_markdown(
    doc: dict[str, Any],
    path: pathlib.Path,
    lang: str = "en",
    *,
    include_charts: bool = True,
) -> None:
    from ..charts import render_assessment_charts

    lb = _labels(lang)
    lines = list(_lines(doc, technical=True, lang=lang))
    gov = _governance_summary(doc, lang)
    lines.extend([
        "",
        f"## {lb['sla']}, {lb['owner']} & {lb['frameworks']}",
        "",
        f"| {lb['sla']} | {lb['count']} |",
        "|---|---:|",
    ])
    for key in ("overdue", "due_soon", "on_track", "no_sla"):
        lines.append(f"| {gov['labels'][key]} | {gov['sla_counts'].get(key, 0)} |")
    if gov["owners"]:
        lines.extend(["", f"### {lb['owner']}", "", f"| {lb['owner']} | {lb['count']} |", "|---|---:|"])
        for ow, cnt in gov["owners"]:
            lines.append(f"| {ow} | {cnt} |")
    if gov["frameworks"]:
        lines.extend(["", f"### {lb['frameworks']}", "", f"| {lb['frameworks']} | {lb['count']} |", "|---|---:|"])
        for fw, cnt in gov["frameworks"]:
            lines.append(f"| {fw} | {cnt} |")
    if include_charts:
        charts_dir = path.parent / f"{path.stem}-charts"
        charts_dir.mkdir(parents=True, exist_ok=True)
        charts = render_assessment_charts(doc, lang="es" if lang == "es" else "en")
        lines.extend(["", f"## {lb['graph_section']}", ""])
        for name, svg in charts.items():
            svg_path = charts_dir / f"{name}.svg"
            svg_path.write_text(svg + "\n", encoding="utf-8")
            rel = f"{charts_dir.name}/{name}.svg"
            lines.append(f"![{name}]({rel})")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def validate_docx(path: pathlib.Path) -> dict[str, Any]:
    required = {"[Content_Types].xml", "_rels/.rels", "word/document.xml"}
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        missing = sorted(required - names)
        if missing:
            raise ValueError("DOCX incompleto: " + ", ".join(missing))
        document = archive.read("word/document.xml")
    if b"<w:document" not in document or b"<w:body" not in document:
        raise ValueError("DOCX sin estructura OOXML mínima")
    return {"status": "valid", "format": "docx-ooxml", "entries": len(names), "network_used": False}


# ---------------------------------------------------------------------------
# PDF generator (pure stdlib, WinAnsiEncoding + ToUnicode CMap, vector SVG)
# ---------------------------------------------------------------------------

def _pdf_clean_text(text: str) -> str:
    return str(text).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").translate(_UNICODE_FALLBACKS)


def _pdf_escape_winansi(text: str) -> bytes:
    encoded = _pdf_clean_text(text).encode("cp1252", "replace")
    out = bytearray()
    for b in encoded:
        if b in (40, 41, 92):  # ( ) \
            out.append(92)
        out.append(b)
    return bytes(out)


def _pdf_wrap_text(text: str, max_width_pt: float, font_size: float = 9.0) -> list[str]:
    clean = _pdf_clean_text(text).strip()
    if not clean:
        return [""]
    approx_chars = max(8, int(max_width_pt / max(font_size * 0.52, 1.0)))
    wrapped = textwrap.wrap(clean, width=approx_chars, break_long_words=True, break_on_hyphens=True)
    return wrapped or [""]


def _winansi_tounicode_cmap() -> bytes:
    lines = [
        "/CIDInit /ProcSet findresource begin",
        "12 dict begin",
        "begincmap",
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
        "/CMapName /Adobe-Identity-UCS def",
        "/CMapType 2 def",
        "1 begincodespacerange",
        "<00> <FF>",
        "endcodespacerange",
    ]
    mappings: list[tuple[int, int]] = []
    for code in range(0x20, 0x100):
        try:
            ch = bytes([code]).decode("cp1252")
            mappings.append((code, ord(ch)))
        except UnicodeDecodeError:
            continue
    for start in range(0, len(mappings), 100):
        chunk = mappings[start:start + 100]
        lines.append(f"{len(chunk)} beginbfchar")
        for code, uni in chunk:
            lines.append(f"<{code:02X}> <{uni:04X}>")
        lines.append("endbfchar")
    lines.extend(["endcmap", "CMapName currentdict /CMap defineresource pop", "end", "end"])
    return "\n".join(lines).encode("ascii")


class _PdfBuilder:
    PAGE_W = 612.0
    PAGE_H = 792.0
    MARGIN_L = 44.0
    MARGIN_R = 44.0
    MARGIN_T = 56.0
    MARGIN_B = 50.0
    CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R

    def __init__(self, header_left: str, header_right: str, footer_left: str, page_label: str, of_label: str) -> None:
        self.header_left = header_left
        self.header_right = header_right
        self.footer_left = footer_left
        self.page_label = page_label
        self.of_label = of_label
        self.pages: list[list[bytes]] = [[]]
        self.y = self.PAGE_H - self.MARGIN_T
        self.bookmarks: list[tuple[str, int, float]] = []

    def _ops(self) -> list[bytes]:
        return self.pages[-1]

    def new_page(self) -> None:
        self.pages.append([])
        self.y = self.PAGE_H - self.MARGIN_T

    def ensure_space(self, height: float) -> None:
        if self.y - height < self.MARGIN_B:
            self.new_page()

    def rect(self, x: float, y: float, w: float, h: float, fill: tuple[float, float, float] | None = None, stroke: tuple[float, float, float] | None = None, lw: float = 0.6) -> None:
        parts = [b"q"]
        if stroke:
            parts.append(f"{lw:.2f} w {stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG".encode())
        if fill:
            parts.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg".encode())
        op = b"B" if (fill and stroke) else (b"f" if fill else b"S")
        parts.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re".encode())
        parts.append(op)
        parts.append(b"Q")
        self._ops().append(b" ".join(parts))

    def line(self, x1: float, y1: float, x2: float, y2: float, stroke: tuple[float, float, float] = (0.816, 0.835, 0.867), lw: float = 0.6) -> None:
        self._ops().append(
            f"q {lw:.2f} w {stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q".encode()
        )

    def text(self, x: float, y: float, value: str, font: str = "F1", size: float = 9.0, color: tuple[float, float, float] = (0.063, 0.094, 0.157)) -> None:
        esc = _pdf_escape_winansi(value)
        self._ops().append(
            b"q "
            + f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg BT /{font} {size:.2f} Tf {x:.2f} {y:.2f} Td (".encode()
            + esc
            + b") Tj ET Q"
        )

    def heading(self, title: str, level: int = 1) -> None:
        size = 15.0 if level == 1 else 11.5
        pad_top = 8.0 if level == 1 else 10.0
        self.ensure_space(size + pad_top + 14.0)
        self.y -= pad_top
        if level in (1, 2) and title.strip():
            self.bookmarks.append((title.strip(), len(self.pages) - 1, min(self.PAGE_H, self.y + size + 4.0)))
        self.text(self.MARGIN_L, self.y, title, font="F2", size=size, color=(0.063, 0.094, 0.157))
        self.y -= 4.0
        if level == 1:
            self.line(self.MARGIN_L, self.y, self.PAGE_W - self.MARGIN_R, self.y, stroke=(0.090, 0.361, 0.827), lw=1.2)
            self.y -= 10.0
        else:
            self.line(self.MARGIN_L, self.y, self.PAGE_W - self.MARGIN_R, self.y, stroke=(0.816, 0.835, 0.867), lw=0.6)
            self.y -= 8.0

    def paragraph(self, value: str, size: float = 9.0, color: tuple[float, float, float] = (0.20, 0.25, 0.33), leading: float = 12.0) -> None:
        for line in _pdf_wrap_text(value, self.CONTENT_W, size):
            self.ensure_space(leading)
            self.text(self.MARGIN_L, self.y, line, font="F1", size=size, color=color)
            self.y -= leading
        self.y -= 3.0

    def table(self, headers: list[str], rows: list[list[str]], col_widths: list[float], font_size: float = 8.0) -> None:
        line_h = font_size + 3.0
        pad_x = 4.0
        pad_y = 4.0

        def _draw_header() -> None:
            hh = line_h + pad_y * 2
            self.rect(self.MARGIN_L, self.y - hh, sum(col_widths), hh, fill=(0.090, 0.361, 0.827), stroke=(0.090, 0.361, 0.827), lw=0.5)
            cx = self.MARGIN_L
            for h_text, cw in zip(headers, col_widths):
                self.text(cx + pad_x, self.y - pad_y - font_size + 1.0, h_text, font="F2", size=font_size, color=(1.0, 1.0, 1.0))
                cx += cw
            self.y -= hh

        self.ensure_space((line_h + pad_y * 2) * 2)
        _draw_header()
        for r_idx, row in enumerate(rows):
            wrapped_cols = [
                _pdf_wrap_text(cell, max(cw - pad_x * 2, 16.0), font_size)
                for cell, cw in zip(row, col_widths)
            ]
            max_lines = max(len(c) for c in wrapped_cols)
            rh = max_lines * line_h + pad_y * 2
            if self.y - rh < self.MARGIN_B:
                self.new_page()
                _draw_header()
            bg = (0.973, 0.980, 0.988) if r_idx % 2 == 1 else (1.0, 1.0, 1.0)
            cx = self.MARGIN_L
            for col_lines, cw in zip(wrapped_cols, col_widths):
                self.rect(cx, self.y - rh, cw, rh, fill=bg, stroke=(0.816, 0.835, 0.867), lw=0.4)
                ty = self.y - pad_y - font_size + 1.0
                for cl in col_lines:
                    self.text(cx + pad_x, ty, cl, font="F1", size=font_size, color=(0.063, 0.094, 0.157))
                    ty -= line_h
                cx += cw
            self.y -= rh
        self.y -= 8.0

    def severity_chart(self, title: str, counts: dict[str, int], lb: dict[str, str]) -> None:
        chart_h = 110.0
        self.ensure_space(chart_h + 18.0)
        self.rect(self.MARGIN_L, self.y - chart_h, self.CONTENT_W, chart_h, fill=(0.988, 0.992, 0.996), stroke=(0.816, 0.835, 0.867), lw=0.6)
        self.text(self.MARGIN_L + 8, self.y - 14, title, font="F2", size=8.5, color=(0.063, 0.094, 0.157))
        max_val = max(1, max(counts.values(), default=0))
        bar_area_w = self.CONTENT_W - 160.0
        ry = self.y - 30.0
        for sev in SEVERITY_ORDER:
            val = counts.get(sev, 0)
            label = lb.get(f"sev_{sev}", sev)
            color = SEVERITY_COLORS_RGB.get(sev, (0.4, 0.4, 0.5))
            self.text(self.MARGIN_L + 10, ry, label, font="F1", size=7.8, color=(0.20, 0.25, 0.33))
            self.rect(self.MARGIN_L + 100, ry - 2, bar_area_w, 8.5, fill=(0.918, 0.925, 0.941))
            if val > 0:
                bw = max(4.0, (val / max_val) * bar_area_w)
                self.rect(self.MARGIN_L + 100, ry - 2, bw, 8.5, fill=color)
            self.text(self.MARGIN_L + 108 + bar_area_w, ry, str(val), font="F2", size=7.8, color=(0.063, 0.094, 0.157))
            ry -= 13.0
        self.y -= chart_h + 10.0

    def draw_graph(self, graph_text: str, section_title: str) -> None:
        parsed = _parse_graph_svg(graph_text)
        kind = parsed.get("kind")
        if kind == "empty":
            return
        self.heading(section_title, level=2)
        if kind == "mermaid":
            nodes: list[dict[str, str]] = parsed["nodes"]
            edges: list[dict[str, str]] = parsed["edges"]
            cols = max(1, min(3, len(nodes)))
            rows_n = max(1, (len(nodes) + cols - 1) // cols)
            box_w = min(140.0, (self.CONTENT_W - 24.0 - (cols - 1) * 32.0) / cols)
            box_h = 28.0
            gap_x = 32.0
            gap_y = 22.0
            diag_h = 24.0 + rows_n * box_h + (rows_n - 1) * gap_y
            self.ensure_space(diag_h + 10.0)
            top = self.y
            self.rect(self.MARGIN_L, top - diag_h, self.CONTENT_W, diag_h, fill=(0.988, 0.992, 0.996), stroke=(0.816, 0.835, 0.867), lw=0.6)
            pos: dict[str, tuple[float, float]] = {}
            for idx, node in enumerate(nodes):
                r, c = divmod(idx, cols)
                nx = self.MARGIN_L + 12.0 + c * (box_w + gap_x)
                ny = top - 12.0 - r * (box_h + gap_y) - box_h
                pos[node["id"]] = (nx, ny)
            for edge in edges:
                if edge["from"] not in pos or edge["to"] not in pos:
                    continue
                x1, y1 = pos[edge["from"]]
                x2, y2 = pos[edge["to"]]
                self.line(x1 + box_w, y1 + box_h / 2, x2, y2 + box_h / 2, stroke=(0.278, 0.329, 0.404), lw=0.9)
                if edge.get("relationship"):
                    mx = (x1 + box_w + x2) / 2 - 12
                    my = (y1 + y2) / 2 + box_h / 2 + 2
                    self.text(mx, my, edge["relationship"][:18], font="F1", size=6.2, color=(0.278, 0.329, 0.404))
            for node in nodes:
                nx, ny = pos[node["id"]]
                self.rect(nx, ny, box_w, box_h, fill=(0.937, 0.973, 1.0), stroke=(0.090, 0.361, 0.827), lw=0.9)
                self.text(nx + 5, ny + box_h / 2 - 2.5, node["label"][:24], font="F2", size=7.2, color=(0.063, 0.094, 0.157))
            self.y = top - diag_h - 10.0
        elif kind == "svg":
            sw = float(parsed["width"])
            sh = float(parsed["height"])
            scale = min((self.CONTENT_W - 16.0) / sw, 180.0 / sh)
            box_h = max(48.0, sh * scale + 16.0)
            self.ensure_space(box_h + 10.0)
            top = self.y
            self.rect(self.MARGIN_L, top - box_h, self.CONTENT_W, box_h, fill=(1.0, 1.0, 1.0), stroke=(0.816, 0.835, 0.867), lw=0.6)
            ox = self.MARGIN_L + 8.0
            oy = top - 8.0
            for item in parsed["elements"]:
                tag = item["tag"]
                a = item["attrib"]
                try:
                    if tag == "rect":
                        rx = ox + float(a.get("x", 0)) * scale
                        rw = float(a.get("width", 0)) * scale
                        rh = float(a.get("height", 0)) * scale
                        ry = oy - (float(a.get("y", 0)) * scale) - rh
                        self.rect(rx, ry, rw, rh, fill=(0.937, 0.973, 1.0), stroke=(0.090, 0.361, 0.827), lw=0.7)
                    elif tag == "line":
                        x1 = ox + float(a.get("x1", 0)) * scale
                        y1 = oy - float(a.get("y1", 0)) * scale
                        x2 = ox + float(a.get("x2", 0)) * scale
                        y2 = oy - float(a.get("y2", 0)) * scale
                        self.line(x1, y1, x2, y2, stroke=(0.278, 0.329, 0.404), lw=0.8)
                    elif tag == "text" and item["text"]:
                        tx = ox + float(a.get("x", 0)) * scale
                        ty = oy - float(a.get("y", 0)) * scale
                        self.text(tx, ty, item["text"][:40], font="F1", size=max(6.0, min(9.0, 10.0 * scale)))
                except (ValueError, KeyError):
                    continue
            self.y = top - box_h - 10.0
        else:
            for line in str(parsed.get("text", "")).splitlines():
                self.paragraph(line, size=7.8, leading=10.5)

    def _decorate_headers_footers(self) -> list[bytes]:
        total = len(self.pages)
        streams: list[bytes] = []
        for idx, ops in enumerate(self.pages, 1):
            chrome: list[bytes] = []
            hl = _pdf_escape_winansi(self.header_left[:68])
            hr = _pdf_escape_winansi(self.header_right[:40])
            chrome.append(b"q 0.400 0.439 0.522 rg BT /F2 7.5 Tf 44.00 762.00 Td (" + hl + b") Tj ET Q")
            chrome.append(b"q 0.400 0.439 0.522 rg BT /F1 7.5 Tf 430.00 762.00 Td (" + hr + b") Tj ET Q")
            chrome.append(b"q 0.5 w 0.816 0.835 0.867 RG 44.00 756.00 m 568.00 756.00 l S Q")
            fl = _pdf_escape_winansi(self.footer_left[:75])
            fr = _pdf_escape_winansi(f"{self.page_label} {idx} {self.of_label} {total}")
            chrome.append(b"q 0.5 w 0.816 0.835 0.867 RG 44.00 40.00 m 568.00 40.00 l S Q")
            chrome.append(b"q 0.400 0.439 0.522 rg BT /F1 7.2 Tf 44.00 28.00 Td (" + fl + b") Tj ET Q")
            chrome.append(b"q 0.400 0.439 0.522 rg BT /F1 7.2 Tf 500.00 28.00 Td (" + fr + b") Tj ET Q")
            streams.append(b"\n".join(chrome + ops))
        return streams

    def build(self) -> bytes:
        streams = self._decorate_headers_footers()
        num_pages = len(streams)
        cmap_bytes = _winansi_tounicode_cmap()
        objects: list[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding /ToUnicode 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding /ToUnicode 5 0 R >>",
            b"<< /Length " + str(len(cmap_bytes)).encode() + b" >>\nstream\n" + cmap_bytes + b"\nendstream",
        ]
        page_ids: list[int] = []
        for stream in streams:
            page_id = len(objects) + 1
            content_id = page_id + 1
            page_ids.append(page_id)
            page_obj = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {int(self.PAGE_W)} {int(self.PAGE_H)}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode()
            content_obj = b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"
            objects.extend([page_obj, content_obj])
        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {num_pages} >>".encode()

        if self.bookmarks:
            outline_root_id = len(objects) + 1
            first_id = outline_root_id + 1
            last_id = outline_root_id + len(self.bookmarks)
            objects.append(
                f"<< /Type /Outlines /First {first_id} 0 R /Last {last_id} 0 R /Count {len(self.bookmarks)} >>".encode()
            )
            for idx, (bm_title, bm_page_idx, bm_y) in enumerate(self.bookmarks):
                cur_id = first_id + idx
                prev_part = f"/Prev {cur_id - 1} 0 R " if idx > 0 else ""
                next_part = f"/Next {cur_id + 1} 0 R " if idx + 1 < len(self.bookmarks) else ""
                target_page_id = page_ids[min(max(0, bm_page_idx), len(page_ids) - 1)]
                esc_title = _pdf_escape_winansi(bm_title)
                item_obj = (
                    b"<< /Title ("
                    + esc_title
                    + f") /Parent {outline_root_id} 0 R {prev_part}{next_part}"
                    f"/Dest [{target_page_id} 0 R /XYZ 0 {bm_y:.1f} 0] >>".encode()
                )
                objects.append(item_obj)
            objects[0] = f"<< /Type /Catalog /Pages 2 0 R /Outlines {outline_root_id} 0 R /PageMode /UseOutlines >>".encode()

        data = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = []
        for idx, obj in enumerate(objects, 1):
            offsets.append(len(data))
            data.extend(f"{idx} 0 obj\n".encode() + obj + b"\nendobj\n")
        xref_pos = len(data)
        data.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
        for off in offsets:
            data.extend(f"{off:010d} 00000 n \n".encode())
        data.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
        )
        return bytes(data)


def export_pdf(doc: dict[str, Any], path: pathlib.Path, graph_text: str = "", lang: str = "en") -> None:
    """Exporta un PDF legible con word wrap, tablas, encabezados/pies, UTF-8/WinAnsi y diagramas vectoriales."""
    lb = _labels(lang)
    title = str(doc.get("title") or lb["title"])
    classification = str(doc.get("classification") or lb["not_determined"])
    pdf = _PdfBuilder(
        header_left=lb["title"],
        header_right=f"{lb['classification']}: {classification}",
        footer_left=lb["offline_notice"],
        page_label=lb["page"],
        of_label=lb["of"],
    )
    pdf.heading(title, level=1)
    if doc.get("objective"):
        pdf.paragraph(f"{lb['objective']}: {doc['objective']}", size=8.6, leading=11.5)

    findings_raw = [f for f in doc.get("findings", []) if isinstance(f, dict)]
    counts = _severity_counts(doc)

    pdf.heading(lb["metadata"], level=2)
    meta_rows = [
        [lb["assessment_id"], str(doc.get("assessment_id") or lb["not_determined_m"])],
        [lb["classification"], classification],
        [lb["profile"], str(doc.get("profile") or lb["not_determined_m"])],
        [lb["schema_version"], str(doc.get("schema_version") or "1.1")],
        [lb["created_at"], str(doc.get("created_at") or lb["not_determined"])],
        [lb["total"], str(len(findings_raw))],
    ]
    pdf.table([lb["metadata"], ""], meta_rows, [160.0, pdf.CONTENT_W - 160.0], font_size=8.2)

    pdf.heading(lb["summary"], level=2)
    total_count = max(1, len(findings_raw))
    summary_rows = [
        [lb.get(f"sev_{sev}", sev), str(counts[sev]), f"{(counts[sev] / total_count * 100):.1f}%" if findings_raw else "0.0%"]
        for sev in SEVERITY_ORDER
    ]
    summary_rows.append([lb["total"], str(len(findings_raw)), "100.0%" if findings_raw else "0.0%"])
    pdf.table([lb["severity"], lb["count"], lb["percentage"]], summary_rows, [220.0, 140.0, pdf.CONTENT_W - 360.0], font_size=8.2)
    pdf.severity_chart(lb["chart_severity"], counts, lb)

    gov = _governance_summary(doc, lang)
    pdf.heading(f"{lb['sla']}, {lb['owner']} & {lb['frameworks']}", level=2)
    sla_rows = [[gov["labels"][k], str(gov["sla_counts"].get(k, 0))] for k in ("overdue", "due_soon", "on_track", "no_sla")]
    pdf.table([lb["sla"], lb["count"]], sla_rows, [260.0, pdf.CONTENT_W - 260.0], font_size=8.0)
    if gov["owners"]:
        pdf.table([lb["owner"], lb["count"]], [[ow, str(cnt)] for ow, cnt in gov["owners"][:10]], [260.0, pdf.CONTENT_W - 260.0], font_size=8.0)
    if gov["frameworks"]:
        pdf.table([lb["frameworks"], lb["count"]], [[fw, str(cnt)] for fw, cnt in gov["frameworks"][:10]], [260.0, pdf.CONTENT_W - 260.0], font_size=8.0)

    from ..charts import render_assessment_charts
    auto_charts = render_assessment_charts(doc, lang="es" if lang == "es" else "en")
    for key, title_key in (("asset_heatmap", "chart_heatmap"), ("triage_funnel", "chart_funnel")):
        svg_src = auto_charts.get(key)
        if svg_src:
            pdf.draw_graph(svg_src, lb[title_key])

    pdf.heading(lb["findings"], level=2)
    if findings_raw:
        finding_rows = []
        for f in findings_raw:
            sev_key = _normalize_severity(f.get("severity"))
            kev = _extract_kev_status(f)
            kev_txt = lb["kev_listed"] if kev == "listed" else (lb["kev_not_listed"] if kev == "not_listed" else lb["kev_na"])
            finding_rows.append([
                str(f.get("finding_id") or lb["unidentified"]),
                str(f.get("title") or lb["untitled"]),
                lb.get(f"sev_{sev_key}", sev_key),
                str(f.get("status") or lb["unverified"]),
                str(f.get("confidence") or lb["not_determined"]),
                kev_txt,
                ", ".join(_extract_evidence(f)),
            ])
        pdf.table(
            ["ID", lb["finding"], lb["severity"], lb["status"], lb["confidence"], lb["kev"], lb["evidence"]],
            finding_rows,
            [62.0, 148.0, 62.0, 62.0, 56.0, 54.0, pdf.CONTENT_W - 444.0],
            font_size=7.4,
        )
    else:
        pdf.paragraph(lb["no_findings"])

    if graph_text:
        pdf.draw_graph(graph_text, lb["graph_section"])

    limitations = doc.get("limitations")
    if isinstance(limitations, list) and limitations:
        pdf.heading(lb["limitations"], level=2)
        for item in limitations:
            pdf.paragraph(f"* {item}", size=8.2, leading=11.0)

    def render_pdf_details(value: Any, level: int = 3) -> None:
        if value is None or value == "":
            pdf.paragraph("Sin elementos registrados.", size=8.2, leading=10.5)
        elif isinstance(value, dict):
            for key, item in value.items():
                pdf.heading(str(key).replace("_", " ").capitalize(), level=min(level, 4))
                render_pdf_details(item, level + 1)
        elif isinstance(value, list):
            if not value:
                pdf.paragraph("Sin elementos registrados.", size=8.2, leading=10.5)
            for item in value:
                if isinstance(item, (dict, list)):
                    render_pdf_details(item, level)
                else:
                    pdf.paragraph(f"* {_report_text(item)}", size=8.2, leading=10.5)
        else:
            pdf.paragraph(_report_text(value), size=8.2, leading=10.5)

    pdf.heading("Hallazgos y acciones", level=2)
    for finding in findings_raw:
        pdf.heading(f"{_report_text(finding.get('finding_id'))}: {_report_text(finding.get('title'))}", level=3)
        pdf.paragraph(f"Estado: {_report_text(finding.get('status'))} | Confianza: {_report_text(finding.get('confidence'))}", size=8.2, leading=10.5)
        pdf.paragraph(f"Fundamento de confianza: {_report_text(finding.get('confidence_rationale'))}", size=8.2, leading=10.5)
        for label, key in (("Hechos y observaciones", "facts"), ("Inferencias y limitaciones", "inferences"), ("Recomendaciones", "recommendations")):
            pdf.heading(label, level=4)
            render_pdf_details(finding.get(key), 5)
        pdf.heading("Trazabilidad y pendientes", level=4)
        render_pdf_details(finding.get("reporting"), 5)

    pdf.heading("Detalle de activos", level=2)
    for asset in doc.get("asset_context", []):
        pdf.heading(_report_text(asset.get("asset_id") if isinstance(asset, dict) else asset), level=3)
        render_pdf_details(asset, 4)
    pdf.heading("Alcance, fuentes, detecciones, controles y revisión humana", level=2)
    render_pdf_details({
        "scope": doc.get("scope"),
        "sources": doc.get("sources"),
        "detections": doc.get("detections"),
        "control_validations": doc.get("control_validations"),
        "human_review": doc.get("human_review"),
    }, 3)

    path.write_bytes(pdf.build())


# ---------------------------------------------------------------------------
# Structured OOXML DOCX generator (pure stdlib)
# ---------------------------------------------------------------------------

def _w_esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _w_para(text: str, style: str = "Normal", bold: bool = False, color: str | None = None, size_hp: int | None = None) -> str:
    rpr_parts: list[str] = []
    if bold:
        rpr_parts.append("<w:b/>")
    if color:
        rpr_parts.append(f'<w:color w:val="{color}"/>')
    if size_hp:
        rpr_parts.append(f'<w:sz w:val="{size_hp}"/><w:szCs w:val="{size_hp}"/>')
    rpr = f"<w:rPr>{''.join(rpr_parts)}</w:rPr>" if rpr_parts else ""
    return f'<w:p><w:pPr><w:pStyle w:val="{style}"/></w:pPr><w:r>{rpr}<w:t xml:space="preserve">{_w_esc(text)}</w:t></w:r></w:p>'


def _w_cell(text: str, width_dxa: int, *, fill: str | None = None, bold: bool = False, color: str | None = None, size_hp: int = 18) -> str:
    shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
    rpr_parts = [f'<w:sz w:val="{size_hp}"/><w:szCs w:val="{size_hp}"/>']
    if bold:
        rpr_parts.append("<w:b/>")
    if color:
        rpr_parts.append(f'<w:color w:val="{color}"/>')
    return (
        f'<w:tc><w:tcPr><w:tcW w:w="{width_dxa}" w:type="dxa"/>{shd}'
        '<w:tcMar><w:top w:w="70" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/>'
        '<w:left w:w="100" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tcMar></w:tcPr>'
        f'<w:p><w:r><w:rPr>{"".join(rpr_parts)}</w:rPr><w:t xml:space="preserve">{_w_esc(text)}</w:t></w:r></w:p></w:tc>'
    )


def _w_table(headers: list[str], rows: list[list[str]], col_widths: list[int], badge_col: int | None = None, badge_keys: list[str] | None = None) -> str:
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in col_widths)
    tbl_pr = (
        '<w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="0" w:type="auto"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="4" w:space="0" w:color="D0D5DD"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="D0D5DD"/>'
        '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="D0D5DD"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="D0D5DD"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="EAECF0"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="EAECF0"/>'
        '</w:tblBorders></w:tblPr>'
    )
    header_cells = "".join(_w_cell(h, w, fill="175CD3", bold=True, color="FFFFFF", size_hp=18) for h, w in zip(headers, col_widths))
    out_rows = [f"<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>{header_cells}</w:tr>"]
    for r_idx, row in enumerate(rows):
        row_fill = "F9FAFB" if r_idx % 2 == 1 else "FFFFFF"
        cells: list[str] = []
        for c_idx, (val, w) in enumerate(zip(row, col_widths)):
            if badge_col is not None and c_idx == badge_col and badge_keys and r_idx < len(badge_keys):
                hex_c = SEVERITY_COLORS_HEX.get(badge_keys[r_idx], "#667085").lstrip("#")
                cells.append(_w_cell(val, w, fill=hex_c, bold=True, color="FFFFFF", size_hp=16))
            else:
                cells.append(_w_cell(val, w, fill=row_fill, bold=(c_idx == 0), color="101828", size_hp=17))
        out_rows.append(f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{"".join(cells)}</w:tr>')
    return f"<w:tbl>{tbl_pr}<w:tblGrid>{grid}</w:tblGrid>{''.join(out_rows)}</w:tbl>"


def _docx_styles_xml(word_ns: str) -> str:
    return (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:styles xmlns:w="{word_ns}">'
        '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/>'
        '<w:sz w:val="20"/><w:szCs w:val="20"/><w:color w:val="101828"/></w:rPr></w:rPrDefault></w:docDefaults>'
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/>'
        '<w:pPr><w:spacing w:after="100" w:line="260" w:lineRule="auto"/></w:pPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/>'
        '<w:basedOn w:val="Normal"/><w:pPr><w:spacing w:before="0" w:after="120"/></w:pPr>'
        '<w:rPr><w:b/><w:color w:val="175CD3"/><w:sz w:val="36"/><w:szCs w:val="36"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/>'
        '<w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="180"/></w:pPr>'
        '<w:rPr><w:i/><w:color w:val="475467"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/>'
        '<w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="220" w:after="100"/>'
        '<w:pBdr><w:bottom w:val="single" w:sz="8" w:space="4" w:color="175CD3"/></w:pBdr></w:pPr>'
        '<w:rPr><w:b/><w:color w:val="101828"/><w:sz w:val="26"/><w:szCs w:val="26"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/>'
        '<w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="160" w:after="80"/></w:pPr>'
        '<w:rPr><w:b/><w:color w:val="175CD3"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:style>'
        '<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/></w:style>'
        "</w:styles>"
    )


def export_docx(doc: dict[str, Any], path: pathlib.Path, lang: str = "en") -> None:
    """Exporta un DOCX OOXML estructurado con estilos, metadatos, resumen ejecutivo y tabla de hallazgos."""
    lb = _labels(lang)
    package_ns = "http" + "://schemas.openxmlformats.org/package/2006/content-types"
    rels_ns = "http" + "://schemas.openxmlformats.org/package/2006/relationships"
    office_ns = "http" + "://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    styles_rel = "http" + "://schemas.openxmlformats.org/officeDocument/2006/relationships/styles"
    word_ns = "http" + "://schemas.openxmlformats.org/wordprocessingml/2006/main"

    title = str(doc.get("title") or lb["title"])
    classification = str(doc.get("classification") or lb["not_determined"])
    findings_raw = [f for f in doc.get("findings", []) if isinstance(f, dict)]
    counts = _severity_counts(doc)

    body: list[str] = [
        _w_para(title, style="Title"),
        _w_para(lb["offline_notice"], style="Subtitle"),
    ]
    if doc.get("objective"):
        body.append(_w_para(f"{lb['objective']}: {doc['objective']}", style="Normal"))

    body.append(_w_para(lb["metadata"], style="Heading1"))
    meta_rows = [
        [lb["assessment_id"], str(doc.get("assessment_id") or lb["not_determined_m"])],
        [lb["classification"], classification],
        [lb["profile"], str(doc.get("profile") or lb["not_determined_m"])],
        [lb["schema_version"], str(doc.get("schema_version") or "1.1")],
        [lb["created_at"], str(doc.get("created_at") or lb["not_determined"])],
        [lb["total"], str(len(findings_raw))],
    ]
    body.append(_w_table([lb["metadata"], ""], meta_rows, [3200, 6200]))

    body.append(_w_para(lb["summary"], style="Heading1"))
    total_div = max(1, len(findings_raw))
    summary_rows = [
        [lb.get(f"sev_{sev}", sev), str(counts[sev]), f"{(counts[sev] / total_div * 100):.1f}%" if findings_raw else "0.0%"]
        for sev in SEVERITY_ORDER
    ]
    summary_rows.append([lb["total"], str(len(findings_raw)), "100.0%" if findings_raw else "0.0%"])
    body.append(_w_table([lb["severity"], lb["count"], lb["percentage"]], summary_rows, [4000, 2700, 2700], badge_col=0, badge_keys=list(SEVERITY_ORDER)))

    gov = _governance_summary(doc, lang)
    body.append(_w_para(f"{lb['sla']}, {lb['owner']} & {lb['frameworks']}", style="Heading1"))
    sla_rows = [[gov["labels"][k], str(gov["sla_counts"].get(k, 0))] for k in ("overdue", "due_soon", "on_track", "no_sla")]
    body.append(_w_table([lb["sla"], lb["count"]], sla_rows, [5600, 3800]))
    if gov["owners"]:
        body.append(_w_table([lb["owner"], lb["count"]], [[ow, str(cnt)] for ow, cnt in gov["owners"][:15]], [5600, 3800]))
    if gov["frameworks"]:
        body.append(_w_table([lb["frameworks"], lb["count"]], [[fw, str(cnt)] for fw, cnt in gov["frameworks"][:15]], [5600, 3800]))

    body.append(_w_para(lb["findings"], style="Heading1"))
    if findings_raw:
        finding_rows: list[list[str]] = []
        badge_keys: list[str] = []
        for f in findings_raw:
            sev_key = _normalize_severity(f.get("severity"))
            badge_keys.append(sev_key)
            kev = _extract_kev_status(f)
            kev_txt = lb["kev_listed"] if kev == "listed" else (lb["kev_not_listed"] if kev == "not_listed" else lb["kev_na"])
            finding_rows.append([
                str(f.get("finding_id") or lb["unidentified"]),
                str(f.get("title") or lb["untitled"]),
                lb.get(f"sev_{sev_key}", sev_key),
                str(f.get("status") or lb["unverified"]),
                str(f.get("confidence") or lb["not_determined"]),
                kev_txt,
                ", ".join(_extract_evidence(f)),
            ])
        body.append(
            _w_table(
                ["ID", lb["finding"], lb["severity"], lb["status"], lb["confidence"], lb["kev"], lb["evidence"]],
                finding_rows,
                [1050, 2800, 1050, 1050, 1000, 950, 1500],
                badge_col=2,
                badge_keys=badge_keys,
            )
        )

        body.append(_w_para(lb["details"], style="Heading1"))
        for f in findings_raw:
            fid = str(f.get("finding_id") or lb["unidentified"])
            ftitle = str(f.get("title") or lb["untitled"])
            body.append(_w_para(f"{fid}: {ftitle}", style="Heading2"))
            asset = _extract_asset(f)
            if asset:
                body.append(_w_para(f"{lb['asset']}: {asset}", style="Normal"))
            recs = _extract_recommendations(f, lb["review_required"])
            body.append(_w_para(f"{lb['recommendations']}: {' '.join(recs)}", style="Normal"))
    else:
        body.append(_w_para(lb["no_findings"], style="Normal"))

    limitations = doc.get("limitations")
    if isinstance(limitations, list) and limitations:
        body.append(_w_para(lb["limitations"], style="Heading1"))
        for item in limitations:
            body.append(_w_para(f"• {item}", style="Normal"))

    human_review = doc.get("human_review")
    if isinstance(human_review, dict) and human_review.get("pending_decisions"):
        body.append(_w_para(lb["pending_decisions"], style="Heading1"))
        for dec in human_review["pending_decisions"]:
            body.append(_w_para(f"• {dec}", style="Normal"))

    sect_pr = '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1080" w:right="1080" w:bottom="1080" w:left="1080"/></w:sectPr>'
    document_xml = (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:document xmlns:w="{word_ns}"><w:body>{"".join(body)}{sect_pr}</w:body></w:document>'
    )
    doc_rels_xml = (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{rels_ns}">'
        f'<Relationship Id="rId1" Type="{styles_rel}" Target="styles.xml"/>'
        "</Relationships>"
    )
    content_types_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<Types xmlns="{package_ns}">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        "</Types>"
    )
    rels_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{rels_ns}">'
        f'<Relationship Id="rId1" Type="{office_ns}" Target="word/document.xml"/>'
        "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types_xml)
        archive.writestr("_rels/.rels", rels_xml)
        archive.writestr("word/_rels/document.xml.rels", doc_rels_xml)
        archive.writestr("word/styles.xml", _docx_styles_xml(word_ns))
        archive.writestr("word/document.xml", document_xml)
