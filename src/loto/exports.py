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


def _severity_counts(doc: dict[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in doc.get("findings", []):
        if isinstance(finding, dict):
            sev = _normalize_severity(finding.get("severity"))
            counts[sev] = counts.get(sev, 0) + 1
    return counts


def _lines(doc: dict[str, Any], technical: bool = False, lang: str = "en") -> list[str]:
    lb = _labels(lang)
    lines = [
        lb["title"],
        "",
        f"{lb['classification']}: {doc.get('classification', lb['not_determined'])}",
        f"{lb['profile']}: {doc.get('profile', lb['not_determined_m'])}",
        "",
        lb["findings"],
        "",
    ]
    for finding in doc.get("findings", []):
        if not isinstance(finding, dict):
            continue
        lines.extend([
            f"{finding.get('finding_id', lb['unidentified'])}: {finding.get('title', lb['untitled'])}",
            f"{lb['severity']}: {finding.get('severity', lb['not_determined'])}",
            f"{lb['status']}: {finding.get('status', lb['unverified'])}",
        ])
        if technical:
            lines.append(f"{lb['confidence']}: {finding.get('confidence', lb['not_determined'])}")
            lines.append(f"{lb['evidence']}: {', '.join(_extract_evidence(finding))}")
        lines.append("")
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
        items.append({
            "finding_id": str(raw.get("finding_id") or f"F-{index:04d}"),
            "title": str(raw.get("title") or lb["untitled"]),
            "severity": _normalize_severity(raw.get("severity")),
            "severity_raw": str(raw.get("severity") or lb["not_determined"]),
            "status": str(raw.get("status") or lb["unverified"]).lower(),
            "confidence": str(raw.get("confidence") or lb["not_determined"]).lower(),
            "kev_status": _extract_kev_status(raw),
            "source_refs": _extract_evidence(raw),
            "recommendations": _extract_recommendations(raw, lb["review_required"]),
            "asset": _extract_asset(raw),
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


def _render_dashboard_html(
    doc: dict[str, Any],
    lang: str = "en",
    baseline_doc: dict[str, Any] | None = None,
    graph_text: str = "",
    serve_mode: bool = False,
) -> str:
    lb = _labels(lang)
    findings = _normalize_dashboard_findings(doc, lang)
    initial_diff = diff_assessments(doc, baseline_doc) if baseline_doc else None
    parsed_graph = _parse_graph_svg(graph_text)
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
        "graph": parsed_graph,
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
:root{{--bg:#f8fafc;--card:#ffffff;--ink:#101828;--muted:#475467;--border:#d0d5dd;--accent:#175cd3;--accent-bg:#eff8ff;--crit:#b42318;--high:#d92d20;--med:#dc6803;--low:#1570ef;--ok:#027a48;--warn-bg:#fffaeb}}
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
.badge{{display:inline-block;padding:.18rem .55rem;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--border);background:#f2f4f7;color:#344054}}
.badge.serve{{background:#ecfdf3;border-color:#abefc6;color:var(--ok)}}
.sev{{color:#fff;border:none;text-transform:uppercase;letter-spacing:.02em;font-size:.72rem}}
.tabs{{display:flex;flex-wrap:wrap;gap:.4rem;margin:1rem 0}}
.tabs button,.btn{{background:var(--card);color:var(--ink);border:1px solid var(--border);border-radius:6px;padding:.45rem .85rem;font-weight:600;cursor:pointer;font-size:.88rem}}
.tabs button[aria-pressed="true"]{{background:var(--accent);color:#fff;border-color:var(--accent)}}
.btn.primary{{background:var(--accent);color:#fff;border-color:var(--accent)}}
.btn:hover{{filter:brightness(.97)}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:1rem}}
.charts{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1rem;margin-bottom:1rem}}
.controls{{display:grid;grid-template-columns:2fr repeat(4,1fr) auto;gap:.6rem;align-items:end}}
@media(max-width:900px){{.controls{{grid-template-columns:1fr 1fr}}}}
label.fld{{display:flex;flex-direction:column;gap:.25rem;font-size:.78rem;font-weight:600;color:var(--muted)}}
input[type="search"],input[type="text"],select,textarea{{padding:.45rem .6rem;border:1px solid var(--border);border-radius:6px;font:inherit;font-size:.88rem;background:#fff;color:var(--ink);width:100%}}
table{{border-collapse:collapse;width:100%;font-size:.88rem}}
th,td{{border-bottom:1px solid var(--border);padding:.55rem .5rem;text-align:left;vertical-align:top}}
th{{background:#f2f4f7;font-weight:600;white-space:nowrap}}
.scroll{{overflow-x:auto}}
.meta-row{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.5rem;margin-bottom:.6rem;font-size:.85rem;color:var(--muted)}}
.diff-kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.75rem;margin:1rem 0}}
.kpi{{padding:.75rem;border:1px solid var(--border);border-radius:8px;background:#f8fafc}}
.kpi .num{{font-size:1.5rem;font-weight:700}}
.triage-grid{{display:flex;flex-direction:column;gap:.35rem;min-width:190px}}
.triage-status{{font-size:.75rem;color:var(--ok);font-weight:600}}
.empty{{padding:1.25rem;text-align:center;color:var(--muted)}}
.graph-box svg{{width:100%;height:auto;border:1px solid var(--border);border-radius:6px;background:#fcfcfd}}
.hidden{{display:none}}
footer{{text-align:center;color:var(--muted);font-size:.8rem;padding:1.5rem}}
@media print{{.tabs,.controls,.no-print{{display:none!important}}body{{background:#fff}}}}
</style>
</head>
<body>
<header>
  <div class="inner">
    <div>
      <h1 id="hdr-title">{t_esc(lb['dashboard_heading'])}</h1>
      <p class="sub" id="hdr-sub">{t_esc(lb['offline_notice'])}</p>
    </div>
    <div class="badges" id="hdr-badges"></div>
  </div>
</header>
<main class="wrap">
  <div class="tabs no-print" role="tablist">
    <button id="tab-simple" aria-pressed="true">{t_esc(lb['simple_view'])}</button>
    <button id="tab-technical" aria-pressed="false">{t_esc(lb['technical_view'])}</button>
    <button id="tab-diff" aria-pressed="false">{t_esc(lb['diff_view'])}</button>
    <button id="tab-graph" aria-pressed="false" class="hidden">{t_esc(lb['graph_view'])}</button>
    <button id="btn-export-triage" class="btn">{t_esc(lb['triage_export'])}</button>
  </div>

  <section class="charts" id="charts-section" aria-label="Charts"></section>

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
      <button id="f-clear" class="btn">{t_esc(lb['clear_filters'])}</button>
    </div>
  </section>

  <section class="card" id="view" aria-live="polite"></section>
  <section class="card hidden" id="diff-panel" aria-live="polite"></section>
  <section class="card hidden graph-box" id="graph-panel" aria-live="polite"></section>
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
  badges.innerHTML = html;
  if (STATE.graph && STATE.graph.kind && STATE.graph.kind !== 'empty') {{
    document.querySelector('#tab-graph').classList.remove('hidden');
  }}
}}
function initFilters() {{
  const fill = (sel, opts) => {{
    const el = document.querySelector(sel);
    el.innerHTML = '<option value="">' + esc(L.all) + '</option>'
      + opts.map(([v, t]) => '<option value="' + esc(v) + '">' + esc(t) + '</option>').join('');
  }};
  fill('#f-severity', SEV_ORDER.map(s => [s, SEV_LABEL[s] || s]));
  const statuses = [...new Set(STATE.findings.map(f => f.status).filter(Boolean))].sort();
  fill('#f-status', statuses.map(s => [s, s]));
  fill('#f-kev', [['listed', L.kev_listed], ['not_listed', L.kev_not_listed], ['not_applicable', L.kev_na]]);
  const confs = [...new Set([...['high','medium','low','not_determined'], ...STATE.findings.map(f => f.confidence).filter(Boolean)])];
  fill('#f-confidence', confs.map(c => [c, c]));
}}
function filteredFindings() {{
  const q = document.querySelector('#f-search').value.trim().toLowerCase();
  const sev = document.querySelector('#f-severity').value;
  const st = document.querySelector('#f-status').value;
  const kev = document.querySelector('#f-kev').value;
  const conf = document.querySelector('#f-confidence').value;
  return STATE.findings.filter(f => {{
    if (sev && f.severity !== sev) return false;
    if (st && f.status !== st) return false;
    if (kev && f.kev_status !== kev) return false;
    if (conf && f.confidence !== conf) return false;
    if (q) {{
      const hay = [f.finding_id, f.title, f.description, f.asset, (f.source_refs||[]).join(' '), (f.recommendations||[]).join(' '), (f.cve_ids||[]).join(' '), (f.cwe_ids||[]).join(' ')].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
}}
function svgBarChart(title, entries, colorFn) {{
  const max = Math.max(1, ...entries.map(e => e[1]));
  const rowH = 26, top = 28, h = top + entries.length * rowH + 10;
  let bars = '';
  entries.forEach(([label, val], i) => {{
    const y = top + i * rowH;
    const w = Math.max(val > 0 ? 4 : 0, Math.round((val / max) * 165));
    bars += '<text x="2" y="' + (y + 15) + '" font-size="11" fill="#344054">' + esc(label.slice(0,16)) + '</text>'
      + '<rect x="115" y="' + (y + 3) + '" width="165" height="14" rx="3" fill="#eaecf0"/>'
      + '<rect x="115" y="' + (y + 3) + '" width="' + w + '" height="14" rx="3" fill="' + colorFn(label, i) + '"/>'
      + '<text x="288" y="' + (y + 15) + '" font-size="11" font-weight="600" fill="#101828">' + val + '</text>';
  }});
  return '<div class="card" style="margin:0"><svg viewBox="0 0 320 ' + h + '" role="img" aria-label="' + esc(title) + '">'
    + '<text x="2" y="16" font-size="12" font-weight="700" fill="#101828">' + esc(title) + '</text>' + bars + '</svg></div>';
}}
function renderCharts(rows) {{
  const sevCounts = {{}};
  SEV_ORDER.forEach(s => sevCounts[s] = 0);
  const stCounts = {{}};
  const kevCounts = {{listed:0, not_listed:0, not_applicable:0}};
  rows.forEach(f => {{
    sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;
    stCounts[f.status || 'unknown'] = (stCounts[f.status || 'unknown'] || 0) + 1;
    if (f.kev_status === 'listed') kevCounts.listed++;
    else if (f.kev_status === 'not_listed') kevCounts.not_listed++;
    else kevCounts.not_applicable++;
  }});
  const sevEntries = SEV_ORDER.map(s => [SEV_LABEL[s] || s, sevCounts[s] || 0, s]);
  const stEntries = Object.entries(stCounts).sort((a,b) => b[1]-a[1]).slice(0,6);
  if (!stEntries.length) stEntries.push([L.unverified, 0]);
  const kevEntries = [[L.kev_listed, kevCounts.listed], [L.kev_not_listed, kevCounts.not_listed], [L.kev_na, kevCounts.not_applicable]];
  document.querySelector('#charts-section').innerHTML =
    svgBarChart(L.chart_severity, sevEntries.map(e => [e[0], e[1]]), (_, i) => STATE.severity_colors[SEV_ORDER[i]] || '#667085')
    + svgBarChart(L.chart_status, stEntries, () => '#175cd3')
    + svgBarChart(L.chart_kev, kevEntries, (_, i) => ['#b42318','#027a48','#667085'][i] || '#667085');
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
      return '<tr><td><strong>' + esc(f.finding_id) + '</strong></td>'
        + '<td>' + esc(f.title) + (f.asset ? '<div class="sub">' + esc(L.asset) + ': ' + esc(f.asset) + '</div>' : '') + '</td>'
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
function exportTriage() {{
  const blob = new Blob([JSON.stringify({{assessment_id: STATE.meta.assessment_id, exported_at: new Date().toISOString(), decisions: triageMap}}, null, 2)], {{type:'application/json'}});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = (STATE.meta.assessment_id || 'loto') + '.triage.json';
  a.click();
  URL.revokeObjectURL(a.href);
}}
initHeader();
initFilters();
document.querySelector('#tab-simple').onclick = () => switchTab('simple');
document.querySelector('#tab-technical').onclick = () => switchTab('technical');
document.querySelector('#tab-diff').onclick = () => switchTab('diff');
document.querySelector('#tab-graph').onclick = () => switchTab('graph');
document.querySelector('#btn-export-triage').onclick = exportTriage;
['#f-search','#f-severity','#f-status','#f-kev','#f-confidence'].forEach(sel => {{
  document.querySelector(sel).addEventListener('input', () => renderTable(currentTab === 'technical'));
  document.querySelector(sel).addEventListener('change', () => renderTable(currentTab === 'technical'));
}});
document.querySelector('#f-clear').onclick = () => {{
  ['#f-search','#f-severity','#f-status','#f-kev','#f-confidence'].forEach(sel => document.querySelector(sel).value = '');
  renderTable(currentTab === 'technical');
}};
loadTriage().then(() => switchTab('simple'));
</script>
</body>
</html>'''


def dashboard_dual(
    doc: dict[str, Any],
    path: pathlib.Path,
    lang: str = "en",
    *,
    baseline_doc: dict[str, Any] | None = None,
    graph_text: str = "",
    serve_mode: bool = False,
) -> None:
    """Genera un dashboard dual HTML offline, bilingüe e interactivo."""
    page = _render_dashboard_html(
        doc,
        lang=lang,
        baseline_doc=baseline_doc,
        graph_text=graph_text,
        serve_mode=serve_mode,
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
    graph_text: str = "",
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
        graph_text=graph_text,
        serve_mode=True,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(rendered, encoding="utf-8")
    page_bytes = rendered.encode("utf-8")
    scheme = "http" + "://"

    def _read_triage() -> dict[str, Any]:
        if triage_file.is_file():
            try:
                loaded = json.loads(triage_file.read_text(encoding="utf-8"))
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
            allowed = (
                f"{scheme}{loopback}:{self.server.server_port}",
                f"{scheme}localhost:{self.server.server_port}",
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


def export_markdown(doc: dict[str, Any], path: pathlib.Path, lang: str = "en") -> None:
    path.write_text("\n".join(_lines(doc, technical=True, lang=lang)) + "\n", encoding="utf-8")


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
