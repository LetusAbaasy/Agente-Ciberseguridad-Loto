"""Reportes avanzados offline: métricas multi-ciclo (MTTR), informe Retest/Cierre y deck ejecutivo HTML."""
from __future__ import annotations

import datetime as dt
import html
import pathlib
from collections.abc import Mapping
from typing import Any

from .. import __version__
from ..charts import render_assessment_charts
from ..i18n import normalize_lang


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _parse_iso_date(raw: Any) -> dt.date | None:
    text = str(raw or "").strip()
    if len(text) < 10:
        return None
    try:
        return dt.date.fromisoformat(text[:10])
    except ValueError:
        return None


def _findings_index(doc: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    result: dict[str, Mapping[str, Any]] = {}
    for item in doc.get("findings", []) if isinstance(doc.get("findings"), list) else []:
        if not isinstance(item, Mapping):
            continue
        fid = str(item.get("finding_id") or item.get("id") or "").strip()
        if fid:
            result[fid] = item
    return result


def compute_remediation_metrics(
    baseline_doc: Mapping[str, Any],
    current_doc: Mapping[str, Any],
) -> dict[str, Any]:
    """Calcula delta de remediación entre dos cortes: cerrados, persistentes, nuevos, reabiertos y MTTR."""
    base = _findings_index(baseline_doc)
    curr = _findings_index(current_doc)
    base_date = _parse_iso_date(baseline_doc.get("created_at") or baseline_doc.get("date"))
    curr_date = _parse_iso_date(current_doc.get("created_at") or current_doc.get("date"))
    elapsed_days = (curr_date - base_date).days if (base_date and curr_date and curr_date >= base_date) else None

    closed_states = {"remediated", "closed", "mitigated", "resolved"}
    remediated: list[str] = []
    persistent: list[str] = []
    reopened: list[str] = []
    new_items: list[str] = []

    for fid, old in base.items():
        old_st = str(old.get("status") or "open").strip().lower()
        if fid not in curr:
            remediated.append(fid)
            continue
        new_st = str(curr[fid].get("status") or "open").strip().lower()
        if new_st in closed_states and old_st not in closed_states:
            remediated.append(fid)
        elif old_st in closed_states and new_st not in closed_states:
            reopened.append(fid)
        elif new_st not in closed_states:
            persistent.append(fid)

    for fid in curr:
        if fid not in base:
            new_items.append(fid)

    total_base = len(base)
    closure_rate = round((len(remediated) / total_base) * 100.0, 1) if total_base else 0.0
    mttr_days = round(elapsed_days, 1) if (elapsed_days is not None and remediated) else None

    return {
        "baseline_total": total_base,
        "current_total": len(curr),
        "remediated": sorted(remediated),
        "persistent": sorted(persistent),
        "reopened": sorted(reopened),
        "new": sorted(new_items),
        "closure_rate_pct": closure_rate,
        "mttr_days": mttr_days,
        "elapsed_days": elapsed_days,
    }


def export_retest_report(
    baseline_doc: Mapping[str, Any],
    current_doc: Mapping[str, Any],
    path: pathlib.Path,
    *,
    lang: str = "es",
) -> dict[str, Any]:
    """Exporta un informe HTML5 de Retest / Cierre comparando hallazgos base vs. corte actual."""
    l_code = normalize_lang(lang)
    is_es = l_code == "es"
    metrics = compute_remediation_metrics(baseline_doc, current_doc)
    base = _findings_index(baseline_doc)
    curr = _findings_index(current_doc)
    title = (
        f"Informe de Retest y Cierre — {current_doc.get('assessment_id') or 'Loto'}"
        if is_es
        else f"Retest & Closure Report — {current_doc.get('assessment_id') or 'Loto'}"
    )

    rows: list[str] = []
    buckets: list[tuple[str, str, list[str]]] = [
        ("Remediado" if is_es else "Remediated", "#15803d", metrics["remediated"]),
        ("Persistente" if is_es else "Persistent", "#c2410c", metrics["persistent"]),
        ("Reabierto" if is_es else "Reopened", "#991b1b", metrics["reopened"]),
        ("Nuevo" if is_es else "New", "#1d4ed8", metrics["new"]),
    ]
    for label, color, fids in buckets:
        for fid in fids:
            item = curr.get(fid) or base.get(fid) or {}
            ftitle = str(item.get("title") or fid)
            sev = str(item.get("severity") or "info").upper()
            ev = str(item.get("evidence") or "")[:180]
            rows.append(
                f'<tr><th scope="row"><code>{_esc(fid)}</code></th>'
                f"<td>{_esc(ftitle)}</td>"
                f"<td>{_esc(sev)}</td>"
                f'<td><span class="tag" style="background:{color}">{_esc(label)}</span></td>'
                f"<td>{_esc(ev or '—')}</td></tr>"
            )

    mttr_txt = f"{metrics['mttr_days']} d" if metrics["mttr_days"] is not None else "N/A"
    html_out = (
        f'<!DOCTYPE html><html lang="{_esc(l_code)}"><head><meta charset="utf-8">'
        f"<title>{_esc(title)}</title><style>"
        "body{font-family:system-ui,sans-serif;color:#0f172a;margin:24px;line-height:1.45}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:16px 0}"
        ".kpi{border:1px solid #cbd5e1;border-radius:8px;padding:10px;text-align:center;background:#f8fafc}"
        ".kpi strong{display:block;font-size:1.5rem}"
        "table{width:100%;border-collapse:collapse;margin-top:12px;font-size:.9rem}"
        "th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top}"
        "thead th{background:#f1f5f9}.tag{color:#fff;padding:2px 7px;border-radius:4px;font-size:.75rem;font-weight:700}"
        ".signoff{margin-top:20px;border:1px solid #cbd5e1;border-radius:8px;padding:12px;background:#f8fafc}"
        "</style></head><body>"
        f"<header><h1>{_esc(title)}</h1>"
        f"<p>Loto v{_esc(__version__)} · {'Tasa de cierre' if is_es else 'Closure rate'}: {metrics['closure_rate_pct']}% · MTTR: {_esc(mttr_txt)}</p></header>"
        '<section class="kpis">'
        f'<div class="kpi"><strong>{len(metrics["remediated"])}</strong><span>{"Remediados" if is_es else "Remediated"}</span></div>'
        f'<div class="kpi"><strong>{len(metrics["persistent"])}</strong><span>{"Persistentes" if is_es else "Persistent"}</span></div>'
        f'<div class="kpi"><strong>{len(metrics["reopened"])}</strong><span>{"Reabiertos" if is_es else "Reopened"}</span></div>'
        f'<div class="kpi"><strong>{len(metrics["new"])}</strong><span>{"Nuevos" if is_es else "New"}</span></div>'
        "</section>"
        f"<table><caption>{'Detalle comparativo' if is_es else 'Comparative detail'}</caption><thead><tr>"
        f'<th scope="col">ID</th><th scope="col">{"Hallazgo" if is_es else "Finding"}</th>'
        f'<th scope="col">{"Severidad" if is_es else "Severity"}</th>'
        f'<th scope="col">{"Resultado" if is_es else "Outcome"}</th>'
        f'<th scope="col">{"Evidencia" if is_es else "Evidence"}</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table>"
        f'<section class="signoff"><h2>{"Aprobación y cierre humano" if is_es else "Human sign-off & closure"}</h2>'
        f"<p>{'Revisor' if is_es else 'Reviewer'}: ______________________ &nbsp; "
        f"{'Fecha' if is_es else 'Date'}: ______________ &nbsp; "
        f"{'Firma / Referencia' if is_es else 'Signature / Ref'}: ______________________</p></section>"
        "</body></html>"
    )
    target = path.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html_out, encoding="utf-8")
    return {
        "status": "exported",
        "path": target.as_posix(),
        "metrics": metrics,
    }


def export_executive_deck(
    doc: Mapping[str, Any],
    path: pathlib.Path,
    *,
    lang: str = "es",
) -> dict[str, Any]:
    """Exporta una presentación ejecutiva offline de un solo archivo HTML navegable con flechas."""
    l_code = normalize_lang(lang)
    is_es = l_code == "es"
    title = str(doc.get("title") or doc.get("assessment_id") or "Loto Executive Deck")
    assessment_id = str(doc.get("assessment_id") or "N/A")
    findings = [f for f in doc.get("findings", []) if isinstance(f, Mapping)]
    crit = sum(1 for f in findings if str(f.get("severity") or "").lower() == "critical")
    high = sum(1 for f in findings if str(f.get("severity") or "").lower() == "high")
    kev = sum(
        1 for f in findings
        if str(f.get("kev_status") or (f.get("risk_adjustment", {}) if isinstance(f.get("risk_adjustment"), Mapping) else {}).get("kev_status") or "").lower()
        in {"listed", "true", "yes", "active"}
    )
    charts = render_assessment_charts(doc, lang=l_code)
    top_items = "".join(
        f"<li><strong>{_esc(f.get('finding_id') or '')}</strong> [{_esc(str(f.get('severity') or '').upper())}] — {_esc(f.get('title') or '')}</li>"
        for f in findings if str(f.get("severity") or "").lower() in {"critical", "high"}
    ) or f"<li>{'Sin hallazgos críticos o altos' if is_es else 'No critical or high findings'}</li>"

    from .pdf_unicode import _svg_risk_matrix_5x5

    risk_matrix_svg = _svg_risk_matrix_5x5([dict(f) for f in findings], l_code)
    slides = [
        f'<section class="slide active"><h1>{_esc(title)}</h1>'
        f'<p class="lead">Agente Ciberseguridad Loto v{_esc(__version__)} · {_esc(assessment_id)}</p>'
        f'<p class="hint">{"Usa ← y → para navegar" if is_es else "Use ← and → to navigate"}</p></section>',
        f'<section class="slide"><h2>{"Resumen de riesgo" if is_es else "Risk summary"}</h2>'
        '<div class="deck-kpis">'
        f'<div class="dk"><strong>{len(findings)}</strong><span>Total</span></div>'
        f'<div class="dk crit"><strong>{crit}</strong><span>{"Críticos" if is_es else "Critical"}</span></div>'
        f'<div class="dk warn"><strong>{high}</strong><span>{"Altos" if is_es else "High"}</span></div>'
        f'<div class="dk crit"><strong>{kev}</strong><span>KEV</span></div>'
        f"</div></section>",
        f'<section class="slide"><h2>{"Distribución por severidad y Pareto CWE" if is_es else "Severity distribution & CWE Pareto"}</h2>'
        f'<div class="deck-charts">{charts.get("severity_bar", "")}{charts.get("cwe_pareto", "")}</div></section>',
        f'<section class="slide"><h2>{"Embudo de triage y mapa de calor" if is_es else "Triage funnel & heatmap"}</h2>'
        f'<div class="deck-charts">{charts.get("triage_funnel", "")}{charts.get("asset_heatmap", "")}</div></section>',
        f'<section class="slide"><h2>{"Matriz de riesgo 5×5" if is_es else "5×5 risk matrix"}</h2>'
        f'<div class="deck-matrix">{risk_matrix_svg}</div></section>',
        f'<section class="slide"><h2>{"Prioridades inmediatas" if is_es else "Immediate priorities"}</h2>'
        f'<ul class="deck-list">{top_items}</ul></section>',
    ]
    html_out = (
        f'<!DOCTYPE html><html lang="{_esc(l_code)}"><head><meta charset="utf-8">'
        f"<title>{_esc(title)}</title><style>"
        "*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;height:100vh;display:flex;flex-direction:column}"
        ".slide{display:none;flex:1;padding:48px 64px;flex-direction:column;justify-content:center}"
        ".slide.active{display:flex}h1{font-size:2.6rem;margin:0 0 12px}h2{font-size:1.8rem;margin:0 0 24px}"
        ".lead{font-size:1.2rem;color:#94a3b8}.hint{margin-top:28px;font-size:.9rem;color:#64748b}"
        ".deck-kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:18px}"
        ".dk{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;text-align:center}"
        ".dk strong{display:block;font-size:2.6rem}.dk.crit strong{color:#f87171}.dk.warn strong{color:#fbbf24}"
        ".deck-charts{display:grid;grid-template-columns:1fr 1fr;gap:18px;background:#ffffff;color:#0f172a;padding:18px;border-radius:12px}"
        ".deck-charts svg{width:100%;height:auto}"
        ".deck-matrix{display:flex;justify-content:center;background:#ffffff;color:#0f172a;padding:24px;border-radius:12px}"
        ".deck-matrix svg{width:min(100%,520px);height:auto}"
        ".deck-list{font-size:1.15rem;line-height:1.7}"
        ".nav{display:flex;justify-content:space-between;align-items:center;padding:12px 24px;background:#1e293b;border-top:1px solid #334155}"
        ".nav button{cursor:pointer;background:#175cd3;color:#fff;border:0;border-radius:6px;padding:8px 16px;font-weight:600}"
        "@page{size:A4 landscape;margin:12mm}"
        "@media print{body{height:auto;display:block;background:#fff;color:#0f172a}"
        ".slide{display:flex!important;page-break-after:always;break-after:page;min-height:175mm;background:#fff;color:#0f172a;border:1px solid #e2e8f0;border-radius:8px;margin-bottom:8mm}"
        ".dk{background:#f8fafc;border-color:#cbd5e1;color:#0f172a}"
        ".nav,.hint{display:none!important}}"
        "</style></head><body>"
        + "".join(slides)
        + '<div class="nav"><button type="button" id="prev">←</button><span id="counter">1 / '
        + str(len(slides))
        + '</span><button type="button" id="next">→</button></div>'
        "<script>(function(){"
        "const slides=[...document.querySelectorAll('.slide')];let i=0;"
        "const show=n=>{i=(n+slides.length)%slides.length;slides.forEach((s,k)=>s.classList.toggle('active',k===i));document.getElementById('counter').textContent=(i+1)+' / '+slides.length;};"
        "document.getElementById('prev').onclick=()=>show(i-1);"
        "document.getElementById('next').onclick=()=>show(i+1);"
        "document.addEventListener('keydown',e=>{if(e.key==='ArrowRight')show(i+1);if(e.key==='ArrowLeft')show(i-1);});"
        "})();</script></body></html>"
    )
    target = path.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html_out, encoding="utf-8")
    return {
        "status": "exported",
        "path": target.as_posix(),
        "slides": len(slides),
    }
