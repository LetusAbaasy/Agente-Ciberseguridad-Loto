"""Exportador PDF moderno con soporte Unicode completo mediante ruta HTML -> PDF.

Cuando el extra opcional ``weasyprint`` (``pip install agente-loto[pdf-unicode]``) está
disponible genera un PDF binario real con fuentes Unicode, estilos ``@page``, tabla de
contenido con números de página, marcadores ``bookmark-level`` y variante ``pdf/ua-1``
si la versión instalada la admite.
Si no está instalado, produce HTML imprimible accesible UTF-8 con reglas ``@media print``.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import pathlib
import re
from typing import Any

from .. import __version__
from ..audience import filter_findings_for_audience, normalize_audience
from ..charts import render_assessment_charts
from ..i18n import normalize_lang


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _anchor_slug(value: Any) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(value or "item").strip()).strip("-").lower()
    return cleaned or "item"


def has_weasyprint() -> bool:
    """Indica si el extra opcional ``weasyprint`` está instalado en el entorno."""
    try:
        import weasyprint  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return False
    return True


def _doc_sha256(doc: dict[str, Any]) -> str:
    canonical = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _roadmap_buckets(visible: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    d30: list[dict[str, Any]] = []
    d60: list[dict[str, Any]] = []
    d90: list[dict[str, Any]] = []
    for item in visible:
        sev = str(item.get("severity") or "info").lower()
        ssvc_raw = item.get("ssvc")
        ssvc: dict[str, Any] = ssvc_raw if isinstance(ssvc_raw, dict) else {}
        decision = str(item.get("ssvc_decision") or ssvc.get("decision") or "").lower()
        ra_raw = item.get("risk_adjustment")
        ra: dict[str, Any] = ra_raw if isinstance(ra_raw, dict) else {}
        kev = str(item.get("kev_status") or ra.get("kev_status") or "").lower()
        if kev in {"listed", "true", "yes", "active"} or sev == "critical" or decision == "act":
            d30.append(item)
        elif sev == "high" or decision == "attend":
            d60.append(item)
        else:
            d90.append(item)
    return d30, d60, d90


def _svg_risk_matrix_5x5(visible: list[dict[str, Any]], l_code: str) -> str:
    """Genera una matriz de riesgo 5×5 SVG offline (Probabilidad × Impacto)."""
    is_es = l_code == "es"
    grid = [[0 for _ in range(5)] for _ in range(5)]
    sev_to_impact = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    for item in visible:
        sev = str(item.get("severity") or "info").lower()
        imp = sev_to_impact.get(sev, 0)
        epss_raw = item.get("epss_score")
        epss = float(epss_raw) if isinstance(epss_raw, (int, float)) else (0.75 if sev == "critical" else 0.45 if sev == "high" else 0.2)
        if epss > 1.0:
            epss /= 100.0
        prob = min(4, max(0, int(epss * 5)))
        grid[4 - prob][imp] += 1

    cell_w, cell_h, ox, oy = 46, 30, 34, 24
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {ox + 5 * cell_w + 10} {oy + 5 * cell_h + 24}" '
        f'width="274" height="198" role="img" aria-label="{"Matriz de riesgo 5x5" if is_es else "5x5 risk matrix"}">',
        f'<text x="4" y="15" font-size="11" font-weight="700" fill="#0f172a">{"Matriz de riesgo 5×5" if is_es else "5×5 risk matrix"}</text>',
    ]
    for r in range(5):
        prob_lvl = 5 - r
        parts.append(f'<text x="16" y="{oy + r * cell_h + 19}" font-size="9" text-anchor="middle" fill="#475569">P{prob_lvl}</text>')
        for c in range(5):
            score = prob_lvl * (c + 1)
            bg = "#991b1b" if score >= 16 else "#ea580c" if score >= 10 else "#eab308" if score >= 5 else "#bbf7d0"
            fg = "#ffffff" if score >= 10 else "#0f172a"
            cnt = grid[r][c]
            x = ox + c * cell_w
            y = oy + r * cell_h
            parts.append(
                f'<rect x="{x}" y="{y}" width="{cell_w - 2}" height="{cell_h - 2}" rx="3" fill="{bg}" stroke="#ffffff" stroke-width="1"/>'
                f'<text x="{x + (cell_w - 2) / 2:.1f}" y="{y + 18}" font-size="10" font-weight="700" text-anchor="middle" fill="{fg}">{cnt if cnt else ""}</text>'
            )
    for c in range(5):
        parts.append(f'<text x="{ox + c * cell_w + (cell_w - 2) / 2:.1f}" y="{oy + 5 * cell_h + 14}" font-size="9" text-anchor="middle" fill="#475569">I{c + 1}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _roadmap_html(visible: list[dict[str, Any]], l_code: str, *, link_rows: bool) -> str:
    d30, d60, d90 = _roadmap_buckets(visible)
    is_es = l_code == "es"
    heading = "Hoja de ruta de remediación (30 / 60 / 90 días)" if is_es else "Remediation roadmap (30 / 60 / 90 days)"
    back_label = "↑ Índice" if is_es else "↑ Contents"
    buckets = [
        ("0–30 días (Inmediato / KEV / Act)" if is_es else "0–30 days (Immediate / KEV / Act)", d30),
        ("31–60 días (Alta / Attend)" if is_es else "31–60 days (High / Attend)", d60),
        ("61–90 días (Media / Baja / Track)" if is_es else "61–90 days (Medium / Low / Track)", d90),
    ]
    cols: list[str] = []
    for label, items in buckets:
        lis_parts: list[str] = []
        for i in items[:12]:
            fid = str(i.get("finding_id") or i.get("id") or "")
            ftitle = str(i.get("title") or "")
            if link_rows and fid:
                slug = _anchor_slug(fid)
                lis_parts.append(f'<li><a href="#finding-{_esc(slug)}"><strong>{_esc(fid)}</strong></a>: {_esc(ftitle)}</li>')
            else:
                lis_parts.append(f"<li><strong>{_esc(fid)}</strong>: {_esc(ftitle)}</li>")
        lis = "".join(lis_parts) or f"<li><em>{'Sin elementos' if is_es else 'No items'}</em></li>"
        cols.append(f'<div class="rm-col"><h3>{_esc(label)} ({len(items)})</h3><ul>{lis}</ul></div>')
    return (
        f'<section id="sec-roadmap" aria-labelledby="roadmap-heading">'
        f'<div class="sec-head"><h2 id="roadmap-heading">{_esc(heading)}</h2>'
        f'<a class="back-top" href="#toc">{_esc(back_label)}</a></div>'
        f'<div class="rm-grid">{"".join(cols)}</div></section>'
    )


def _pdf_text(value: Any) -> str:
    text = str(value if value is not None else "")
    try:
        encoded = text.encode("cp1252")
    except UnicodeEncodeError:
        encoded = text.encode("cp1252", errors="replace")
    escaped = []
    for byte in encoded:
        if byte in (ord("\\"), ord("("), ord(")")):
            escaped.append(chr(byte).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)"))
        elif 32 <= byte <= 126:
            escaped.append(chr(byte))
        else:
            escaped.append(f"\\{byte:03o}")
    return "".join(escaped)


def _export_native_pdf(
    doc: dict[str, Any],
    path: pathlib.Path,
    *,
    lang: str,
    audience: str,
) -> dict[str, Any]:
    """Escribe un PDF básico sin dependencias externas y adjunta el HTML Unicode completo."""
    html_content = render_printable_unicode_html(doc, lang=lang, audience=audience)
    title = str(doc.get("title") or doc.get("assessment_id") or "Loto Assessment")
    lines = [
        title,
        f"Assessment: {doc.get('assessment_id') or 'N/A'}",
        f"Classification: {doc.get('classification') or 'N/A'}",
        f"Audience: {audience}",
        "",
    ]
    findings = doc.get("findings")
    if isinstance(findings, list):
        for finding in findings[:80]:
            if not isinstance(finding, dict):
                continue
            lines.append(
                f"{finding.get('finding_id') or 'Finding'}"
                f" [{finding.get('severity') or 'info'}] "
                f"{finding.get('title') or ''}"
            )

    content_lines = ["BT", "/F1 11 Tf", "50 790 Td", "14 TL"]
    for line in lines:
        content_lines.append(f"({_pdf_text(line)}) Tj")
        content_lines.append("T*")
    content_lines.append("ET")
    content = ("\n".join(content_lines) + "\n").encode("latin-1")

    html_bytes = html_content.encode("utf-8")
    objects: dict[int, bytes] = {
        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 7 0 R >> >>",
        2: b"<< /Type /Pages /Kids [8 0 R] /Count 1 >>",
        3: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        4: b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"endstream",
        5: b"<< /Type /EmbeddedFile /Subtype /text#2Fhtml /Length " + str(len(html_bytes)).encode("ascii") + b" >>\nstream\n" + html_bytes + b"endstream",
        6: b"<< /Type /Filespec /F (unicode-report.html) /UF (unicode-report.html) /EF << /F 5 0 R >> >>",
        7: b"<< /Names [(unicode-report.html) 6 0 R] >>",
        8: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents 4 0 R >>",
    }

    pdf = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0] * 9
    for number in range(1, 9):
        offsets[number] = len(pdf)
        pdf.extend(f"{number} 0 obj\n".encode("ascii"))
        pdf.extend(objects[number])
        pdf.extend(b"\nendobj\n")
    xref_offset = len(pdf)
    pdf.extend("xref\n0 9\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for number in range(1, 9):
        pdf.extend(f"{offsets[number]:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        (
            f"trailer\n<< /Size 9 /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pdf)
    return {
        "status": "exported",
        "engine": "native-pdf-utf8-html",
        "path": path.as_posix(),
        "unicode": True,
        "pdf_ua": False,
        "embedded_unicode_html": True,
    }


def render_printable_unicode_html(
    doc: dict[str, Any],
    *,
    lang: str = "es",
    audience: str = "soc",
) -> str:
    """Genera HTML5 semántico, accesible (PDF/UA-1 ready) con portada, TOC, marcadores, anclas y gráficos SVG."""
    l_code = normalize_lang(lang)
    raw_aud = str(audience or "soc").strip().lower()
    is_grc_aud = raw_aud in {"grc", "audit", "auditor"}
    aud = "auditor" if is_grc_aud else normalize_audience(audience)
    is_es = l_code == "es"
    visible, suppressed = filter_findings_for_audience(doc, aud)
    title = str(doc.get("title") or doc.get("assessment_id") or "Loto Assessment")
    assessment_id = str(doc.get("assessment_id") or "N/A")
    classification = str(doc.get("classification") or "Confidencial")
    utc_now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    source_hash = _doc_sha256(doc)[:16]
    include_table = aud != "executive"

    sev_colors = {
        "critical": "#991b1b",
        "high": "#c2410c",
        "medium": "#a16207",
        "low": "#15803d",
        "info": "#1d4ed8",
    }

    sev_counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for item in visible:
        s = str(item.get("severity") or "info").lower()
        sev_counts[s if s in sev_counts else "info"] += 1

    # Charts embedded directly as inline SVG + 5x5 risk matrix
    charts_map = render_assessment_charts(doc, lang=l_code)
    selected_charts = ["severity_bar", "triage_funnel", "cwe_pareto", "asset_heatmap"]
    charts_html = "".join(
        f'<figure class="pdf-chart">{charts_map[k]}</figure>'
        for k in selected_charts
        if k in charts_map
    )
    charts_html += f'<figure class="pdf-chart">{_svg_risk_matrix_5x5(visible, l_code)}</figure>'
    back_label = "↑ Índice" if is_es else "↑ Contents"
    charts_section = (
        f'<section id="sec-charts" aria-labelledby="charts-heading">'
        f'<div class="sec-head"><h2 id="charts-heading">'
        f'{"Visualizaciones clave" if is_es else "Key visualizations"}</h2>'
        f'<a class="back-top" href="#toc">{_esc(back_label)}</a></div>'
        f'<div class="charts-grid">{charts_html}</div></section>'
    )

    sev_labels_es = {
        "critical": "CRÍTICA",
        "high": "ALTA",
        "medium": "MEDIA",
        "low": "BAJA",
        "info": "INFORMATIVA",
    }
    status_labels_es = {
        "open": "abierto",
        "confirmed": "confirmado",
        "unverified": "sin verificar",
        "in_progress": "en progreso",
        "mitigated": "mitigado",
        "remediated": "remediado",
        "resolved": "resuelto",
        "closed": "cerrado",
        "accepted": "aceptado",
    }
    aud_labels_es = {
        "executive": "Ejecutiva",
        "auditor": "Auditoría",
        "soc": "SOC",
        "dev": "Ingeniería",
    }

    # Audience-aware table columns with row anchors (#finding-<slug>)
    rows_html: list[str] = []
    for item in visible:
        sev = str(item.get("severity") or "info").lower()
        color = sev_colors.get(sev, "#334155")
        sev_label = sev_labels_es.get(sev, sev.upper()) if is_es else sev.upper()
        fid = str(item.get("finding_id") or item.get("id") or "")
        slug = _anchor_slug(fid)
        ftitle = str(item.get("title") or fid)
        owner = str(item.get("owner") or "")
        sla = str(item.get("sla_due") or item.get("sla_due_date") or "")
        status_raw = str(item.get("status") or "open")
        status = status_labels_es.get(status_raw.lower(), status_raw) if is_es else status_raw
        ssvc_raw = item.get("ssvc")
        ssvc: dict[str, Any] = ssvc_raw if isinstance(ssvc_raw, dict) else {}
        decision = str(item.get("ssvc_decision") or ssvc.get("decision") or "")
        frameworks = item.get("compliance_frameworks") or item.get("frameworks") or []
        fw_text = ", ".join(str(x) for x in frameworks) if isinstance(frameworks, list) else str(frameworks)
        col4 = _esc(fw_text or "—") if is_grc_aud else _esc(decision)
        rows_html.append(
            f'<tr id="finding-{_esc(slug)}"><th scope="row"><code>{_esc(fid)}</code></th>'
            f"<td>{_esc(ftitle)}</td>"
            f'<td><span class="sev" style="background:{color}">{_esc(sev_label)}</span></td>'
            f"<td>{col4}</td>"
            f"<td>{_esc(status)}</td><td>{_esc(owner)}</td><td>{_esc(sla)}</td></tr>"
        )

    aud_display = aud_labels_es.get(aud, aud) if is_es else aud
    th_id = "ID"
    th_title = "Hallazgo" if is_es else "Finding"
    th_sev = "Severidad" if is_es else "Severity"
    th_col4 = ("Marcos" if is_es else "Frameworks") if is_grc_aud else "SSVC"
    th_status = "Estado" if is_es else "Status"
    th_owner = "Responsable" if is_es else "Owner"
    th_sla = "SLA"
    sup_label = "Suprimidos VEX" if is_es else "VEX Suppressed"
    skip_label = "Saltar al contenido principal" if is_es else "Skip to main content"
    summary_label = "Resumen ejecutivo" if is_es else "Executive summary"
    toc_label = "Tabla de contenido" if is_es else "Table of contents"
    table_heading = "Detalle de hallazgos" if is_es else "Findings detail"
    table_caption = (
        "Hallazgos priorizados de ciberseguridad" if is_es else "Prioritized cybersecurity findings"
    )
    meta_desc = (
        f"Informe accesible PDF/UA generado offline por Agente Ciberseguridad Loto ({len(visible)} hallazgos visibles)."
        if is_es
        else f"Offline PDF/UA-ready report generated by Agente Ciberseguridad Loto ({len(visible)} visible findings)."
    )

    kpis_html = (
        '<div class="kpi-row">'
        f'<div class="kpi"><strong>{len(visible)}</strong><span>{"Visibles" if is_es else "Visible"}</span></div>'
        f'<div class="kpi"><strong>{sev_counts["critical"]}</strong><span>{"Críticos" if is_es else "Critical"}</span></div>'
        f'<div class="kpi"><strong>{sev_counts["high"]}</strong><span>{"Altos" if is_es else "High"}</span></div>'
        f'<div class="kpi"><strong>{len(suppressed)}</strong><span>{_esc(sup_label)}</span></div>'
        "</div>"
    )

    toc_entries = [
        ("sec-summary", summary_label),
        ("sec-charts", "Visualizaciones clave" if is_es else "Key visualizations"),
        ("sec-roadmap", "Hoja de ruta de remediación (30 / 60 / 90 días)" if is_es else "Remediation roadmap (30 / 60 / 90 days)"),
    ]
    if include_table:
        toc_entries.append(("sec-findings", table_heading))
    toc_html = (
        f'<nav id="toc" class="toc" aria-label="{_esc(toc_label)}">'
        f"<h2>{_esc(toc_label)}</h2><ol>"
        + "".join(f'<li><a href="#{sec_id}">{_esc(lbl)}</a></li>' for sec_id, lbl in toc_entries)
        + "</ol></nav>"
    )

    cover_html = ""
    if aud == "executive" or is_grc_aud:
        cover_html = (
            f'<section class="cover" aria-label="{"Portada" if is_es else "Cover"}">'
            f'<p class="cover-kicker">Agente Ciberseguridad Loto · {_esc(classification)}</p>'
            f'<h1 class="cover-title">{_esc(title)}</h1>'
            f'<p class="cover-meta">{"Caso" if is_es else "Case"}: {_esc(assessment_id)} · '
            f'{"Audiencia" if is_es else "Audience"}: {_esc(aud_display)} · {_esc(utc_now)}</p>'
            f'<p class="cover-hash">SHA-256: <code>{_esc(source_hash)}</code> · Loto v{_esc(__version__)}</p>'
            "</section>"
        )

    table_section = ""
    if include_table:
        table_section = (
            f'<section id="sec-findings" aria-labelledby="findings-heading">'
            f'<div class="sec-head"><h2 id="findings-heading">{_esc(table_heading)}</h2>'
            f'<a class="back-top" href="#toc">{_esc(back_label)}</a></div>'
            f"<table><caption>{_esc(table_caption)}</caption><thead><tr>"
            f'<th scope="col">{th_id}</th><th scope="col">{th_title}</th><th scope="col">{th_sev}</th>'
            f'<th scope="col">{th_col4}</th><th scope="col">{th_status}</th><th scope="col">{th_owner}</th><th scope="col">{th_sla}</th>'
            "</tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table></section>"
        )

    page_word = "Página" if is_es else "Page"
    of_word = "de" if is_es else "of"
    safe_hdr = classification.replace('"', "'")
    safe_case = assessment_id.replace('"', "'")

    return (
        f'<!DOCTYPE html><html lang="{_esc(l_code)}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<meta name="description" content="{_esc(meta_desc)}">'
        '<meta name="generator" content="Agente Ciberseguridad Loto (PDF/UA-ready)">'
        f"<title>{_esc(title)}</title>"
        "<style>"
        f'@page {{ size: A4; margin: 18mm 14mm 18mm 14mm; '
        f'@top-left {{ content: "{safe_case}"; font-size: 7.5pt; color: #64748b; }} '
        f'@top-right {{ content: "{safe_hdr}"; font-size: 7.5pt; color: #64748b; }} '
        f'@bottom-left {{ content: "Agente Ciberseguridad Loto v{__version__}"; font-size: 7.5pt; color: #64748b; }} '
        f'@bottom-right {{ content: "{page_word} " counter(page) " {of_word} " counter(pages); font-size: 7.5pt; color: #64748b; }} }}'
        "body { font-family: 'Noto Sans', 'Segoe UI', system-ui, sans-serif; color: #0f172a; line-height: 1.45; font-size: 10pt; }"
        "h1 { bookmark-level: 1; margin: 0 0 4px 0; font-size: 18pt; }"
        "h2 { bookmark-level: 2; margin: 14px 0 6px 0; font-size: 12pt; }"
        "h3 { bookmark-level: 3; margin: 0 0 6px 0; font-size: 9.5pt; }"
        ".skip-link { position: absolute; left: -9999px; top: 0; background: #0f172a; color: #ffffff; padding: 6px 10px; }"
        ".skip-link:focus { left: 8px; top: 8px; z-index: 10; }"
        ".cover { page-break-after: always; break-after: page; break-inside: avoid; border: 2px solid #0f172a; border-radius: 10px; padding: 48px 36px; margin-bottom: 18px; background: #f8fafc; }"
        ".cover-kicker { text-transform: uppercase; letter-spacing: .08em; font-size: 8.5pt; color: #175cd3; font-weight: 700; margin: 0 0 12px; }"
        ".cover-title { font-size: 26pt; margin: 0 0 16px; }"
        ".cover-meta { font-size: 10.5pt; color: #334155; margin: 0 0 10px; }"
        ".cover-hash { font-size: 8.5pt; color: #64748b; margin: 0; }"
        ".toc { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 14px; margin-bottom: 14px; background: #f8fafc; break-inside: avoid; }"
        ".toc h2 { margin-top: 0; }"
        ".toc ol { margin: 0; padding-left: 18px; }"
        ".toc li { margin: 3px 0; }"
        ".toc a { color: #175cd3; text-decoration: none; }"
        '.toc a::after { content: leader(".") target-counter(attr(href), page); color: #64748b; font-size: 8.5pt; }'
        ".sec-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; border-bottom: 1px solid #e2e8f0; margin-bottom: 6px; }"
        ".back-top { font-size: 7.5pt; color: #64748b; text-decoration: none; }"
        "header { border-bottom: 2px solid #0f172a; padding-bottom: 8px; margin-bottom: 14px; }"
        ".meta { color: #334155; font-size: 9pt; }"
        ".summary { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px 12px; margin-bottom: 12px; font-size: 9.5pt; break-inside: avoid; }"
        ".kpi-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-top: 8px; }"
        ".kpi { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; padding: 6px 8px; text-align: center; break-inside: avoid; }"
        ".kpi strong { display: block; font-size: 14pt; color: #0f172a; }"
        ".kpi span { font-size: 7.5pt; color: #475569; }"
        ".charts-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 12px; }"
        ".pdf-chart { margin: 0; border: 1px solid #e2e8f0; border-radius: 6px; padding: 6px; background: #ffffff; break-inside: avoid; }"
        ".pdf-chart svg { width: 100%; height: auto; }"
        ".rm-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 12px; }"
        ".rm-col { border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px; font-size: 8.5pt; break-inside: avoid; }"
        ".rm-col ul { margin: 0; padding-left: 16px; }"
        ".rm-col a { color: #175cd3; text-decoration: none; }"
        "table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 8.6pt; }"
        "tr { break-inside: avoid; }"
        "caption { text-align: left; font-weight: 700; margin-bottom: 6px; font-size: 10pt; color: #0f172a; }"
        "th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }"
        "thead th { background: #f1f5f9; font-weight: 700; }"
        'tbody th[scope="row"] { background: #f8fafc; font-weight: 600; }'
        ".sev { color: #ffffff; padding: 2px 6px; border-radius: 4px; font-size: 7.5pt; font-weight: 700; display: inline-block; }"
        "footer { margin-top: 18px; font-size: 8pt; color: #475569; border-top: 1px solid #e2e8f0; padding-top: 6px; }"
        "@media print { .no-print, .skip-link, .back-top { display: none; } }"
        "</style></head><body>"
        f'<a class="skip-link no-print" href="#main-content">{_esc(skip_label)}</a>'
        f"{cover_html}"
        f'<header role="banner"><h1>{_esc(title)}</h1>'
        f'<p class="meta">Loto v{_esc(__version__)} · {_esc(classification)} · {_esc(aud_display)} · {_esc(l_code)} · '
        f'{_esc(assessment_id)} · {len(visible)} {"visibles" if is_es else "visible"} · {sup_label}: {len(suppressed)}</p></header>'
        f'<main id="main-content" role="main">{toc_html}'
        f'<section id="sec-summary" class="summary" aria-labelledby="summary-heading">'
        f'<h2 id="summary-heading">{_esc(summary_label)}</h2>'
        f"<p>{_esc(meta_desc)}</p>{kpis_html}</section>"
        f"{charts_section}"
        f"{_roadmap_html(visible, l_code, link_rows=include_table)}"
        f"{table_section}</main>"
        f'<footer role="contentinfo">Agente Ciberseguridad Loto v{_esc(__version__)} · {_esc(utc_now)} · '
        f'{"Caso" if is_es else "Case"}: {_esc(assessment_id)} · SHA-256: <code>{_esc(source_hash)}</code> · UTF-8 · PDF/UA-1 ready</footer>'
        "</body></html>"
    )


def export_pdf_unicode(
    doc: dict[str, Any],
    path: pathlib.Path,
    *,
    lang: str = "es",
    audience: str = "soc",
) -> dict[str, Any]:
    """Exporta a PDF Unicode (PDF/UA-1 cuando WeasyPrint lo soporta), o genera HTML imprimible UTF-8."""
    resolved = path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    html_content = render_printable_unicode_html(doc, lang=lang, audience=audience)
    if has_weasyprint():
        import weasyprint

        renderer = weasyprint.HTML(string=html_content)
        pdf_ua = False
        try:
            renderer.write_pdf(str(resolved), pdf_variant="pdf/ua-1")
            pdf_ua = True
        except TypeError:
            renderer.write_pdf(str(resolved))
        return {
            "status": "exported",
            "engine": "weasyprint-unicode",
            "path": resolved.as_posix(),
            "unicode": True,
            "pdf_ua": pdf_ua,
        }
    native_path = resolved if resolved.suffix.lower() == ".pdf" else resolved.with_suffix(".pdf")
    native_res = _export_native_pdf(doc, native_path, lang=lang, audience=audience)
    if native_res["status"] == "exported":
        native_res["unicode"] = True
        native_res["fallback"] = "html_embedded"
        return native_res
    fallback_path = resolved.with_suffix(".print.html") if resolved.suffix.lower() == ".pdf" else resolved
    fallback_path.write_text(html_content, encoding="utf-8")
    return {
        "status": "fallback-printable-html",
        "engine": "html-print-utf8",
        "path": fallback_path.as_posix(),
        "unicode": True,
        "pdf_ua_ready": True,
        "hint": "Instala 'pip install agente-loto[pdf-unicode]' para renderizar PDF binario directo con PDF/UA-1.",
    }
