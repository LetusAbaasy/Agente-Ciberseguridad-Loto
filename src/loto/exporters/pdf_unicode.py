"""Exportador PDF moderno con soporte Unicode completo mediante ruta HTML -> PDF.

Cuando el extra opcional ``weasyprint`` (``pip install agente-loto[pdf-unicode]``) está
disponible genera un PDF binario real con fuentes Unicode y estilos ``@page``.
Si no está instalado, produce HTML imprimible accesible UTF-8 con reglas ``@media print``.
"""
from __future__ import annotations

import html
import pathlib
from typing import Any

from ..audience import filter_findings_for_audience, normalize_audience
from ..i18n import normalize_lang


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def has_weasyprint() -> bool:
    """Indica si el extra opcional ``weasyprint`` está instalado en el entorno."""
    try:
        import weasyprint  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return False
    return True


def render_printable_unicode_html(
    doc: dict[str, Any],
    *,
    lang: str = "es",
    audience: str = "soc",
) -> str:
    """Genera HTML5 semántico, accesible y UTF-8 completo listo para impresión o HTML->PDF."""
    l_code = normalize_lang(lang)
    aud = normalize_audience(audience)
    visible, suppressed = filter_findings_for_audience(doc, aud)
    title = str(doc.get("title") or doc.get("assessment_id") or "Loto Assessment")
    sev_colors = {
        "critical": "#991b1b",
        "high": "#c2410c",
        "medium": "#a16207",
        "low": "#15803d",
        "info": "#1d4ed8",
    }
    rows_html: list[str] = []
    for item in visible:
        sev = str(item.get("severity") or "info").lower()
        color = sev_colors.get(sev, "#334155")
        fid = str(item.get("finding_id") or item.get("id") or "")
        ftitle = str(item.get("title") or fid)
        owner = str(item.get("owner") or "")
        sla = str(item.get("sla_due") or item.get("sla_due_date") or "")
        status = str(item.get("status") or "open")
        ssvc_raw = item.get("ssvc")
        ssvc: dict[str, Any] = ssvc_raw if isinstance(ssvc_raw, dict) else {}
        decision = str(item.get("ssvc_decision") or ssvc.get("decision") or "")
        rows_html.append(
            "<tr>"
            f"<td><code>{_esc(fid)}</code></td>"
            f"<td>{_esc(ftitle)}</td>"
            f'<td><span class="sev" style="background:{color}">{_esc(sev.upper())}</span></td>'
            f"<td>{_esc(decision)}</td>"
            f"<td>{_esc(status)}</td>"
            f"<td>{_esc(owner)}</td>"
            f"<td>{_esc(sla)}</td>"
            "</tr>"
        )

    th_id = "ID"
    th_title = "Hallazgo" if l_code == "es" else "Finding"
    th_sev = "Severidad" if l_code == "es" else "Severity"
    th_ssvc = "SSVC"
    th_status = "Estado" if l_code == "es" else "Status"
    th_owner = "Responsable" if l_code == "es" else "Owner"
    th_sla = "SLA"
    sup_label = "Suprimidos VEX" if l_code == "es" else "VEX Suppressed"

    return (
        f'<!DOCTYPE html><html lang="{_esc(l_code)}"><head><meta charset="utf-8">'
        f"<title>{_esc(title)}</title>"
        "<style>"
        "@page { size: A4; margin: 16mm; }"
        "body { font-family: 'Noto Sans', 'Segoe UI', system-ui, sans-serif; color: #0f172a; line-height: 1.45; font-size: 10.5pt; }"
        "header { border-bottom: 2px solid #0f172a; padding-bottom: 8px; margin-bottom: 14px; }"
        "h1 { margin: 0 0 4px 0; font-size: 18pt; }"
        ".meta { color: #475569; font-size: 9pt; }"
        "table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 8.8pt; }"
        "th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }"
        "th { background: #f1f5f9; font-weight: 600; }"
        ".sev { color: #ffffff; padding: 2px 6px; border-radius: 4px; font-size: 7.5pt; font-weight: 700; display: inline-block; }"
        "footer { margin-top: 18px; font-size: 8pt; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 6px; }"
        "@media print { .no-print { display: none; } }"
        "</style></head><body>"
        f"<header><h1>{_esc(title)}</h1>"
        f'<div class="meta">Loto Unicode Report · {_esc(aud)} · {_esc(l_code)} · '
        f"{len(visible)} visible · {sup_label}: {len(suppressed)}</div></header>"
        "<main><table><thead><tr>"
        f"<th>{th_id}</th><th>{th_title}</th><th>{th_sev}</th>"
        f"<th>{th_ssvc}</th><th>{th_status}</th><th>{th_owner}</th><th>{th_sla}</th>"
        "</tr></thead><tbody>"
        + "".join(rows_html)
        + "</tbody></table></main>"
        "<footer>UTF-8 · Unicode · Accessibility-ready HTML→PDF · Local & Offline</footer>"
        "</body></html>"
    )


def export_pdf_unicode(
    doc: dict[str, Any],
    path: pathlib.Path,
    *,
    lang: str = "es",
    audience: str = "soc",
) -> dict[str, Any]:
    """Exporta a PDF Unicode vía WeasyPrint si está instalado, o genera HTML imprimible UTF-8."""
    resolved = path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    html_content = render_printable_unicode_html(doc, lang=lang, audience=audience)
    if has_weasyprint():
        import weasyprint

        weasyprint.HTML(string=html_content).write_pdf(str(resolved))
        return {
            "status": "exported",
            "engine": "weasyprint-unicode",
            "path": resolved.as_posix(),
            "unicode": True,
        }
    fallback_path = resolved.with_suffix(".print.html") if resolved.suffix.lower() == ".pdf" else resolved
    fallback_path.write_text(html_content, encoding="utf-8")
    return {
        "status": "fallback-printable-html",
        "engine": "html-print-utf8",
        "path": fallback_path.as_posix(),
        "unicode": True,
        "hint": "Instala 'pip install agente-loto[pdf-unicode]' para renderizar PDF binario directo.",
    }
