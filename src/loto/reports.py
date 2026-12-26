"""Reportes HTML y Markdown sin dependencias externas."""
from __future__ import annotations

import html
import json
import pathlib
from typing import Any


def markdown(doc: dict[str, Any], lang: str = "es") -> str:
    title = "Evaluación de seguridad" if lang == "es" else "Security assessment"
    lines = [f"# {title}", "", f"- Clasificación: `{doc.get('classification', 'no determinada')}`", f"- Hallazgos: `{len(doc.get('findings', []))}`", "", "## Hallazgos", ""]
    for finding in doc.get("findings", []):
        lines.extend([f"### {finding.get('finding_id', 'sin-id')}: {finding.get('title', 'Sin título')}", f"- Severidad: `{finding.get('severity', 'no determinada')}`", f"- Estado: `{finding.get('status', 'unverified')}`", ""])
    return "\n".join(lines) + "\n"


def html_report(doc: dict[str, Any], path: pathlib.Path, lang: str = "es", *, graph_href: str | None = None) -> None:
    payload = json.dumps(doc, ensure_ascii=False).replace("</", "<\\/")
    heading = "Evaluación de seguridad" if lang == "es" else "Security assessment"
    graph_label = "Abrir Attack Path Graph interactivo (SVG offline)" if lang == "es" else "Open interactive Attack Path Graph (offline SVG)"
    graph_link = f'<p><a href="{html.escape(graph_href)}">{graph_label}</a></p>' if graph_href else ""
    content = f"""<!doctype html><html lang=\"{lang}\"><meta charset=\"utf-8\"><title>{heading}</title><style>body{{font:15px system-ui;margin:2rem}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #bbb;padding:.5rem;text-align:left}}a{{color:#0369a1;font-weight:600}}</style><h1>{heading}</h1><p>Clasificación: {html.escape(str(doc.get('classification','no determinada')))}</p>{graph_link}<table><thead><tr><th>ID</th><th>Título</th><th>Severidad</th></tr></thead><tbody id=\"rows\"></tbody></table><script>const d=JSON.parse({json.dumps(payload)});document.querySelector('#rows').innerHTML=(d.findings||[]).map(f=>'<tr><td>'+esc(f.finding_id)+'</td><td>'+esc(f.title)+'</td><td>'+esc(f.severity)+'</td></tr>').join('');function esc(x){{return String(x??'').replace(/[&<>\"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}}[c]));}}</script>"""
    path.write_text(content, encoding="utf-8")
