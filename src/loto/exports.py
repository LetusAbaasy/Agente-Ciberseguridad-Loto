"""Exportaciones offline reproducibles sin recursos remotos."""
from __future__ import annotations

import html
import json
import pathlib
import zipfile
from typing import Any


def _lines(doc: dict[str, Any], technical: bool = False, lang: str = "en") -> list[str]:
    es = lang == "es"
    labels = {"title": "Evaluación de seguridad Loto" if es else "Loto Security Assessment", "classification": "Clasificación" if es else "Classification", "profile": "Perfil" if es else "Profile", "findings": "Hallazgos" if es else "Findings", "severity": "Severidad" if es else "Severity", "status": "Estado" if es else "Status", "confidence": "Confianza" if es else "Confidence", "evidence": "Referencias de evidencia" if es else "Evidence references"}
    lines = [labels["title"], "", f"{labels['classification']}: {doc.get('classification', 'no determinada' if es else 'not-determined')}", f"{labels['profile']}: {doc.get('profile', 'no determinado' if es else 'not-determined')}", "", labels["findings"], ""]
    for finding in doc.get("findings", []):
        lines.extend([f"{finding.get('finding_id', 'sin-id' if es else 'unidentified')}: {finding.get('title', 'Sin título' if es else 'Untitled')}", f"{labels['severity']}: {finding.get('severity', 'no determinada' if es else 'not-determined')}", f"{labels['status']}: {finding.get('status', 'sin verificar' if es else 'unverified')}"])
        if technical:
            lines.append(f"{labels['confidence']}: {finding.get('confidence', 'no determinada' if es else 'not-determined')}")
            lines.append(f"{labels['evidence']}: {', '.join(map(str, finding.get('source_refs', [])))}")
        lines.append("")
    return lines


def dashboard_dual(doc: dict[str, Any], path: pathlib.Path, lang: str = "en") -> None:
    payload = json.dumps(doc, ensure_ascii=False).replace("</", "<\\/")
    es = lang == "es"
    page = f'''<!doctype html><html lang="{lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{'Panel dual de Loto' if es else 'Loto dual dashboard'}</title><style>:focus{{outline:3px solid #175cd3}}body{{font:16px system-ui;line-height:1.5;margin:2rem;max-width:1100px}}button{{padding:.6rem;margin:.2rem}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #888;padding:.5rem;text-align:left}}.technical{{display:none}}</style><main><h1>Loto assessment dashboard</h1><p>Offline report. Human review required.</p><button id="simple" aria-pressed="true">Simple view</button><button id="technical" aria-pressed="false">Technical view</button><section id="view" aria-live="polite"></section></main><script>const data=JSON.parse({json.dumps(payload)});const view=document.querySelector('#view');function esc(x){{return String(x??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));}}function render(tech){{view.innerHTML='<h2>'+ (tech?'Technical view':'Simple view') +'</h2><table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>'+ (tech?'Evidence':'What to do') +'</th></tr></thead><tbody>'+(data.findings||[]).map(f=>'<tr><td>'+esc(f.finding_id)+'</td><td>'+esc(f.title)+'</td><td>'+esc(f.severity)+'</td><td>'+esc(tech?(f.source_refs||[]).join(', '):(f.recommendations||['Review required']).join(' '))+'</td></tr>').join('')+'</tbody></table>';}}document.querySelector('#simple').onclick=()=>render(false);document.querySelector('#technical').onclick=()=>render(true);render(false);</script>'''
    path.write_text(page, encoding="utf-8")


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


def export_pdf(doc: dict[str, Any], path: pathlib.Path, graph_text: str = "", lang: str = "en") -> None:
    lines = _lines(doc, technical=True, lang=lang) + (["Graph source:"] + graph_text.splitlines() if graph_text else [])
    pages = [lines[index:index + 42] for index in range(0, len(lines), 42)] or [[""]]
    objects: list[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>", b""]
    page_ids = []
    font_id = 3 + len(pages) * 2
    for page_lines in pages:
        stream_text = "BT /F1 10 Tf 50 760 Td (" + ") Tj 0 -14 Td (".join(line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") for line in page_lines) + ") Tj ET"
        stream = stream_text.encode("latin-1", "replace")
        page_id = len(objects) + 1
        content_id = page_id + 1
        page_ids.append(page_id)
        objects.extend([b"", b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"])
    objects[1] = f"<< /Type /Pages /Kids [{ ' '.join(str(item) + ' 0 R' for item in page_ids) }] /Count {len(page_ids)} >>".encode()
    for index, page_id in enumerate(page_ids):
        content_id = page_id + 1
        objects[page_id - 1] = f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode()
    while len(objects) < font_id:
        objects.append(b"")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    data = b"%PDF-1.4\n"; offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(data)); data += f"{index} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(data); data += f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode() + b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets) + f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode(); path.write_bytes(data)


def export_docx(doc: dict[str, Any], path: pathlib.Path, lang: str = "en") -> None:
    content = "\n".join(_lines(doc, technical=True, lang=lang))
    escaped = html.escape(content).replace("\n", "</w:t><w:br/><w:t>")
    package_ns = "http" + "://schemas.openxmlformats.org/package/2006/content-types"
    rels_ns = "http" + "://schemas.openxmlformats.org/package/2006/relationships"
    office_ns = "http" + "://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    word_ns = "http" + "://schemas.openxmlformats.org/wordprocessingml/2006/main"
    document = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{word_ns}"><w:body><w:p><w:r><w:t>{escaped}</w:t></w:r></w:p></w:body></w:document>'''
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", f'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="{package_ns}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        archive.writestr("_rels/.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{rels_ns}"><Relationship Id="rId1" Type="{office_ns}" Target="word/document.xml"/></Relationships>')
        archive.writestr("word/document.xml", document)
