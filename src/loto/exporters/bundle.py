"""Empaquetador de entrega única (`case-bundle.zip`) y resumen ejecutivo corto para correo/chat."""
from __future__ import annotations

import hashlib
import pathlib
import zipfile
from collections.abc import Mapping
from typing import Any

from .. import __version__


def create_case_bundle(
    case_dir: pathlib.Path,
    output_zip: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Empaqueta los artefactos locales de un caso en un ZIP único sin archivos ocultos ni recursión."""
    root = case_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"El directorio del caso no existe: {root}")
    target = (output_zip or (root / "case-bundle.zip")).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)

    included: list[str] = []
    with zipfile.ZipFile(target, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            resolved = path.resolve()
            if resolved == target or path.name.startswith("."):
                continue
            rel = path.relative_to(root).as_posix()
            zf.write(resolved, arcname=rel)
            included.append(rel)

    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    return {
        "status": "bundled",
        "path": target.as_posix(),
        "file_count": len(included),
        "files": included,
        "sha256": digest,
        "size_bytes": target.stat().st_size,
        "version": __version__,
    }


def export_executive_brief(
    doc: Mapping[str, Any],
    path: pathlib.Path,
    *,
    lang: str = "es",
) -> dict[str, Any]:
    """Genera un resumen ejecutivo breve listo para pegar en correo, Slack o Teams."""
    is_es = lang != "en"
    findings = [f for f in doc.get("findings", []) if isinstance(f, Mapping)]
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    kev_count = 0
    for f in findings:
        sev = str(f.get("severity") or "info").strip().lower()
        if sev in counts:
            counts[sev] += 1
        ra_raw = f.get("risk_adjustment")
        ra: Mapping[str, Any] = ra_raw if isinstance(ra_raw, Mapping) else {}
        kev = str(f.get("kev_status") or ra.get("kev_status") or "").strip().lower()
        if kev in {"listed", "true", "yes", "active"}:
            kev_count += 1

    title = str(doc.get("title") or doc.get("assessment_id") or "Loto Assessment")
    assessment_id = str(doc.get("assessment_id") or "N/A")
    classification = str(doc.get("classification") or "Confidencial")
    top = [
        f for f in findings
        if str(f.get("severity") or "").strip().lower() in {"critical", "high"}
    ][:5]

    if is_es:
        lines = [
            f"Resumen ejecutivo — {title}",
            f"Caso: {assessment_id} | Clasificación: {classification} | Loto v{__version__}",
            f"Hallazgos: {len(findings)} total | Críticos: {counts['critical']} | Altos: {counts['high']} | Medios: {counts['medium']} | Bajos: {counts['low']} | KEV: {kev_count}",
        ]
        if top:
            lines.append("")
            lines.append("Prioridades inmediatas:")
            for item in top:
                fid = str(item.get("finding_id") or item.get("id") or "")
                ftitle = str(item.get("title") or fid)
                sev = str(item.get("severity") or "").upper()
                lines.append(f"- [{sev}] {fid}: {ftitle}")
    else:
        lines = [
            f"Executive Brief — {title}",
            f"Case: {assessment_id} | Classification: {classification} | Loto v{__version__}",
            f"Findings: {len(findings)} total | Critical: {counts['critical']} | High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']} | KEV: {kev_count}",
        ]
        if top:
            lines.append("")
            lines.append("Immediate priorities:")
            for item in top:
                fid = str(item.get("finding_id") or item.get("id") or "")
                ftitle = str(item.get("title") or fid)
                sev = str(item.get("severity") or "").upper()
                lines.append(f"- [{sev}] {fid}: {ftitle}")

    target = path.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(lines) + "\n"
    target.write_text(text, encoding="utf-8")
    return {
        "status": "exported",
        "path": target.as_posix(),
        "chars": len(text),
        "lang": "es" if is_es else "en",
    }
