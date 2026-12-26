"""Operaciones centralizadas de comparación, correlación y validación de referencias."""
from __future__ import annotations

import html
import json
import pathlib
import re
from typing import Any

from .exports import diff_assessments

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.IGNORECASE)
CWE_RE = re.compile(r"^CWE-\d{1,6}$", re.IGNORECASE)
ATTACK_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def _extract_ids(finding: dict[str, Any]) -> list[str]:
    metadata = finding.get("vulnerability_metadata")
    meta: dict[str, Any] = metadata if isinstance(metadata, dict) else {}
    out: list[str] = []
    for key in ("cve", "cwe"):
        block = meta.get(key)
        if isinstance(block, dict):
            out.extend(str(item).upper() for item in block.get("ids", []) if isinstance(item, str))
    for key in ("cve_ids", "cwe_ids"):
        raw = finding.get(key)
        if isinstance(raw, list):
            out.extend(str(item).upper() for item in raw if isinstance(item, str))
    for key in ("attack_mapping", "attack"):
        value: Any = meta.get(key) or finding.get(key) or []
        if isinstance(value, dict):
            value = value.get("techniques", value.get("ids", []))
        if isinstance(value, list):
            for item in value:
                token = item.get("id", item) if isinstance(item, dict) else item
                if isinstance(token, str) and token.strip():
                    out.append(token.upper())
    return out


def _asset_key(finding: dict[str, Any]) -> str:
    asset: Any = finding.get("asset") or finding.get("asset_refs") or {}
    service: Any = finding.get("service") or {}
    if isinstance(asset, list):
        asset = asset[0] if asset else {}
    if isinstance(asset, str):
        return asset.strip().lower()
    host = ""
    if isinstance(asset, dict):
        host = str(asset.get("ip") or asset.get("hostname") or asset.get("url") or asset.get("asset_id") or "")
    port = service.get("port") if isinstance(service, dict) else finding.get("port")
    combined = f"{host.strip().lower()}:{port}" if host and port else host.strip().lower()
    return combined or str(finding.get("finding_id") or "").strip().lower()


def compare_assessments(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compara dos assessments de forma conservadora y 100% offline."""
    core = diff_assessments(current, previous)
    return {
        "schema_version": "1.0",
        "previous_id": core["baseline_id"],
        "current_id": core["current_id"],
        "added": core["added"],
        "removed": core["removed"],
        "changed": core["changed"],
        "unchanged_count": core["unchanged_count"],
        "counts": {
            "added": len(core["added"]),
            "removed": len(core["removed"]),
            "changed": len(core["changed"]),
            "unchanged": core["unchanged_count"],
        },
        "human_review_required": True,
        "execution_allowed": False,
        "network_used": False,
        "limitations": [
            "Las coincidencias son estructurales por finding_id y requieren revisión humana.",
            "Un hallazgo ausente en el assessment actual no demuestra su cierre ni remediación.",
            "Una observación nueva no demuestra necesariamente una vulnerabilidad nueva.",
        ],
    }


def write_diff_html(result: dict[str, Any], output: pathlib.Path, lang: str = "es") -> None:
    """Genera un informe HTML offline y autocontenido de la comparación entre assessments."""
    is_en = lang == "en"

    def esc(value):
        return html.escape(str(value), quote=True)

    title = "Historical Assessment Diff" if is_en else "Comparación histórica de assessments"
    sections = (
        ("Added findings" if is_en else "Hallazgos nuevos", "added"),
        ("Changed findings" if is_en else "Hallazgos modificados", "changed"),
        ("Not observed (not closed)" if is_en else "No observados (cierre no demostrado)", "removed"),
    )
    maximum = max([len(result.get(key, [])) for _, key in sections] + [1])
    parts = [
        f'<!doctype html><html lang="{esc(lang)}"><head><meta charset="utf-8">',
        f"<title>{esc(title)}</title>",
        "<style>body{font:16px system-ui,sans-serif;margin:2rem;max-width:70rem;color:#111827}"
        "section{border:1px solid #d1d5db;border-radius:8px;padding:1rem;margin:1rem 0}"
        "progress{width:100%;height:1.1rem}code{overflow-wrap:anywhere;font-size:.9rem}"
        ".meta{color:#4b5563;font-size:.95rem}</style></head><body>",
        f"<h1>{esc(title)}</h1>",
        f'<p class="meta">{esc(result.get("previous_id", ""))} &rarr; {esc(result.get("current_id", ""))} · offline</p>',
        f'<p>{"Unchanged" if is_en else "Sin cambios"}: <strong>{int(result.get("unchanged_count", 0))}</strong></p>',
    ]
    for heading, key in sections:
        items = result.get(key, [])
        parts.append(
            f'<section><h2>{esc(heading)}: {len(items)}</h2>'
            f'<progress value="{len(items)}" max="{maximum}" aria-label="{esc(heading)}"></progress><ul>'
        )
        for item in items:
            parts.append(f"<li><code>{esc(json.dumps(item, ensure_ascii=False))}</code></li>")
        parts.append("</ul></section>")
    parts.append(f'<h2>{"Limitations" if is_en else "Limitaciones"}</h2><ul>')
    for note in result.get("limitations", []):
        parts.append(f"<li>{esc(note)}</li>")
    parts.append("</ul></body></html>")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(parts) + "\n", encoding="utf-8")


def correlate_findings(document: dict[str, Any]) -> dict[str, Any]:
    """Correlaciona hallazgos de forma conservadora por activo e identificadores técnicos."""
    groups: list[dict[str, Any]] = []
    ambiguous: list[dict[str, Any]] = []
    for raw in document.get("findings", []):
        if not isinstance(raw, dict):
            continue
        key = (_asset_key(raw), tuple(sorted(set(_extract_ids(raw)))))
        exact = next((group for group in groups if group["_key"] == key and key[1]), None)
        source = str(raw.get("source_ref") or raw.get("source") or raw.get("tool") or "unknown")
        evidence = raw.get("evidence", [])
        ev_list = list(evidence) if isinstance(evidence, list) else []
        if exact is not None:
            exact["sources"] = sorted(set(exact["sources"] + [source]))
            exact["aliases"].append(raw.get("finding_id"))
            exact["evidence"].extend(ev_list)
        else:
            groups.append({
                "_key": key,
                "finding_id": raw.get("finding_id"),
                "title": raw.get("title"),
                "asset_key": key[0],
                "aliases": [],
                "sources": [source],
                "evidence": ev_list,
            })
    for group in groups:
        group.pop("_key", None)
    return {
        "schema_version": "1.1",
        "correlation": {"policy": "conservative", "ambiguous_candidates": ambiguous},
        "findings": groups,
    }


def validate_references(document: dict[str, Any], catalogs: list[pathlib.Path] | tuple[pathlib.Path, ...] = ()) -> list[str]:
    """Valida formato de identificadores CVE, CWE y ATT&CK contra catálogos locales opcionales."""
    errors: list[str] = []
    known: set[str] = set()
    for catalog in catalogs:
        try:
            data = json.loads(catalog.read_text(encoding="utf-8-sig"))
            items = data.get("ids", []) if isinstance(data, dict) else data if isinstance(data, list) else []
            known.update(str(item).upper() for item in items)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"catalog:{catalog}:{exc}")
    for finding in document.get("findings", []):
        if not isinstance(finding, dict):
            continue
        for ref_id in _extract_ids(finding):
            if ref_id.startswith("CVE-") and not CVE_RE.fullmatch(ref_id):
                errors.append("invalid:" + ref_id)
            elif ref_id.startswith("CWE-") and not CWE_RE.fullmatch(ref_id):
                errors.append("invalid:" + ref_id)
            elif ref_id.startswith("T") and not ATTACK_RE.fullmatch(ref_id):
                errors.append("invalid:" + ref_id)
            elif known and ref_id not in known:
                errors.append("unknown:" + ref_id)
    return errors
