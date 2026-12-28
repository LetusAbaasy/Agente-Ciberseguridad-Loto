"""Exportadores offline sanitizados hacia STIX 2.1 Bundle y MISP Event JSON."""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import uuid
from typing import Any

from .sanitize import sanitize_text
from .vex import active_findings

_LOTO_NS = uuid.UUID("7f3b5c4d-1b2e-4f8a-9c0d-2a3b4c5d6e7f")


def _det_id(kind: str, seed: str) -> str:
    return f"{kind}--{uuid.uuid5(_LOTO_NS, f'{kind}:{seed}')}"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_stix_bundle(doc: dict[str, Any], *, producer: str = "Agente Ciberseguridad Loto") -> dict[str, Any]:
    """Convierte hallazgos e IoCs activos en un bundle STIX 2.1 sanitizado."""
    now = _now_iso()
    identity_id = _det_id("identity", producer)
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": producer,
            "identity_class": "system",
        }
    ]

    for f in active_findings(doc):
        fid = str(f.get("finding_id") or uuid.uuid4().hex[:8])
        title, _ = sanitize_text(str(f.get("title") or fid))
        desc, _ = sanitize_text(str(f.get("description") or f.get("recommendation") or ""))
        vuln_id = _det_id("vulnerability", fid)
        ext_refs: list[dict[str, str]] = []
        cve = str(f.get("cve") or "").strip()
        if cve:
            ext_refs.append({"source_name": "cve", "external_id": cve})
        cwe = f.get("cwe")
        if isinstance(cwe, str) and cwe.strip():
            ext_refs.append({"source_name": "cwe", "external_id": cwe.strip()})

        vuln_obj: dict[str, Any] = {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": vuln_id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": title,
            "description": desc[:4000],
            "labels": [f"severity:{str(f.get('severity') or 'info').lower()}"],
        }
        if ext_refs:
            vuln_obj["external_references"] = ext_refs
        objects.append(vuln_obj)

        for ioc in f.get("indicators", []) if isinstance(f.get("indicators"), list) else []:
            val = str(ioc).strip()
            if not val:
                continue
            ind_id = _det_id("indicator", val)
            safe_val, _ = sanitize_text(val)
            escaped = safe_val.replace("'", "\\'")
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": f"IoC {safe_val[:64]}",
                "pattern_type": "stix",
                "pattern": f"[artifact:hashes.'SHA-256' = '{escaped}']" if len(safe_val) == 64 else f"[network-traffic:src_ref.value = '{escaped}']",
                "valid_from": now,
            })
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": _det_id("relationship", f"{ind_id}:{vuln_id}"),
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": vuln_id,
            })

    return {
        "type": "bundle",
        "id": _det_id("bundle", str(doc.get("assessment_id") or now)),
        "objects": objects,
    }


def build_misp_event(doc: dict[str, Any], *, info: str = "Agente Loto Assessment Export") -> dict[str, Any]:
    """Convierte hallazgos activos en un evento MISP JSON sanitizado."""
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    attrs: list[dict[str, Any]] = []
    for f in active_findings(doc):
        fid = str(f.get("finding_id") or "")
        title, _ = sanitize_text(str(f.get("title") or fid))
        sev = str(f.get("severity") or "info").lower()
        cve = str(f.get("cve") or "").strip()
        if cve:
            attrs.append({
                "type": "vulnerability",
                "category": "External analysis",
                "value": cve,
                "comment": f"{fid} ({sev}): {title[:200]}",
                "to_ids": False,
            })
        else:
            attrs.append({
                "type": "comment",
                "category": "Other",
                "value": f"[{sev.upper()}] {fid}: {title[:300]}",
                "to_ids": False,
            })
    return {
        "Event": {
            "info": info,
            "date": today,
            "analysis": "1",
            "threat_level_id": "2",
            "distribution": "0",
            "published": False,
            "Attribute": attrs,
            "Tag": [{"name": "source:agente-loto"}, {"name": "tlp:amber"}],
        }
    }


def export_cti(doc: dict[str, Any], output: pathlib.Path, fmt: str = "stix") -> dict[str, Any]:
    """Exporta un assessment a formato STIX 2.1 o MISP JSON."""
    kind = fmt.strip().lower()
    if kind == "stix":
        payload = build_stix_bundle(doc)
        count = len(payload["objects"])
    elif kind == "misp":
        payload = build_misp_event(doc)
        count = len(payload["Event"]["Attribute"])
    else:
        raise ValueError(f"Formato CTI no soportado: {fmt}. Use 'stix' o 'misp'.")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"format": kind, "output": output.as_posix(), "item_count": count}
