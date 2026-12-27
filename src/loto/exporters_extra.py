"""Exportadores adicionales offline: SARIF 2.1.0, MITRE ATT&CK Navigator Layer y paquete de gráficos SVG."""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any, Mapping

from . import __version__
from .charts import render_assessment_charts

_ATTACK_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _sarif_level(severity: str) -> str:
    sev = str(severity or "").strip().lower()
    if sev in {"critical", "critica", "crítica", "high", "alta", "error"}:
        return "error"
    if sev in {"medium", "media", "warning", "warn"}:
        return "warning"
    return "note"


def _security_severity_score(severity: str, cvss: Any = None) -> str:
    if isinstance(cvss, (int, float)):
        return f"{max(0.0, min(10.0, float(cvss))):.1f}"
    sev = str(severity or "").strip().lower()
    defaults = {
        "critical": "9.5",
        "high": "7.5",
        "medium": "5.0",
        "low": "2.5",
        "info": "0.5",
    }
    return defaults.get(sev, "0.0")


def export_sarif(doc: Mapping[str, Any], path: pathlib.Path, *, lang: str = "es") -> dict[str, Any]:
    """Exporta un assessment 1.1 a SARIF 2.1.0 válido para GitHub Code Scanning y VS Code."""
    findings = [f for f in doc.get("findings", []) if isinstance(f, Mapping)]
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for idx, f in enumerate(findings, 1):
        fid = str(f.get("finding_id") or f"LOTO-{idx:04d}")
        title = str(f.get("title") or ("Sin título" if lang == "es" else "Untitled"))
        sev = str(f.get("severity") or "not_determined").lower()
        cwes = [str(c).strip() for c in (f.get("cwe_ids") or []) if str(c).strip()]
        cves = [str(c).strip() for c in (f.get("cve_ids") or []) if str(c).strip()]
        rule_id = cwes[0] if cwes else fid

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9_]", "_", rule_id),
                "shortDescription": {"text": title[:200]},
                "properties": {
                    "tags": ["security", *cwes[:5]],
                    "security-severity": _security_severity_score(sev, f.get("cvss_score")),
                },
            }

        asset = str(f.get("asset") or "").strip()
        if not asset and isinstance(f.get("asset_refs"), list) and f["asset_refs"]:
            first = f["asset_refs"][0]
            asset = str(first.get("asset_id") if isinstance(first, Mapping) else first)
        uri = asset or str(doc.get("assessment_id") or "assessment.json")

        recs = f.get("recommendations")
        msg_extra = ""
        if isinstance(recs, list) and recs:
            msg_extra = f" | {recs[0]}"
        elif isinstance(recs, str) and recs.strip():
            msg_extra = f" | {recs.strip()}"

        risk_adj_raw = f.get("risk_adjustment")
        risk_adj: Mapping[str, Any] = risk_adj_raw if isinstance(risk_adj_raw, Mapping) else {}
        gov_raw = f.get("governance")
        gov: Mapping[str, Any] = gov_raw if isinstance(gov_raw, Mapping) else {}
        results.append({
            "ruleId": rule_id,
            "level": _sarif_level(sev),
            "message": {"text": f"[{fid}] {title}{msg_extra}"[:1000]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                    }
                }
            ],
            "partialFingerprints": {"lotoFindingId": fid},
            "properties": {
                "finding_id": fid,
                "severity": sev,
                "status": str(f.get("status") or ""),
                "kev_status": str(f.get("kev_status") or risk_adj.get("kev_status") or "not_applicable"),
                "cve_ids": cves,
                "cwe_ids": cwes,
                "owner": str(f.get("owner") or gov.get("owner") or ""),
                "sla_due_date": str(f.get("sla_due_date") or gov.get("sla_due_date") or ""),
            },
        })

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Agente Ciberseguridad Loto",
                        "version": __version__,
                        "informationUri": "https://github.com/LetusAbaasy/Agente-Ciberseguridad-Loto",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"status": "exported", "format": "sarif", "rules": len(rules_map), "results": len(results)}


def _extract_attack_techniques(finding: Mapping[str, Any]) -> list[str]:
    found: set[str] = set()
    for key in ("attack_techniques", "mitre_attack", "techniques"):
        raw = finding.get(key)
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, str):
                    for m in _ATTACK_TECH_RE.findall(item):
                        found.add(m.upper())
                elif isinstance(item, Mapping):
                    for field in ("technique_id", "id", "external_id"):
                        val = item.get(field)
                        if isinstance(val, str):
                            for m in _ATTACK_TECH_RE.findall(val):
                                found.add(m.upper())
        elif isinstance(raw, str):
            for m in _ATTACK_TECH_RE.findall(raw):
                found.add(m.upper())
    attack_obj = finding.get("attack")
    if isinstance(attack_obj, Mapping):
        for m in _ATTACK_TECH_RE.findall(json.dumps(attack_obj)):
            found.add(m.upper())
    return sorted(found)


def export_attack_navigator_layer(doc: Mapping[str, Any], path: pathlib.Path, *, lang: str = "es") -> dict[str, Any]:
    """Exporta un MITRE ATT&CK Navigator Layer JSON v4.5 desde un assessment 1.1."""
    findings = [f for f in doc.get("findings", []) if isinstance(f, Mapping)]
    sev_weight = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "not_determined": 0}
    tech_data: dict[str, dict[str, Any]] = {}

    for f in findings:
        fid = str(f.get("finding_id") or "")
        sev = str(f.get("severity") or "not_determined").lower()
        w = sev_weight.get(sev, 0)
        for tid in _extract_attack_techniques(f):
            rec = tech_data.setdefault(tid, {"count": 0, "max_weight": 0, "findings": []})
            rec["count"] += 1
            rec["max_weight"] = max(rec["max_weight"], w)
            if fid and fid not in rec["findings"]:
                rec["findings"].append(fid)

    color_map = {4: "#b42318", 3: "#d92d20", 2: "#dc6803", 1: "#1570ef", 0: "#667085"}
    techniques = [
        {
            "techniqueID": tid,
            "score": rec["count"] * 10 + rec["max_weight"] * 5,
            "color": color_map.get(rec["max_weight"], "#667085"),
            "comment": f"{rec['count']} finding(s): {', '.join(rec['findings'][:10])}",
            "enabled": True,
        }
        for tid, rec in sorted(tech_data.items())
    ]

    aid = str(doc.get("assessment_id") or "loto-assessment")
    layer = {
        "name": f"Loto ATT&CK Layer — {aid}",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Cobertura ATT&CK generada offline por Agente Ciberseguridad Loto."
            if lang == "es"
            else "Offline ATT&CK coverage generated by Agente Ciberseguridad Loto."
        ),
        "gradient": {
            "colors": ["#dbeafe", "#fdba74", "#b42318"],
            "minValue": 0,
            "maxValue": max((t["score"] for t in techniques), default=20),
        },
        "legendItems": [
            {"label": "Critical", "color": "#b42318"},
            {"label": "High", "color": "#d92d20"},
            {"label": "Medium", "color": "#dc6803"},
            {"label": "Low", "color": "#1570ef"},
        ],
        "techniques": techniques,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(layer, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"status": "exported", "format": "attack-layer", "techniques": len(techniques)}


def export_charts_dir(doc: Mapping[str, Any], out_dir: pathlib.Path, *, lang: str = "es") -> dict[str, Any]:
    """Escribe las gráficas SVG offline generadas por src/loto/charts.py en un directorio."""
    charts = render_assessment_charts(doc, lang=lang)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name, svg in charts.items():
        target = out_dir / f"{name}.svg"
        target.write_text(svg + "\n", encoding="utf-8")
        written.append(target.as_posix())
    return {"status": "exported", "format": "charts", "files": written, "count": len(written)}
