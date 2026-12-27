"""Deduplicación inteligente multi-escáner conservando fuentes y conflictos de severidad."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_SEV_RANK: dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
    "informational": 1,
    "not_determined": 0,
}


def _dedupe_key(finding: Mapping[str, Any]) -> str:
    asset = str(finding.get("asset") or "unassigned").strip().lower()
    cves = sorted({str(c).strip().upper() for c in (finding.get("cve_ids") or []) if str(c).strip()})
    if cves:
        return f"{asset}|cve:{','.join(cves)}"
    cwes = sorted({str(c).strip().upper() for c in (finding.get("cwe_ids") or []) if str(c).strip()})
    if cwes:
        return f"{asset}|cwe:{','.join(cwes)}"
    title = str(finding.get("title") or "").strip().lower()
    return f"{asset}|title:{title}"


def _sources_of(finding: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    for raw in (finding.get("sources"), finding.get("source_refs")):
        if isinstance(raw, list):
            out.extend(str(x).strip() for x in raw if str(x).strip())
    origin = str(finding.get("origin") or "").strip()
    if origin:
        out.append(origin)
    return sorted(set(out))


def dedupe_findings(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Fusiona hallazgos equivalentes por (activo, CVE/CWE/título) y marca discrepancias de severidad."""
    raw_findings = [f for f in doc.get("findings", []) if isinstance(f, Mapping)]
    grouped: dict[str, dict[str, Any]] = {}
    severities: dict[str, set[str]] = {}
    merged_count = 0

    for item in raw_findings:
        key = _dedupe_key(item)
        sev = str(item.get("severity") or "not_determined").strip().lower()
        srcs = _sources_of(item)
        if key not in grouped:
            copy = dict(item)
            if srcs:
                copy["sources"] = srcs
            grouped[key] = copy
            severities[key] = {sev}
            continue
        merged_count += 1
        existing = grouped[key]
        severities[key].add(sev)
        old_sev = str(existing.get("severity") or "not_determined").strip().lower()
        if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(old_sev, 0):
            existing["severity"] = sev
        all_sources = sorted(set(_sources_of(existing)) | set(srcs))
        if all_sources:
            existing["sources"] = all_sources

    conflicts = 0
    result_findings: list[dict[str, Any]] = []
    for key, finding in grouped.items():
        sevs = sorted(severities[key])
        if len(sevs) > 1:
            conflicts += 1
            finding["severity_conflict"] = True
            finding["reported_severities"] = sevs
        result_findings.append(finding)

    out_doc = dict(doc)
    out_doc["findings"] = result_findings
    return {
        "document": out_doc,
        "input_count": len(raw_findings),
        "output_count": len(result_findings),
        "merged_count": merged_count,
        "severity_conflicts": conflicts,
    }
