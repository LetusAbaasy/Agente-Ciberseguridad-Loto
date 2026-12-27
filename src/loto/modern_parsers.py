"""Parsers nativos modernos (Prowler, Grype, Semgrep) y deduplicación por activo + CVE/CWE + ubicación."""
from __future__ import annotations

import json
import pathlib
from typing import Any


def _norm_severity(raw: str | None) -> str:
    val = str(raw or "medium").strip().lower()
    mapping = {
        "critical": "critical",
        "crit": "critical",
        "error": "high",
        "high": "high",
        "warning": "medium",
        "warn": "medium",
        "medium": "medium",
        "moderate": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
        "negligible": "info",
        "note": "info",
    }
    return mapping.get(val, "medium")


def parse_prowler_json(data: Any) -> list[dict[str, Any]]:
    """Parsea salidas JSON de Prowler (AWS/Azure/GCP, formato clásico o lista OCSF/ASFF)."""
    items = data if isinstance(data, list) else (data.get("findings") or data.get("Findings") or []) if isinstance(data, dict) else []
    if not isinstance(items, list):
        raise ValueError("Prowler JSON debe ser una lista o contener 'findings'/'Findings'.")
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("Status") or entry.get("status_code") or entry.get("Compliance", {}).get("Status") or "").upper()
        if status in ("PASS", "PASSED", "OK"):
            continue
        check_id = str(
            entry.get("CheckID")
            or entry.get("check_id")
            or entry.get("metadata", {}).get("event_code")
            or entry.get("GeneratorId")
            or f"PROWLER-{idx}"
        )
        title = str(
            entry.get("CheckTitle")
            or entry.get("finding_info", {}).get("title")
            or entry.get("Title")
            or check_id
        )
        resource = str(
            entry.get("ResourceId")
            or entry.get("ResourceArn")
            or (entry.get("resources", [{}])[0].get("uid") if isinstance(entry.get("resources"), list) and entry.get("resources") else "")
            or "cloud-resource"
        )
        provider = str(entry.get("Provider") or entry.get("cloud", {}).get("provider") or "cloud").lower()
        severity = _norm_severity(str(entry.get("Severity") or entry.get("severity") or "medium"))
        region = str(entry.get("Region") or entry.get("cloud", {}).get("region") or "")
        desc = str(entry.get("StatusExtended") or entry.get("Description") or entry.get("message") or title)
        rec = str(entry.get("Remediation", {}).get("Recommendation", {}).get("Text") if isinstance(entry.get("Remediation"), dict) else entry.get("remediation") or "")

        out.append({
            "finding_id": f"PROWLER-{check_id}-{idx}",
            "title": title,
            "severity": severity,
            "asset": {"asset_id": resource, "provider": provider, "region": region},
            "location": region or resource,
            "description": desc,
            "recommendation": rec,
            "source": f"prowler:{provider}",
            "evidence": [{"tool": "prowler", "check_id": check_id, "provider": provider, "status": status or "FAIL"}],
        })
    return out


def parse_grype_json(data: Any) -> list[dict[str, Any]]:
    """Parsea salidas JSON de Anchore Grype."""
    if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
        raise ValueError("Grype JSON requiere un arreglo 'matches'.")
    out: list[dict[str, Any]] = []
    source_meta = data.get("source") if isinstance(data.get("source"), dict) else {}
    target_hint = str(source_meta.get("target") or "container-image")
    for idx, match in enumerate(data["matches"]):
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
        artifact = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
        vuln_id = str(vuln.get("id") or f"GRYPE-{idx}").upper()
        pkg = str(artifact.get("name") or "package")
        ver = str(artifact.get("version") or "")
        locs = artifact.get("locations") if isinstance(artifact.get("locations"), list) else []
        location = str(locs[0].get("path") if locs and isinstance(locs[0], dict) else f"{pkg}@{ver}")
        severity = _norm_severity(str(vuln.get("severity") or "medium"))
        cves = [vuln_id] if vuln_id.startswith("CVE-") else []
        fix_versions = vuln.get("fix", {}).get("versions", []) if isinstance(vuln.get("fix"), dict) else []
        rec = f"Actualizar {pkg} a {', '.join(str(v) for v in fix_versions)}." if fix_versions else f"Revisar remediación para {vuln_id} en {pkg}."
        out.append({
            "finding_id": f"GRYPE-{vuln_id}-{pkg}",
            "title": f"Grype {vuln_id}: {pkg} {ver}".strip(),
            "severity": severity,
            "asset": {"asset_id": target_hint, "package": pkg, "version": ver},
            "location": location,
            "cve_ids": cves,
            "vulnerability_metadata": {"cve": {"ids": cves}} if cves else {},
            "description": str(vuln.get("description") or f"Vulnerabilidad {vuln_id} detectada por Grype en {pkg}."),
            "recommendation": rec,
            "source": "grype",
            "evidence": [{"tool": "grype", "vulnerability_id": vuln_id, "package": pkg, "version": ver, "location": location}],
        })
    return out


def parse_semgrep_json(data: Any) -> list[dict[str, Any]]:
    """Parsea salidas JSON de Semgrep."""
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Semgrep JSON requiere un arreglo 'results'.")
    out: list[dict[str, Any]] = []
    for idx, res in enumerate(data["results"]):
        if not isinstance(res, dict):
            continue
        check_id = str(res.get("check_id") or f"SEMGREP-{idx}")
        path = str(res.get("path") or "unknown-file")
        start = res.get("start") if isinstance(res.get("start"), dict) else {}
        line = int(start.get("line") or 0)
        location = f"{path}:{line}" if line else path
        extra = res.get("extra") if isinstance(res.get("extra"), dict) else {}
        message = str(extra.get("message") or check_id)
        severity = _norm_severity(str(extra.get("severity") or "medium"))
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        raw_cwe = metadata.get("cwe")
        cwe_ids: list[str] = []
        if isinstance(raw_cwe, str) and raw_cwe.strip():
            token = raw_cwe.split(":")[0].strip().upper()
            if token.startswith("CWE-"):
                cwe_ids.append(token)
        elif isinstance(raw_cwe, list):
            for entry in raw_cwe:
                token = str(entry).split(":")[0].strip().upper()
                if token.startswith("CWE-"):
                    cwe_ids.append(token)
        out.append({
            "finding_id": f"SEMGREP-{check_id}-{idx}",
            "title": f"Semgrep {check_id}: {location}",
            "severity": severity,
            "asset": {"asset_id": path},
            "location": location,
            "cwe_ids": sorted(set(cwe_ids)),
            "vulnerability_metadata": {"cwe": {"ids": sorted(set(cwe_ids))}} if cwe_ids else {},
            "description": message,
            "recommendation": str(metadata.get("fix") or extra.get("fix") or "Revisar el fragmento de código señalado por Semgrep."),
            "source": "semgrep",
            "evidence": [{"tool": "semgrep", "check_id": check_id, "path": path, "line": line}],
        })
    return out


def _finding_dedup_key(finding: dict[str, Any]) -> tuple[str, tuple[str, ...], str]:
    asset = finding.get("asset")
    if isinstance(asset, dict):
        asset_tok = str(asset.get("asset_id") or asset.get("hostname") or asset.get("ip") or asset.get("url") or "").strip().lower()
    else:
        asset_tok = str(asset or "").strip().lower()

    ids: set[str] = set()
    meta = finding.get("vulnerability_metadata")
    if isinstance(meta, dict):
        for k in ("cve", "cwe"):
            blk = meta.get(k)
            if isinstance(blk, dict):
                ids.update(str(x).upper() for x in blk.get("ids", []) if isinstance(x, str))
    for k in ("cve_ids", "cwe_ids"):
        raw = finding.get(k)
        if isinstance(raw, list):
            ids.update(str(x).upper() for x in raw if isinstance(x, str))
    if not ids:
        ids.add(str(finding.get("finding_id") or finding.get("title") or "").strip().upper())

    location = str(finding.get("location") or "").strip().lower()
    return (asset_tok, tuple(sorted(ids)), location)


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplica hallazgos por `(activo, CVE/CWE, ubicación)` preservando fuentes y evidencia."""
    by_key: dict[tuple[str, tuple[str, ...], str], dict[str, Any]] = {}
    order: list[tuple[str, tuple[str, ...], str]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        key = _finding_dedup_key(item)
        if key not in by_key:
            cloned = dict(item)
            ev = cloned.get("evidence")
            cloned["evidence"] = list(ev) if isinstance(ev, list) else []
            src = str(cloned.get("source") or "unknown")
            cloned["sources"] = sorted(set(cloned.get("sources", []) + [src])) if isinstance(cloned.get("sources"), list) else [src]
            by_key[key] = cloned
            order.append(key)
        else:
            existing = by_key[key]
            ev = item.get("evidence")
            if isinstance(ev, list):
                existing["evidence"].extend(ev)
            src = str(item.get("source") or "unknown")
            existing["sources"] = sorted(set(existing.get("sources", []) + [src]))
    return [by_key[k] for k in order]


def detect_and_parse_modern(path: pathlib.Path) -> tuple[str, list[dict[str, Any]]]:
    """Detecta y parsea automáticamente Prowler, Grype o Semgrep JSON."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict) and isinstance(data.get("matches"), list):
        return "grype", deduplicate_findings(parse_grype_json(data))
    if isinstance(data, dict) and isinstance(data.get("results"), list) and any(
        isinstance(r, dict) and "check_id" in r for r in data.get("results", [])
    ):
        return "semgrep", deduplicate_findings(parse_semgrep_json(data))
    if isinstance(data, list) or (isinstance(data, dict) and ("Findings" in data or "findings" in data)):
        return "prowler", deduplicate_findings(parse_prowler_json(data))
    raise ValueError(f"No se reconoció el formato moderno (Prowler/Grype/Semgrep) en {path.name}.")
