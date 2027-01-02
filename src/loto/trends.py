"""Analítica agregada de tendencias entre assessments, sin tracking individual."""
from __future__ import annotations

import json
import pathlib
from datetime import datetime, timezone
from typing import Any

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_STATUSES = ("open", "confirmed", "unverified", "in_progress", "mitigated", "remediated", "resolved", "closed", "accepted")


def aggregate_assessment_trends(
    paths: list[pathlib.Path],
    *,
    min_cases: int = 1,
) -> dict[str, Any]:
    """Agrega conteos por snapshot sin conservar identidades, usuarios ni IDs individuales."""
    if min_cases < 1:
        raise ValueError("min_cases debe ser mayor que cero.")
    series: list[dict[str, Any]] = []
    for path in sorted(paths, key=lambda item: str(item)):
        if not path.is_file():
            continue
        document = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(document, dict):
            continue
        findings = document.get("findings")
        findings = findings if isinstance(findings, list) else []
        severity_counts = {severity: 0 for severity in _SEVERITIES}
        status_counts = {status: 0 for status in _STATUSES}
        cwe_counts: dict[str, int] = {}
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity") or "info").lower()
            severity_counts[severity if severity in severity_counts else "info"] += 1
            status = str(finding.get("status") or "unverified").lower()
            status_counts[status if status in status_counts else "unverified"] += 1
            cwe = finding.get("cwe")
            if isinstance(cwe, str) and cwe.strip():
                key = cwe.strip().upper()
                cwe_counts[key] = cwe_counts.get(key, 0) + 1
        timestamp = str(
            document.get("generated_at")
            or document.get("created_at")
            or datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()
        )
        series.append(
            {
                "timestamp": timestamp,
                "source": path.name,
                "findings_count": len(findings),
                "severity": severity_counts,
                "status": status_counts,
                "cwe": dict(sorted(cwe_counts.items(), key=lambda item: (-item[1], item[0]))),
            }
        )
    return {
        "status": "aggregated",
        "tracking": "none",
        "min_cases": min_cases,
        "snapshots": len(series),
        "series": series,
        "privacy": {
            "individual_findings_removed": True,
            "identities_removed": True,
            "asset_tracking_removed": True,
        },
    }
