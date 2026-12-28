"""Quality & risk gate offline para CI/CD (loto gate)."""
from __future__ import annotations

from typing import Any

from .vex import active_findings


def _finding_cvss(finding: dict[str, Any]) -> float:
    for key in ("cvss_v4_score", "cvss_v3_score", "cvss_score", "cvss"):
        val = finding.get(key)
        if isinstance(val, (int, float)):
            return float(val)
        if isinstance(val, dict):
            score = val.get("base_score") or val.get("score")
            if isinstance(score, (int, float)):
                return float(score)
    return 0.0


def _finding_ssvc(finding: dict[str, Any]) -> str:
    val = finding.get("ssvc_decision")
    if isinstance(val, str) and val.strip():
        return val.strip()
    ssvc = finding.get("ssvc")
    if isinstance(ssvc, dict) and ssvc.get("decision"):
        return str(ssvc["decision"]).strip()
    return ""


def _finding_key(finding: dict[str, Any]) -> str:
    fid = str(finding.get("finding_id") or "").strip()
    if fid:
        return fid
    return f"{finding.get('title', '')}|{finding.get('rule_id', '')}|{finding.get('origin', '')}"


def _is_kev(finding: dict[str, Any]) -> bool:
    if finding.get("kev") is True:
        return True
    intel = finding.get("intel")
    return bool(isinstance(intel, dict) and intel.get("kev") is True)


def evaluate_gate(
    doc: dict[str, Any],
    *,
    baseline: dict[str, Any] | None = None,
    max_critical: int = 0,
    max_high: int | None = None,
    fail_on_kev: bool = True,
    fail_on_ssvc: tuple[str, ...] = ("Act",),
    min_cvss: float | None = None,
) -> dict[str, Any]:
    """Evalúa umbrales de riesgo sobre hallazgos activos (opcionalmente solo nuevos vs. baseline)."""
    findings = active_findings(doc)
    baseline_keys: set[str] = set()
    if baseline is not None:
        baseline_keys = {_finding_key(f) for f in active_findings(baseline)}
        evaluated = [f for f in findings if _finding_key(f) not in baseline_keys]
    else:
        evaluated = findings

    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    reasons: list[str] = []
    violating_ids: list[str] = []
    ssvc_blocked = {s.strip().lower() for s in fail_on_ssvc if s.strip()}

    for f in evaluated:
        sev = str(f.get("severity") or "info").lower()
        if sev in counts:
            counts[sev] += 1
        fid = str(f.get("finding_id") or f.get("title") or "unknown")
        if fail_on_kev and _is_kev(f):
            reasons.append(f"Hallazgo CISA KEV detectado: {fid}")
            violating_ids.append(fid)
        decision = _finding_ssvc(f)
        if decision and decision.lower() in ssvc_blocked:
            reasons.append(f"Decisión SSVC bloqueada ({decision}): {fid}")
            violating_ids.append(fid)
        score = _finding_cvss(f)
        if min_cvss is not None and score >= min_cvss:
            reasons.append(f"CVSS {score:.1f} >= umbral {min_cvss:.1f}: {fid}")
            violating_ids.append(fid)

    if counts["critical"] > max_critical:
        reasons.append(f"Críticos ({counts['critical']}) superan máximo permitido ({max_critical})")
    if max_high is not None and counts["high"] > max_high:
        reasons.append(f"Altos ({counts['high']}) superan máximo permitido ({max_high})")

    passed = len(reasons) == 0
    return {
        "status": "pass" if passed else "fail",
        "passed": passed,
        "exit_code": 0 if passed else 1,
        "baseline_compared": baseline is not None,
        "evaluated_findings": len(evaluated),
        "severity_counts": counts,
        "violating_finding_ids": sorted(set(violating_ids)),
        "reasons": reasons,
    }
