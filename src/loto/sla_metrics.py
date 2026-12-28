"""Seguimiento de SLA, expiración de excepciones VEX y métricas MTTR entre snapshots."""
from __future__ import annotations

import datetime as dt
from typing import Any

from .vex import active_findings


def _parse_date(raw: Any) -> dt.date | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()[:10]
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        return None


def check_sla_and_vex(
    doc: dict[str, Any],
    *,
    as_of: dt.date | None = None,
    due_soon_days: int = 7,
) -> dict[str, Any]:
    """Evalúa vencimientos SLA en hallazgos activos y expiración de excepciones VEX."""
    today = as_of or dt.date.today()
    overdue: list[dict[str, Any]] = []
    due_soon: list[dict[str, Any]] = []
    on_track: list[str] = []
    missing_sla: list[str] = []
    expiring_vex: list[dict[str, Any]] = []
    expired_vex: list[dict[str, Any]] = []

    active_ids = {str(f.get("finding_id") or "") for f in active_findings(doc)}

    for f in doc.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = str(f.get("finding_id") or f.get("title") or "unknown")
        if fid in active_ids:
            sla_raw = f.get("sla_due_date")
            if not sla_raw and isinstance(f.get("ssvc"), dict):
                sla_raw = f["ssvc"].get("sla_due_date") or f["ssvc"].get("due_date")
            sla_date = _parse_date(sla_raw)
            if sla_date is None:
                missing_sla.append(fid)
            else:
                delta = (sla_date - today).days
                if delta < 0:
                    overdue.append({"finding_id": fid, "sla_due_date": sla_date.isoformat(), "days_overdue": abs(delta)})
                elif delta <= due_soon_days:
                    due_soon.append({"finding_id": fid, "sla_due_date": sla_date.isoformat(), "days_remaining": delta})
                else:
                    on_track.append(fid)

        vex_status = str(f.get("vex_status") or "").strip().lower()
        if vex_status in {"not_affected", "fixed", "under_investigation"}:
            exp_date = _parse_date(f.get("vex_expires_at") or f.get("review_date"))
            if exp_date is not None:
                delta = (exp_date - today).days
                if delta < 0:
                    expired_vex.append({"finding_id": fid, "vex_status": vex_status, "expires_at": exp_date.isoformat()})
                elif delta <= due_soon_days:
                    expiring_vex.append({"finding_id": fid, "vex_status": vex_status, "expires_at": exp_date.isoformat(), "days_remaining": delta})

    return {
        "as_of": today.isoformat(),
        "overdue_count": len(overdue),
        "due_soon_count": len(due_soon),
        "on_track_count": len(on_track),
        "missing_sla_count": len(missing_sla),
        "expired_vex_count": len(expired_vex),
        "expiring_vex_count": len(expiring_vex),
        "overdue": overdue,
        "due_soon": due_soon,
        "expired_vex": expired_vex,
        "expiring_vex": expiring_vex,
    }


def compute_snapshot_metrics(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Calcula métricas de evolución (nuevos, persistentes, resueltos y deuda de riesgo)."""
    b_map = {str(f.get("finding_id") or f.get("title") or ""): f for f in active_findings(before) if isinstance(f, dict)}
    a_map = {str(f.get("finding_id") or f.get("title") or ""): f for f in active_findings(after) if isinstance(f, dict)}
    b_keys = {k for k in b_map if k}
    a_keys = {k for k in a_map if k}

    resolved = sorted(b_keys - a_keys)
    new = sorted(a_keys - b_keys)
    persisting = sorted(b_keys & a_keys)
    burn_rate = round((len(resolved) / len(b_keys)) * 100.0, 1) if b_keys else 0.0

    weights = {"critical": 10, "high": 5, "medium": 2, "low": 1}
    debt_before = sum(weights.get(str(b_map[k].get("severity") or "").lower(), 0) for k in b_keys)
    debt_after = sum(weights.get(str(a_map[k].get("severity") or "").lower(), 0) for k in a_keys)

    return {
        "before_active": len(b_keys),
        "after_active": len(a_keys),
        "new_count": len(new),
        "resolved_count": len(resolved),
        "persisting_count": len(persisting),
        "remediation_burn_rate_percent": burn_rate,
        "risk_debt_before": debt_before,
        "risk_debt_after": debt_after,
        "risk_debt_delta": debt_after - debt_before,
        "new_ids": new,
        "resolved_ids": resolved,
        "persisting_ids": persisting,
    }
