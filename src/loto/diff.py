"""Operaciones centralizadas de comparación, correlación, MTTR, regresiones y proyección SLA."""
from __future__ import annotations

import datetime
import html
import json
import pathlib
import re
from typing import Any

from .exports import diff_assessments

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.IGNORECASE)
CWE_RE = re.compile(r"^CWE-\d{1,6}$", re.IGNORECASE)
ATTACK_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)

_DEFAULT_SLA_DAYS: dict[str, int] = {
    "critical": 7,
    "high": 14,
    "medium": 30,
    "low": 90,
    "info": 180,
}

_CLOSED_STATUSES = {"fixed", "closed", "resolved", "remediated", "not_affected"}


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


def _parse_iso_datetime(value: Any) -> datetime.datetime | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return parsed.astimezone(datetime.timezone.utc)
    except ValueError:
        try:
            d = datetime.date.fromisoformat(raw[:10])
            return datetime.datetime(d.year, d.month, d.day, tzinfo=datetime.timezone.utc)
        except ValueError:
            return None


def _parse_iso_date(value: Any) -> datetime.date | None:
    dt = _parse_iso_datetime(value)
    return dt.date() if dt is not None else None


def _finding_owner(finding: dict[str, Any]) -> str:
    owner = finding.get("owner") or finding.get("assignee")
    if not owner and isinstance(finding.get("reporting"), dict):
        gov = finding["reporting"].get("governance")
        if isinstance(gov, dict):
            owner = gov.get("owner") or gov.get("assignee")
    return str(owner or "unassigned").strip() or "unassigned"


def _finding_severity(finding: dict[str, Any]) -> str:
    return str(finding.get("severity") or "not_determined").strip().lower() or "not_determined"


def _finding_status(finding: dict[str, Any]) -> str:
    vex = finding.get("vex")
    if isinstance(vex, dict) and vex.get("status"):
        return str(vex["status"]).strip().lower()
    if finding.get("vex_suppressed") is True:
        return "not_affected"
    return str(finding.get("status") or "open").strip().lower()


def _finding_sla_due(finding: dict[str, Any], reference_date: datetime.date) -> datetime.date | None:
    ssvc = finding.get("ssvc")
    if isinstance(ssvc, dict):
        parsed = _parse_iso_date(ssvc.get("sla_due_date") or ssvc.get("due_date"))
        if parsed is not None:
            return parsed
    reporting = finding.get("reporting")
    if isinstance(reporting, dict):
        gov = reporting.get("governance")
        if isinstance(gov, dict):
            sla = gov.get("sla")
            if isinstance(sla, dict):
                parsed = _parse_iso_date(sla.get("target_date"))
                if parsed is not None:
                    return parsed
    direct = _parse_iso_date(finding.get("sla_due_date") or finding.get("due_date"))
    if direct is not None:
        return direct
    sev = _finding_severity(finding)
    days = _DEFAULT_SLA_DAYS.get(sev)
    if days is None:
        return None
    detected = _parse_iso_date(finding.get("first_seen") or finding.get("detected_at") or finding.get("created_at"))
    base = detected or reference_date
    return base + datetime.timedelta(days=days)


def compute_mttr(
    previous: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, Any]:
    """Calcula MTTR (horas y días) por owner y severidad sobre hallazgos no observados o cerrados."""
    prev_ts = _parse_iso_datetime(previous.get("created_at"))
    curr_ts = _parse_iso_datetime(current.get("created_at")) or datetime.datetime.now(datetime.timezone.utc)

    prev_findings = {
        str(f.get("finding_id")): f
        for f in previous.get("findings", [])
        if isinstance(f, dict) and f.get("finding_id")
    }
    curr_findings = {
        str(f.get("finding_id")): f
        for f in current.get("findings", [])
        if isinstance(f, dict) and f.get("finding_id")
    }

    samples_by_owner: dict[str, list[float]] = {}
    samples_by_sev: dict[str, list[float]] = {}
    all_hours: list[float] = []

    for fid, prev_f in prev_findings.items():
        curr_f = curr_findings.get(fid)
        resolved = curr_f is None or _finding_status(curr_f) in _CLOSED_STATUSES
        if not resolved:
            continue
        start_dt = (
            _parse_iso_datetime(prev_f.get("first_seen") or prev_f.get("detected_at") or prev_f.get("created_at"))
            or prev_ts
        )
        end_dt = (
            _parse_iso_datetime((curr_f or {}).get("resolved_at") or (curr_f or {}).get("closed_at"))
            or curr_ts
        )
        if start_dt is None or end_dt < start_dt:
            continue
        hours = round((end_dt - start_dt).total_seconds() / 3600.0, 2)
        owner = _finding_owner(prev_f)
        sev = _finding_severity(prev_f)
        samples_by_owner.setdefault(owner, []).append(hours)
        samples_by_sev.setdefault(sev, []).append(hours)
        all_hours.append(hours)

    def _summarize(buckets: dict[str, list[float]]) -> dict[str, dict[str, Any]]:
        summary: dict[str, dict[str, Any]] = {}
        for key in sorted(buckets):
            vals = buckets[key]
            avg_h = round(sum(vals) / len(vals), 2)
            summary[key] = {
                "count": len(vals),
                "mean_hours": avg_h,
                "mean_days": round(avg_h / 24.0, 2),
            }
        return summary

    overall_h = round(sum(all_hours) / len(all_hours), 2) if all_hours else None
    return {
        "resolved_count": len(all_hours),
        "overall_hours": overall_h,
        "overall_days": round(overall_h / 24.0, 2) if overall_h is not None else None,
        "by_owner": _summarize(samples_by_owner),
        "by_severity": _summarize(samples_by_sev),
        "note": "Estimación basada en timestamps disponibles; la ausencia de un hallazgo no confirma cierre real.",
    }


def detect_regressions(
    previous: dict[str, Any],
    current: dict[str, Any],
    history: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Detecta hallazgos reabiertos o reintroducidos tras haber sido cerrados o no observados."""
    snapshots = list(history or [])
    if not snapshots:
        snapshots = [previous, current]
    else:
        if snapshots[0] is not previous:
            snapshots = [previous] + snapshots
        if snapshots[-1] is not current:
            snapshots = snapshots + [current]

    seen_state: dict[str, list[tuple[str, str]]] = {}
    title_map: dict[str, str] = {}
    sev_map: dict[str, str] = {}

    for idx, snap in enumerate(snapshots):
        snap_id = str(snap.get("assessment_id") or f"snapshot-{idx}")
        present: dict[str, dict[str, Any]] = {}
        for f in snap.get("findings", []):
            if isinstance(f, dict) and f.get("finding_id"):
                fid = str(f["finding_id"])
                present[fid] = f
                title_map[fid] = str(f.get("title") or fid)
                sev_map[fid] = _finding_severity(f)
        for fid in list(seen_state.keys()) + [k for k in present if k not in seen_state]:
            if fid in present:
                st = "closed" if _finding_status(present[fid]) in _CLOSED_STATUSES else "open"
            else:
                st = "absent"
            seen_state.setdefault(fid, []).append((snap_id, st))

    regressions: list[dict[str, Any]] = []
    for fid in sorted(seen_state):
        timeline = seen_state[fid]
        if len(timeline) < 2:
            continue
        latest_snap, latest_state = timeline[-1]
        if latest_state != "open":
            continue
        # Check if it was previously closed or absent after having been open
        saw_open = False
        closed_at: str | None = None
        for snap_id, state in timeline[:-1]:
            if state == "open":
                saw_open = True
            elif state == "closed":
                closed_at = snap_id
            elif state == "absent" and saw_open:
                closed_at = snap_id
        if closed_at is not None:
            regressions.append({
                "finding_id": fid,
                "title": title_map.get(fid, fid),
                "severity": sev_map.get(fid, "not_determined"),
                "previously_closed_or_absent_in": closed_at,
                "reopened_in": latest_snap,
                "reason": "reintroduced_after_closed_or_absent",
            })
    return regressions


def project_sla_breaches(
    doc: dict[str, Any],
    *,
    as_of: datetime.date | None = None,
    horizons: tuple[int, ...] = (7, 14, 30),
) -> dict[str, Any]:
    """Proyecta hallazgos vencidos y por vencer SLA a 7, 14 y 30 días."""
    base_date = as_of or _parse_iso_date(doc.get("created_at")) or datetime.date.today()
    overdue_now: list[str] = []
    buckets: dict[int, list[str]] = {h: [] for h in horizons}
    by_owner_horizon: dict[str, dict[str, int]] = {}

    for finding in doc.get("findings", []):
        if not isinstance(finding, dict):
            continue
        if _finding_status(finding) in _CLOSED_STATUSES:
            continue
        fid = str(finding.get("finding_id") or "")
        if not fid:
            continue
        due = _finding_sla_due(finding, base_date)
        if due is None:
            continue
        days_left = (due - base_date).days
        owner = _finding_owner(finding)
        owner_stats = by_owner_horizon.setdefault(owner, {"overdue_now": 0, **{f"d{h}": 0 for h in horizons}})
        if days_left < 0:
            overdue_now.append(fid)
            owner_stats["overdue_now"] += 1
        for h in horizons:
            if days_left <= h:
                buckets[h].append(fid)
                owner_stats[f"d{h}"] += 1

    return {
        "as_of": base_date.isoformat(),
        "overdue_now_count": len(overdue_now),
        "overdue_now": overdue_now,
        "horizons": {
            f"{h}_days": {
                "days": h,
                "projected_due_or_overdue_count": len(buckets[h]),
                "finding_ids": buckets[h],
            }
            for h in horizons
        },
        "by_owner": by_owner_horizon,
    }


def compare_assessments(
    previous: dict[str, Any],
    current: dict[str, Any],
    *,
    history: list[dict[str, Any]] | None = None,
    as_of: datetime.date | None = None,
) -> dict[str, Any]:
    """Compara dos assessments de forma conservadora y 100% offline con MTTR, regresiones y SLA."""
    core = diff_assessments(current, previous)
    mttr = compute_mttr(previous, current)
    regressions = detect_regressions(previous, current, history=history)
    sla_projection = project_sla_breaches(current, as_of=as_of)
    return {
        "schema_version": "1.1",
        "previous_id": core["baseline_id"],
        "current_id": core["current_id"],
        "current_title": str(current.get("title") or ""),
        "added": core["added"],
        "removed": core["removed"],
        "changed": core["changed"],
        "unchanged_count": core["unchanged_count"],
        "counts": {
            "added": len(core["added"]),
            "removed": len(core["removed"]),
            "changed": len(core["changed"]),
            "unchanged": core["unchanged_count"],
            "regressions": len(regressions),
        },
        "mttr": mttr,
        "regressions": regressions,
        "sla_projection": sla_projection,
        "human_review_required": True,
        "execution_allowed": False,
        "network_used": False,
        "limitations": [
            "Las coincidencias son estructurales por finding_id y requieren revisión humana.",
            "Un hallazgo ausente en el assessment actual no demuestra su cierre ni remediación.",
            "Una observación nueva no demuestra necesariamente una vulnerabilidad nueva.",
            "El MTTR y las proyecciones SLA dependen de los timestamps y fechas objetivo declaradas.",
        ],
    }


def write_diff_html(result: dict[str, Any], output: pathlib.Path, lang: str = "es") -> None:
    """Genera un informe HTML offline y autocontenido de la comparación entre assessments."""
    is_en = lang == "en"

    def esc(value: Any) -> str:
        return html.escape(str(value), quote=True)

    title = "Historical Assessment Diff" if is_en else "Comparación histórica de assessments"
    sections = (
        ("Added findings" if is_en else "Hallazgos nuevos", "added"),
        ("Changed findings" if is_en else "Hallazgos modificados", "changed"),
        ("Not observed (not closed)" if is_en else "No observados (cierre no demostrado)", "removed"),
        ("Regressions" if is_en else "Regresiones", "regressions"),
    )
    maximum = max([len(result.get(key, [])) for _, key in sections] + [1])
    parts = [
        f'<!doctype html><html lang="{esc(lang)}"><head><meta charset="utf-8">',
        f"<title>{esc(title)}</title>",
        "<style>body{font:16px system-ui,sans-serif;margin:2rem;max-width:70rem;color:#111827}"
        "section{border:1px solid #d1d5db;border-radius:8px;padding:1rem;margin:1rem 0}"
        "progress{width:100%;height:1.1rem}code{overflow-wrap:anywhere;font-size:.9rem}"
        ".meta{color:#4b5563;font-size:.95rem}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:.75rem}"
        ".kpi{border:1px solid #e5e7eb;border-radius:6px;padding:.75rem;background:#f9fafb}</style></head><body>",
        f"<h1>{esc(title)}</h1>",
        f'<p class="meta">{esc(result.get("previous_id", ""))} &rarr; {esc(result.get("current_id", ""))} · offline</p>',
        f'<p class="meta">{esc(result.get("current_title", ""))}</p>' if result.get("current_title") else "",
        f'<p>{"Unchanged" if is_en else "Sin cambios"}: <strong>{int(result.get("unchanged_count", 0))}</strong></p>',
    ]
    sla = result.get("sla_projection")
    if isinstance(sla, dict) and isinstance(sla.get("horizons"), dict):
        sla_title = "SLA Projection (7 / 14 / 30 days)" if is_en else "Proyección SLA (7 / 14 / 30 días)"
        parts.append(f"<section><h2>{esc(sla_title)}</h2><div class=\"grid\">")
        for key in ("7_days", "14_days", "30_days"):
            h_info = sla["horizons"].get(key) or {}
            cnt = int(h_info.get("projected_due_or_overdue_count", 0))
            label = f"{h_info.get('days', key)}d"
            parts.append(f'<div class="kpi"><strong>{esc(label)}</strong><div>{cnt}</div></div>')
        parts.append("</div></section>")

    mttr = result.get("mttr")
    if isinstance(mttr, dict):
        mttr_title = "Estimated MTTR" if is_en else "MTTR estimado"
        overall = mttr.get("overall_days")
        overall_txt = f"{overall} d" if overall is not None else "N/A"
        parts.append(
            f"<section><h2>{esc(mttr_title)}: {esc(overall_txt)}</h2>"
            f"<code>{esc(json.dumps(mttr.get('by_severity', {}), ensure_ascii=False))}</code></section>"
        )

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
