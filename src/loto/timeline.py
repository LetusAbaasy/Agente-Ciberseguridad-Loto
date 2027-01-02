"""Constructor offline de líneas de tiempo DFIR unificadas (JSON/CSV/HTML)."""
from __future__ import annotations

import csv
import html
import io
import json
import pathlib
import hashlib
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any


def _neutralize_csv_formula(value: str) -> str:
    text = str(value)
    if text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _extract_events_from_doc(source_name: str, data: Any) -> list[dict[str, str]]:
    events: list[dict[str, str]] = []
    if isinstance(data, dict):
        # Assessment findings
        if isinstance(data.get("findings"), list):
            for f in data["findings"]:
                if not isinstance(f, dict):
                    continue
                ts = str(f.get("timestamp") or f.get("first_seen") or f.get("detected_at") or data.get("generated_at") or "")
                events.append({
                    "timestamp": ts,
                    "source": source_name,
                    "event_type": "finding",
                    "severity": str(f.get("severity") or "info").lower(),
                    "summary": str(f.get("title") or f.get("finding_id") or "Finding"),
                    "entity": str(f.get("asset") or ""),
                })
        # CloudTrail Records
        elif isinstance(data.get("Records"), list):
            for rec in data["Records"]:
                if not isinstance(rec, dict):
                    continue
                events.append({
                    "timestamp": str(rec.get("eventTime") or ""),
                    "source": source_name,
                    "event_type": "cloudtrail",
                    "severity": "medium" if rec.get("errorCode") else "info",
                    "summary": str(rec.get("eventName") or "CloudTrail event"),
                    "entity": str(rec.get("sourceIPAddress") or ""),
                })
        else:
            ts = str(data.get("timestamp") or data.get("@timestamp") or data.get("eventTime") or data.get("date") or "")
            if ts:
                events.append({
                    "timestamp": ts,
                    "source": source_name,
                    "event_type": str(data.get("type") or "log"),
                    "severity": str(data.get("severity") or data.get("level") or "info").lower(),
                    "summary": str(data.get("message") or data.get("summary") or data.get("title") or ""),
                    "entity": str(data.get("host") or data.get("ip") or data.get("agent") or ""),
                })
    elif isinstance(data, list):
        for item in data:
            events.extend(_extract_events_from_doc(source_name, item))
    return events


def build_timeline(
    sources: list[pathlib.Path],
    *,
    deduplication_window_seconds: int = 0,
) -> dict[str, Any]:
    """Combina múltiples archivos JSON/JSONL en una línea de tiempo cronológica."""
    events: list[dict[str, Any]] = []
    for path in sources:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8-sig", errors="replace").strip()
        if not text:
            continue
        if path.suffix.lower() == ".jsonl":
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    events.extend(_extract_events_from_doc(path.name, json.loads(line)))
                except json.JSONDecodeError:
                    continue
        elif path.suffix.lower() == ".json":
            try:
                events.extend(_extract_events_from_doc(path.name, json.loads(text)))
            except json.JSONDecodeError:
                continue

    for event in events:
        event["timestamp"] = normalize_timestamp(str(event.get("timestamp") or ""))
        event["event_id"] = hashlib.sha256(
            json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]
        event["provenance"] = {
            "source": event["source"],
            "method": "local-json-normalization",
            "origin_verified": False,
        }
        event["enrichment_history"] = []
    events = deduplicate_events(events, tolerance_seconds=deduplication_window_seconds)
    events.sort(key=lambda e: (e["timestamp"] == "", e["timestamp"]))
    return {"total_events": len(events), "sources": [p.name for p in sources], "events": events}


def normalize_timestamp(value: str) -> str:
    """Normaliza una marca ISO 8601 a UTC, conservando cadenas no reconocibles."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return raw


def deduplicate_events(events: list[dict[str, Any]], *, tolerance_seconds: int = 0) -> list[dict[str, Any]]:
    """Deduplica por identidad completa o por ventana temporal configurable."""
    if tolerance_seconds < 0:
        raise ValueError("tolerance_seconds debe ser mayor o igual que cero.")
    unique: list[dict[str, Any]] = []
    for event in events:
        duplicate = False
        for existing in unique:
            if existing.get("event_id") == event.get("event_id"):
                existing.setdefault("duplicate_sources", []).append(event.get("source", ""))
                duplicate = True
                break
            if tolerance_seconds:
                try:
                    left = datetime.fromisoformat(str(existing["timestamp"]).replace("Z", "+00:00"))
                    right = datetime.fromisoformat(str(event["timestamp"]).replace("Z", "+00:00"))
                    same_window = abs((left - right).total_seconds()) <= tolerance_seconds
                except (KeyError, ValueError):
                    same_window = False
                if same_window and (
                    existing.get("event_type") == event.get("event_type")
                    and existing.get("summary") == event.get("summary")
                    and existing.get("entity") == event.get("entity")
                ):
                    existing.setdefault("correlated_events", []).append(event.get("event_id"))
                    duplicate = True
                    break
        if not duplicate:
            unique.append(event)
    return unique


def correlate_events(events: list[dict[str, Any]], window_seconds: int = 300) -> dict[str, Any]:
    """Agrupa eventos cercanos por entidad sin inferir causalidad."""
    if window_seconds < 0:
        raise ValueError("window_seconds debe ser mayor o igual que cero.")
    groups: list[dict[str, Any]] = []
    parsed: list[tuple[datetime, dict[str, Any]]] = []
    for event in events:
        try:
            timestamp = datetime.fromisoformat(str(event.get("timestamp") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        parsed.append((timestamp, event))
    parsed.sort(key=lambda item: item[0])
    for timestamp, event in parsed:
        entity = str(event.get("entity") or "")
        matched = None
        for group in groups:
            if not entity or str(group.get("entity") or "") != entity:
                continue
            anchor = datetime.fromisoformat(str(group["last_timestamp"]).replace("Z", "+00:00"))
            if abs((timestamp - anchor).total_seconds()) <= window_seconds:
                matched = group
                break
        if matched is None:
            matched = {"entity": entity, "first_timestamp": timestamp.isoformat(), "last_timestamp": timestamp.isoformat(), "event_ids": []}
            groups.append(matched)
        matched["last_timestamp"] = timestamp.isoformat()
        matched["event_ids"].append(event.get("event_id"))
    return {
        "status": "correlated",
        "window_seconds": window_seconds,
        "causality_inferred": False,
        "groups": groups,
    }


def enrich_timeline_event(
    timeline: dict[str, Any],
    event_id: str,
    *,
    source: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    """Añade una entrada verificable al historial de enriquecimiento de un evento."""
    for event in timeline.get("events", []):
        if event.get("event_id") != event_id:
            continue
        entry = {
            "source": source,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "digest": hashlib.sha256(json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest(),
            "human_verified": False,
        }
        event.setdefault("enrichment_history", []).append(entry)
        return {"status": "enriched", "event_id": event_id, "entry": entry}
    raise KeyError("event_id no existe en la línea de tiempo.")


def export_timeline_stix(timeline: dict[str, Any], output: pathlib.Path) -> dict[str, Any]:
    """Exporta observables STIX 2.1 mínimos sin atribución ni afirmaciones causales."""
    objects: list[dict[str, Any]] = []
    for event in timeline.get("events", []):
        stix_id = str(uuid.uuid5(uuid.NAMESPACE_URL, str(event.get("event_id") or event.get("summary") or event.get("timestamp"))))
        objects.append({
            "type": "observed-data",
            "spec_version": "2.1",
            "id": f"observed-data--{stix_id}",
            "created": normalize_timestamp(str(event.get("timestamp") or "")) or datetime.now(timezone.utc).isoformat(),
            "modified": normalize_timestamp(str(event.get("timestamp") or "")) or datetime.now(timezone.utc).isoformat(),
            "first_observed": normalize_timestamp(str(event.get("timestamp") or "")) or datetime.now(timezone.utc).isoformat(),
            "last_observed": normalize_timestamp(str(event.get("timestamp") or "")) or datetime.now(timezone.utc).isoformat(),
            "number_observed": 1,
            "object_refs": [],
        })
    payload = {"type": "bundle", "id": "bundle--" + hashlib.sha256(json.dumps(objects).encode()).hexdigest()[:32], "objects": objects}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"status": "exported", "format": "stix-2.1", "output": output.as_posix(), "objects": len(objects)}


def export_timeline(timeline: dict[str, Any], output: pathlib.Path, fmt: str = "json") -> dict[str, Any]:
    """Exporta una línea de tiempo DFIR a JSON, CSV o HTML offline."""
    kind = fmt.strip().lower()
    events: list[dict[str, str]] = timeline.get("events", [])
    output.parent.mkdir(parents=True, exist_ok=True)
    if kind == "json":
        output.write_text(json.dumps(timeline, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif kind == "jsonl":
        lines = [json.dumps(event, ensure_ascii=False, separators=(",", ":")) for event in events]
        output.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    elif kind == "stix":
        return export_timeline_stix(timeline, output)
    elif kind == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["timestamp", "source", "event_type", "severity", "entity", "summary"], lineterminator="\n")
        writer.writeheader()
        for ev in events:
            safe_event = {
                key: _neutralize_csv_formula(value)
                for key, value in ev.items()
                if key in {"timestamp", "source", "event_type", "severity", "entity", "summary"}
            }
            writer.writerow(safe_event)
        output.write_text(buf.getvalue(), encoding="utf-8")
    elif kind == "html":
        rows = "\n".join(
            f"<tr><td>{html.escape(ev['timestamp'])}</td><td>{html.escape(ev['source'])}</td>"
            f"<td>{html.escape(ev['event_type'])}</td><td>{html.escape(ev['severity'])}</td>"
            f"<td>{html.escape(ev['entity'])}</td><td>{html.escape(ev['summary'])}</td></tr>"
            for ev in events
        )
        doc = (
            "<!doctype html><html lang='es'><head><meta charset='utf-8'>"
            "<title>Timeline DFIR - Agente Loto</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:24px;background:#0f172a;color:#e2e8f0}"
            "table{width:100%;border-collapse:collapse}th,td{border:1px solid #334155;padding:8px;text-align:left}"
            "th{background:#1e293b}</style></head><body>"
            f"<h1>Línea de tiempo DFIR ({len(events)} eventos)</h1>"
            "<table><thead><tr><th>Fecha/Hora</th><th>Origen</th><th>Tipo</th><th>Severidad</th><th>Entidad</th><th>Resumen</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></body></html>"
        )
        output.write_text(doc, encoding="utf-8")
    else:
        raise ValueError(f"Formato no soportado: {fmt}. Use 'json', 'csv' o 'html'.")
    return {"format": kind, "output": output.as_posix(), "total_events": len(events)}
