"""Constructor offline de líneas de tiempo DFIR unificadas (JSON/CSV/HTML)."""
from __future__ import annotations

import csv
import html
import io
import json
import pathlib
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


def build_timeline(sources: list[pathlib.Path]) -> dict[str, Any]:
    """Combina múltiples archivos JSON/JSONL en una línea de tiempo cronológica."""
    events: list[dict[str, str]] = []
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

    events.sort(key=lambda e: (e["timestamp"] == "", e["timestamp"]))
    return {"total_events": len(events), "sources": [p.name for p in sources], "events": events}


def export_timeline(timeline: dict[str, Any], output: pathlib.Path, fmt: str = "json") -> dict[str, Any]:
    """Exporta una línea de tiempo DFIR a JSON, CSV o HTML offline."""
    kind = fmt.strip().lower()
    events: list[dict[str, str]] = timeline.get("events", [])
    output.parent.mkdir(parents=True, exist_ok=True)
    if kind == "json":
        output.write_text(json.dumps(timeline, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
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
