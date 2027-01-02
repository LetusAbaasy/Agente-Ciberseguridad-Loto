"""Modo watch por sondeo (stdlib) para importar reportes nuevos en un caso activo."""
from __future__ import annotations

import hashlib
import json
import logging
import pathlib
import time
from typing import Any

from .dedupe import dedupe_findings
from .import_parsers import parse_input

_SUPPORTED_SUFFIXES = {".json", ".jsonl", ".sarif", ".xml", ".csv"}


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_incoming_once(
    incoming_dir: pathlib.Path,
    assessment_path: pathlib.Path,
    state_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Ejecuta un ciclo único de escaneo sobre `incoming_dir` e incorpora hallazgos nuevos."""
    state_file = state_path or incoming_dir / ".loto-watch-state.json"
    processed: dict[str, str] = {}
    if state_file.is_file():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                processed = {str(k): str(v) for k, v in loaded.items()}
        except json.JSONDecodeError:
            processed = {}

    if assessment_path.is_file():
        doc = json.loads(assessment_path.read_text(encoding="utf-8-sig"))
        if not isinstance(doc, dict):
            doc = {"schema_version": "1.2", "findings": []}
    else:
        doc = {"schema_version": "1.2", "findings": []}

    existing = [f for f in doc.get("findings", []) if isinstance(f, dict)]
    imported_files: list[str] = []
    added_count = 0

    if incoming_dir.is_dir():
        for entry in sorted(incoming_dir.iterdir()):
            if not entry.is_file() or entry.suffix.lower() not in _SUPPORTED_SUFFIXES:
                continue
            digest = _sha256_file(entry)
            if processed.get(entry.name) == digest:
                continue
            try:
                detected, records, _ = parse_input(entry, input_format="auto")
            except Exception:
                logging.getLogger(__name__).exception("No se pudo analizar el archivo entrante: %s", entry)
                continue
            if detected == "assessment" and isinstance(records, dict):
                new_findings = records.get("findings", [])
            elif isinstance(records, list):
                new_findings = records
            else:
                new_findings = []
            if isinstance(new_findings, list) and new_findings:
                existing.extend(f for f in new_findings if isinstance(f, dict))
                added_count += len(new_findings)
            processed[entry.name] = digest
            imported_files.append(entry.name)

    if imported_files:
        merged_doc = dict(doc)
        merged_doc["findings"] = existing
        deduped = dedupe_findings(merged_doc)["document"]
        assessment_path.parent.mkdir(parents=True, exist_ok=True)
        assessment_path.write_text(json.dumps(deduped, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        doc = deduped
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(json.dumps(processed, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return {
        "incoming_dir": incoming_dir.as_posix(),
        "assessment": assessment_path.as_posix(),
        "imported_files": imported_files,
        "findings_added": added_count,
        "total_findings": len(doc.get("findings", [])),
    }


def watch_incoming(
    incoming_dir: pathlib.Path,
    assessment_path: pathlib.Path,
    *,
    interval_seconds: float = 5.0,
    max_cycles: int | None = None,
) -> dict[str, Any]:
    """Ejecuta sondeo periódico hasta `max_cycles` (o interrupción por teclado)."""
    cycles = 0
    last: dict[str, Any] = {}
    while True:
        last = scan_incoming_once(incoming_dir, assessment_path)
        cycles += 1
        if max_cycles is not None and cycles >= max_cycles:
            break
        time.sleep(max(0.2, interval_seconds))
    last["cycles"] = cycles
    return last
