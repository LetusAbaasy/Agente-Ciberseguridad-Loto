"""Suite de pruebas de regresión offline para reglas Sigma/YARA/Suricata contra fixtures sintéticos."""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any


def _extract_rule_terms(rule_text: str) -> list[str]:
    """Extrae literales y patrones simples de una regla Sigma/YARA/Suricata para evaluación local."""
    terms: list[str] = []
    # Quoted strings (YARA / Suricata content / Sigma values)
    for m in re.findall(r'"([^"]{3,120})"', rule_text):
        low = m.strip().lower()
        if low and low not in terms:
            terms.append(low)
    for m in re.findall(r"'([^']{3,120})'", rule_text):
        low = m.strip().lower()
        if low and low not in terms:
            terms.append(low)
    # Sigma simple list items under selection (skip metadata keys)
    skip_keys = {"title", "id", "status", "description", "author", "date", "modified", "level", "logsource", "product", "category", "service", "tags"}
    for line in rule_text.splitlines():
        stripped = line.strip()
        if ":" in stripped and not stripped.startswith("-"):
            key = stripped.split(":", 1)[0].strip().lower()
            if key in skip_keys:
                continue
        if stripped.startswith("- ") and not stripped.startswith("- attack."):
            val = stripped[2:].strip().strip("\"'").strip("*").lower()
            if len(val) >= 3 and val not in terms:
                terms.append(val)
    return terms[:50]


def _matches_event(terms: list[str], event: dict[str, Any]) -> bool:
    if not terms:
        return False
    blob = json.dumps(event, ensure_ascii=False).lower()
    return any(term in blob for term in terms)


def run_rule_regression_tests(
    rule_path: pathlib.Path,
    fixtures_path: pathlib.Path,
) -> dict[str, Any]:
    """Ejecuta una regla local contra fixtures JSON/JSONL con campo `expected` (`positive`/`benign`)."""
    rule_text = rule_path.read_text(encoding="utf-8", errors="replace")
    terms = _extract_rule_terms(rule_text)

    raw = fixtures_path.read_text(encoding="utf-8-sig", errors="replace").strip()
    events: list[dict[str, Any]] = []
    if fixtures_path.suffix.lower() == ".jsonl":
        for line in raw.splitlines():
            if line.strip():
                obj = json.loads(line)
                if isinstance(obj, dict):
                    events.append(obj)
    else:
        parsed = json.loads(raw) if raw else []
        if isinstance(parsed, list):
            events = [e for e in parsed if isinstance(e, dict)]
        elif isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
            events = [e for e in parsed["events"] if isinstance(e, dict)]

    tp = fp = tn = fn = 0
    details: list[dict[str, Any]] = []
    for idx, ev in enumerate(events):
        expected_raw = str(ev.get("expected") or ("positive" if ev.get("malicious") else "benign")).lower()
        is_positive = expected_raw in {"positive", "malicious", "true", "match", "tp"}
        matched = _matches_event(terms, {k: v for k, v in ev.items() if k not in {"expected", "malicious"}})
        if is_positive and matched:
            tp += 1
            outcome = "TP"
        elif not is_positive and matched:
            fp += 1
            outcome = "FP"
        elif not is_positive and not matched:
            tn += 1
            outcome = "TN"
        else:
            fn += 1
            outcome = "FN"
        details.append({"index": idx, "expected": "positive" if is_positive else "benign", "matched": matched, "outcome": outcome})

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0

    return {
        "rule": rule_path.as_posix(),
        "fixtures": fixtures_path.as_posix(),
        "terms_extracted": len(terms),
        "total_events": len(events),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "passed": fp == 0 and fn == 0,
        "details": details,
        "note": "Evaluación heurística offline por literales; valide siempre la regla en el SIEM/EDR destino.",
    }
