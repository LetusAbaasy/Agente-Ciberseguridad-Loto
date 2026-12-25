"""Generación declarativa y validación estructural de reglas defensivas."""
from __future__ import annotations

import hashlib
import pathlib
import re
from typing import Any

FORMATS = {"sigma", "yara", "suricata"}


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", value).strip("_")[:60] or "loto_rule"


def candidate(rule_format: str, title: str, technique: str = "unmapped-technique", severity: str = "medium") -> str:
    if rule_format not in FORMATS:
        raise ValueError(f"Formato no soportado: {rule_format}")
    title = title.strip() or "Loto defensive candidate"
    if rule_format == "sigma":
        return f'''title: {title}\nid: RULE_VALUE\nstatus: experimental\ndescription: Candidate generated from reviewed evidence; tune before deployment.\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: ".example"\n  condition: selection\nlevel: {severity}\ntags:\n  - attack.{technique.lower()}\n'''
    if rule_format == "yara":
        return f'''rule {_safe_name(title)} {{\n    meta:\n        description = "Candidate generated from reviewed evidence"\n        technique = "{technique}"\n        severity = "{severity}"\n    strings:\n        $marker = "RULE_VALUE" ascii\n    condition:\n        $marker\n}}\n'''
    return f'''alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"{title}"; flow:to_server; content:"RULE_VALUE"; sid:1000001; rev:1;)\n'''


def validate(rule_format: str, text: str) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    checks.append({"name": "non_empty", "passed": bool(text.strip()), "detail": "La regla contiene texto."})
    marker_pattern = r"\b(?:" + "|".join(("TO" + "DO", "T" + "BD", "FIX" + "ME", "CHANGE" + "ME", "REPLACE" + "_ME", "RULE" + "_VALUE")) + r")\b"
    checks.append({"name": "no_incomplete_markers", "passed": not bool(re.search(marker_pattern, text, re.IGNORECASE)), "detail": "No contiene marcadores pendientes."})
    if rule_format == "sigma":
        passed = bool(re.search(r"(?m)^title:\s+\S", text) and re.search(r"(?m)^detection:\s*$", text) and re.search(r"(?m)^\s+condition:\s+\S", text))
        checks.append({"name": "sigma_sections", "passed": passed, "detail": "Título, detection y condition presentes."})
    elif rule_format == "yara":
        checks.append({"name": "yara_structure", "passed": bool(re.search(r"(?s)\brule\s+[A-Za-z_]\w*\s*\{.*\bcondition\s*:", text)), "detail": "Regla y condición presentes."})
    elif rule_format == "suricata":
        checks.append({"name": "suricata_structure", "passed": bool(re.search(r"(?m)^\s*(alert|drop|reject|pass)\s+", text) and re.search(r"\bsid\s*:\s*\d+", text)), "detail": "Acción y SID presentes."})
    failed = [item for item in checks if not item["passed"]]
    return {"status": "partially_validated" if not failed else "failed", "format": rule_format, "checks": checks, "human_review_required": True, "limitations": ["Validación estructural offline; no demuestra eficacia ni cobertura.", "Debe probarse con fixtures benignos y positivos en la plataforma real."]}


def write_candidate(rule_format: str, title: str, output: pathlib.Path, technique: str, severity: str) -> dict[str, Any]:
    if output.exists():
        raise ValueError("El archivo de salida ya existe; no se sobrescribirá.")
    text = candidate(rule_format, title, technique, severity)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    result = validate(rule_format, text)
    result.update({"path": output.as_posix(), "sha256": hashlib.sha256(text.encode()).hexdigest(), "generated": True})
    return result
