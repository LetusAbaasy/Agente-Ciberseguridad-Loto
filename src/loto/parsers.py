"""Parsers locales seguros para formatos comunes del Release 2."""
from __future__ import annotations

import csv
import json
import pathlib
import re
from typing import Any

SUPPORTED_FORMATS = {"auto", "json", "sarif", "csv", "nmap", "nuclei", "burp", "zap", "wazuh", "bloodhound", "gitleaks", "checkov", "trivy", "ioc", "email"}
_SECRET_KEY = re.compile(r"password|passwd|token|secret|api[_-]?key|authorization|cookie", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: "[REDACTED]" if _SECRET_KEY.search(str(key)) else redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return _EMAIL.sub("[EMAIL_REDACTED]", value)
    return value


def detect(path: pathlib.Path, value: Any) -> str:
    name = path.name.lower()
    if path.suffix.lower() == ".xml":
        return "nmap"
    if path.suffix.lower() == ".csv":
        return "csv"
    if isinstance(value, dict) and "runs" in value:
        return "sarif"
    if "gitleaks" in name:
        return "gitleaks"
    if "checkov" in name:
        return "checkov"
    if "trivy" in name:
        return "trivy"
    return "json"


def load_records(path: pathlib.Path, input_format: str = "auto", max_records: int = 50000) -> tuple[str, Any]:
    if input_format not in SUPPORTED_FORMATS:
        raise ValueError(f"Formato no soportado: {input_format}")
    if not 1 <= max_records <= 50000:
        raise ValueError("max_records debe estar entre 1 y 50000.")
    if path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("La entrada excede el límite de 64 MiB.")
    if path.suffix.lower() == ".xml":
        return "nmap", path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".csv":
        rows = list(csv.DictReader(path.read_text(encoding="utf-8-sig").splitlines()))
        if len(rows) > max_records:
            raise ValueError("La entrada excede el límite de registros.")
        return "csv", redact(rows)
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    kind = input_format if input_format != "auto" else detect(path, value)
    if kind == "sarif" and not isinstance(value, dict):
        raise ValueError("SARIF debe ser un objeto JSON.")
    records = value.get("runs", [{}])[0].get("results", []) if kind == "sarif" and isinstance(value.get("runs"), list) else value
    if isinstance(records, list) and len(records) > max_records:
        raise ValueError("La entrada excede el límite de registros.")
    return kind, redact(records)
