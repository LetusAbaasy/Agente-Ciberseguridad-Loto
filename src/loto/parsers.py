"""Parsers locales seguros en Python puro para formatos de ciberseguridad."""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any

from . import import_parsers

MAX_INPUT_BYTES = import_parsers.MAX_INPUT_BYTES
MAX_RECORDS = import_parsers.DEFAULT_MAX_RECORDS
SUPPORTED_FORMATS = set(import_parsers.FORMATS) | {"gitleaks", "checkov"}

_XML_EXTENSIONS = {".xml", ".nessus", ".xccdf", ".arf"}
_SECRET_KEY = re.compile(
    r"password|passwd|token|secret|api[_-]?key|authorization|cookie|private[_-]?key|access[_-]?key|client[_-]?secret",
    re.IGNORECASE,
)
_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[PRIVATE_KEY_REDACTED]",
    ),
    (
        "bearer",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE),
        "Bearer [TOKEN_REDACTED]",
    ),
    (
        "basic_auth",
        re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{12,}\b", re.IGNORECASE),
        "Basic [CREDENTIAL_REDACTED]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[JWT_REDACTED]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
        "[AWS_KEY_REDACTED]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "[GITHUB_TOKEN_REDACTED]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[SLACK_TOKEN_REDACTED]",
    ),
    (
        "email",
        re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
        "[EMAIL_REDACTED]",
    ),
)
_XML_ROOT_FORMATS = {
    "nmaprun": "nmap",
    "NessusClientData_v2": "nessus",
    "issues": "burp",
    "report": "openvas",
    "TestResult": "openscap",
    "arf": "openscap",
    "asset-report-collection": "openscap",
    "Benchmark": "openscap",
    "QUALYS-OPTION-CALL-OUTPUT": "qualys",
    "ASSET_DATA_OUTPUT": "qualys",
    "WAS_SCAN_REPORT": "qualys",
    "WAS_FINDING_REPORT": "qualys",
    "VULN_DATA": "qualys",
}


def _redact_node(value: Any, counts: dict[str, int]) -> Any:
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for key, item in value.items():
            if _SECRET_KEY.search(str(key)):
                counts["secret_key"] = counts.get("secret_key", 0) + 1
                result[key] = "[REDACTED]"
            else:
                result[key] = _redact_node(item, counts)
        return result
    if isinstance(value, list):
        return [_redact_node(item, counts) for item in value]
    if isinstance(value, str):
        clean = value
        for category, pattern, replacement in _VALUE_PATTERNS:
            clean, replaced = pattern.subn(replacement, clean)
            if replaced:
                counts[category] = counts.get(category, 0) + replaced
        return clean
    return value


def redact_with_summary(value: Any) -> tuple[Any, dict[str, Any]]:
    """Redacta claves sensibles y secretos embebidos en texto libre con conteo por categoría."""
    counts: dict[str, int] = {}
    redacted = _redact_node(value, counts)
    total = sum(counts.values())
    return redacted, {"total": total, "by_category": counts}


def redact(value: Any) -> Any:
    """Redacta claves sensibles y secretos embebidos en texto libre."""
    return redact_with_summary(value)[0]


def _detect_xml_format(text: str) -> str:
    """Detecta el formato XML leyendo de forma segura (sin XXE ni entidades externas) la etiqueta raíz."""
    try:
        root = import_parsers._safe_xml(text, True)
    except import_parsers.ImportParserError as exc:
        raise ValueError(str(exc)) from exc
    root_name = import_parsers._ln(root)
    if root_name in _XML_ROOT_FORMATS:
        return _XML_ROOT_FORMATS[root_name]
    if "qualys" in root_name.lower():
        return "qualys"
    if "tenable" in root_name.lower():
        return "tenable"
    if any(import_parsers._ln(element) == "report" for element in root.iter()):
        return "openvas"
    if any("rule-result" in import_parsers._ln(element).lower() for element in root.iter()):
        return "openscap"
    if any("qualys" in import_parsers._ln(element).lower() for element in root.iter()):
        return "qualys"
    if any("tenable" in import_parsers._ln(element).lower() for element in root.iter()):
        return "tenable"
    raise ValueError(
        f"XML no reconocido (etiqueta raíz: {root_name or 'desconocida'}): "
        "se esperaba Nmap, Nessus, Burp, OpenVAS/GVM, OpenSCAP, Qualys o Tenable."
    )


def detect(path: pathlib.Path, value: Any = None) -> str:
    """Detecta el formato de entrada inspeccionando la etiqueta raíz en XML o la estructura JSON."""
    name = path.name.lower()
    suffix = path.suffix.lower()
    if suffix in _XML_EXTENSIONS:
        xml_text = value if isinstance(value, str) else None
        if xml_text is None and path.is_file():
            if path.stat().st_size > MAX_INPUT_BYTES:
                raise ValueError("La entrada excede el límite de 64 MiB.")
            xml_text = path.read_text(encoding="utf-8-sig")
        if xml_text is None:
            raise ValueError("Se requiere contenido XML para detectar el formato por etiqueta raíz.")
        return _detect_xml_format(xml_text)
    if suffix == ".csv":
        return "csv"
    if suffix == ".eml":
        return "email"
    if suffix in {".pcap", ".pcapng", ".cap"}:
        return "pcap"
    if suffix == ".pdf":
        return "pdf"
    if suffix == ".docx":
        return "docx"
    if suffix in {".e01", ".l01", ".raw", ".dd", ".img"}:
        return "forensic_image"
    if suffix in {".mem", ".dmp", ".vmem"}:
        return "memory_dump"
    if suffix in {".ad1", ".ufdr", ".aff", ".ex01"}:
        return "proprietary"
    if isinstance(value, dict):
        if "schema_version" in value:
            return "assessment"
        if "runs" in value:
            return "sarif"
        if "site" in value:
            return "zap"
        if "results" in value and isinstance(value.get("results"), dict) and (
            "failed_checks" in value["results"] or "passed_checks" in value["results"]
        ):
            return "checkov"
        if "failed_checks" in value:
            return "checkov"
        if "meta" in value and "data" in value:
            return "bloodhound"
        if ("ArtifactName" in value or "ArtifactType" in value) and "Results" in value:
            return "trivy"
        if value.get("type") == "bundle" or "objects" in value:
            return "stix"
    if isinstance(value, list) and value and isinstance(value[0], dict):
        first = value[0]
        if any(k in first for k in ("RuleID", "rule_id")) and any(k in first for k in ("File", "file", "Secret", "Match")):
            return "gitleaks"
        if "check_id" in first and "check_result" in first:
            return "checkov"
    if "gitleaks" in name:
        return "gitleaks"
    if "checkov" in name:
        return "checkov"
    if "trivy" in name:
        return "trivy"
    if suffix == ".jsonl":
        return "nuclei"
    return "json"


def _normalize_gitleaks(value: Any, max_records: int) -> list[dict[str, Any]]:
    raw_items: Any
    if isinstance(value, list):
        raw_items = value
    elif isinstance(value, dict):
        raw_items = value.get("findings") or value.get("results") or []
    else:
        raise ValueError("Gitleaks debe ser una lista JSON o un objeto con findings/results.")
    if not isinstance(raw_items, list):
        raise ValueError("Gitleaks: la lista de hallazgos no es válida.")
    if len(raw_items) > max_records:
        raise ValueError("La entrada excede el límite de registros.")
    records: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or item.get("rule_id") or "secret-detected")
        file_path = str(item.get("File") or item.get("file") or "desconocido")
        line = item.get("StartLine") or item.get("line")
        commit = str(item.get("Commit") or item.get("commit") or "")
        desc = str(item.get("Description") or item.get("description") or f"Secreto detectado por regla {rule_id}")
        location = f"{file_path}:{line}" if line is not None else file_path
        records.append({
            "title": f"Gitleaks ({rule_id}): {location}",
            "asset": file_path,
            "severity": "high",
            "description": f"{desc}. Ubicación: {location}." + (f" Commit: {commit}." if commit else ""),
            "recommendation": "Rotar el secreto expuesto, revocar credenciales afectadas y revisar historial.",
            "source_record": f"gitleaks:{rule_id}:{location}",
            "record_type": "secret-exposure",
        })
    return records


def _normalize_checkov(value: Any, max_records: int) -> list[dict[str, Any]]:
    failed: list[Any] = []
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, dict):
                results = entry.get("results")
                if isinstance(results, dict) and isinstance(results.get("failed_checks"), list):
                    failed.extend(results["failed_checks"])
                elif isinstance(entry.get("failed_checks"), list):
                    failed.extend(entry["failed_checks"])
                elif "check_id" in entry:
                    failed.append(entry)
    elif isinstance(value, dict):
        results = value.get("results")
        if isinstance(results, dict) and isinstance(results.get("failed_checks"), list):
            failed.extend(results["failed_checks"])
        elif isinstance(value.get("failed_checks"), list):
            failed.extend(value["failed_checks"])
    else:
        raise ValueError("Checkov debe ser un objeto o lista JSON válida.")
    if len(failed) > max_records:
        raise ValueError("La entrada excede el límite de registros.")
    records: list[dict[str, Any]] = []
    for item in failed:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "checkov-check")
        check_name = str(item.get("check_name") or check_id)
        resource = str(item.get("resource") or item.get("file_path") or "recurso-iac")
        file_path = str(item.get("file_path") or "")
        severity = str(item.get("severity") or "medium").lower()
        guideline = str(item.get("guideline") or "Corregir la configuración insegura según la guía del check.")
        records.append({
            "title": f"Checkov ({check_id}): {check_name}",
            "asset": resource,
            "severity": severity,
            "description": f"Control IaC fallido en {resource}" + (f" ({file_path})." if file_path else "."),
            "recommendation": guideline,
            "source_record": f"checkov:{check_id}:{resource}",
            "record_type": "iac-misconfiguration",
        })
    return records


def load_records_with_summary(
    path: pathlib.Path,
    input_format: str = "auto",
    max_records: int = MAX_RECORDS,
) -> tuple[str, Any, dict[str, Any]]:
    """Carga y normaliza un archivo local en Python nativo, devolviendo también el resumen de redacción."""
    requested = (input_format or "auto").lower()
    if requested not in SUPPORTED_FORMATS:
        raise ValueError(f"Formato no soportado: {input_format}")
    if not 1 <= max_records <= MAX_RECORDS:
        raise ValueError("max_records debe estar entre 1 y 50000.")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError("La entrada excede el límite de 64 MiB.")

    if requested in {"gitleaks", "checkov"}:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        records = (
            _normalize_gitleaks(raw, max_records)
            if requested == "gitleaks"
            else _normalize_checkov(raw, max_records)
        )
        redacted, summary = redact_with_summary(records)
        return requested, redacted, summary

    if requested == "auto" and path.suffix.lower() in {".json", ".jsonl"}:
        name = path.name.lower()
        if "gitleaks" in name or "checkov" in name:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            detected_custom = detect(path, raw)
            if detected_custom in {"gitleaks", "checkov"}:
                records = (
                    _normalize_gitleaks(raw, max_records)
                    if detected_custom == "gitleaks"
                    else _normalize_checkov(raw, max_records)
                )
                redacted, summary = redact_with_summary(records)
                return detected_custom, redacted, summary

    try:
        detected, records, _digest = import_parsers.parse_input(path, requested, max_records)
    except import_parsers.ImportParserError as exc:
        raise ValueError(str(exc)) from exc

    redacted, summary = redact_with_summary(records)
    return detected, redacted, summary


def load_records(path: pathlib.Path, input_format: str = "auto", max_records: int = MAX_RECORDS) -> tuple[str, Any]:
    """Carga y normaliza un archivo local en Python nativo aplicando redacción de secretos."""
    detected, redacted, _summary = load_records_with_summary(path, input_format, max_records)
    return detected, redacted
