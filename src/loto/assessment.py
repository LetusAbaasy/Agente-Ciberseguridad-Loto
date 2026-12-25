"""Modelos y operaciones locales mínimas para assessments."""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import pathlib
import xml.etree.ElementTree as ET
from typing import Any

from .adapters import LegacyScriptAdapter


def read_input(path: pathlib.Path) -> tuple[str, Any, str]:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    suffix = path.suffix.lower()
    if suffix == ".xml":
        return "nmap", ET.fromstring(data), digest
    if suffix == ".csv":
        rows = list(csv.DictReader(data.decode("utf-8-sig").splitlines()))
        return "csv", rows, digest
    return "json", json.loads(data.decode("utf-8-sig")), digest


def _finding(index: int, title: str, severity: str = "not_determined", **extra: Any) -> dict[str, Any]:
    return {
        "finding_id": f"AUTO-{index:04d}",
        "title": title or "Resultado importado",
        "status": "unverified",
        "severity": severity,
        "confidence": "low",
        "facts": ["Resultado importado localmente; requiere revisión humana."],
        "inferences": [],
        "recommendations": ["Validar el hallazgo y su contexto antes de actuar."],
        "source_refs": ["SRC-LOCAL-INPUT"],
        **extra,
    }


def normalize(kind: str, payload: Any, digest: str, profile: str = "fast-triage") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    if kind == "nmap":
        for host in payload.findall(".//host"):
            address = host.find(".//address")
            host_value = address.attrib.get("addr", "unknown") if address is not None else "unknown"
            for port in host.findall(".//port"):
                state = port.find("state")
                if state is None or state.attrib.get("state") != "open":
                    continue
                service = port.find("service")
                name = service.attrib.get("name", "unknown") if service is not None else "unknown"
                number = port.attrib.get("portid", "unknown")
                findings.append(_finding(len(findings) + 1, f"Servicio abierto {host_value}:{number} ({name})", "not_determined", asset=host_value, port=number))
    elif isinstance(payload, list):
        for row in payload:
            if isinstance(row, dict):
                findings.append(_finding(len(findings) + 1, str(row.get("title") or row.get("name") or row.get("message") or "Resultado importado"), str(row.get("severity") or "not_determined").lower(), source_record=row))
    elif isinstance(payload, dict):
        runs = payload.get("runs")
        run_results = runs[0].get("results", []) if isinstance(runs, list) and runs and isinstance(runs[0], dict) else []
        raw: Any = payload.get("findings") or payload.get("results") or run_results
        if not isinstance(raw, list):
            raw = []
        for row in raw:
            if isinstance(row, dict):
                message_value = row.get("message")
                message: dict[str, Any] = message_value if isinstance(message_value, dict) else {}
                title = message.get("text") or row.get("title") or row.get("ruleId") or "Resultado importado"
                findings.append(_finding(len(findings) + 1, str(title), str(row.get("level") or row.get("severity") or "not_determined").lower(), source_record=row))
        if not findings and payload.get("schema_version"):
            findings = payload.get("findings", [])
    return {"schema_version": "1.1", "assessment_id": f"LOTO-{digest[:12]}", "title": f"Resultados locales ({kind})", "classification": "Confidencial", "profile": profile, "objective": "Normalizar una entrada local sin ejecutar herramientas ni consultas externas.", "scope": {"environment": "advisory", "authorization_required": True}, "policy": _profile_policy(profile), "sources": [{"source_id": "SRC-LOCAL-INPUT", "source_type": "local", "sha256": digest}], "findings": findings, "limitations": ["La entrada se leyó localmente; no se ejecutaron escaneos ni consultas externas."], "human_review": {"required": True, "pending_decisions": ["Confirmar el perfil activo y su política.", "Confirmar alcance, hallazgos, propietario y riesgo residual."]}}


def _profile_policy(profile: str) -> dict[str, str]:
    return {
        "external_queries": "allowed-within-authorized-lab" if profile == "lab" else "approval-required",
        "active_scans": "allowed-within-authorized-lab" if profile == "lab" else ("approval-required" if profile == "production" else "blocked"),
        "mutations": "allowed-within-authorized-lab" if profile == "lab" else ("approval-required" if profile == "production" else "blocked"),
        "deletions": "allowed-within-authorized-lab" if profile == "lab" else ("approval-required" if profile == "production" else "blocked"),
    }


def normalize_input(path: pathlib.Path, input_format: str = "auto", max_records: int = 50000, profile: str = "fast-triage") -> tuple[str, dict[str, Any], str]:
    adapter = LegacyScriptAdapter.discover()
    if adapter and (input_format == "auto" or input_format in adapter.supported_formats):
        detected, records, digest = adapter.parse_input(path, input_format, max_records)
        document = records if isinstance(records, dict) else adapter.build_assessment(records, detected, digest)
        for finding in document.get("findings", []):
            technical = finding.get("reporting", {}).get("technical_analysis", {})
            if not technical.get("description"):
                technical["description"] = str(finding.get("title") or "Resultado importado")
        document["profile"] = profile
        document.setdefault("policy", _profile_policy(profile))
        return detected, document, digest
    kind, payload, digest = read_input(path)
    if adapter:
        rows = payload if isinstance(payload, list) else payload.get("findings", []) if isinstance(payload, dict) else []
        if rows:
            document = adapter.build_assessment(adapter.records_from_findings(rows), kind, digest)
            document["profile"] = profile
            document["policy"] = _profile_policy(profile)
            return kind, document, digest
    return kind, normalize(kind, payload, digest, profile), digest


def schema_errors(document: dict[str, Any]) -> list[str]:
    root = pathlib.Path(__file__).resolve().parents[2]
    schema_path = root / ".github" / "skills" / "defensive-validation" / "schemas" / "assessment.schema.json"
    validator_path = root / "scripts" / "loto_assessment_schema.py"
    if not schema_path.is_file() or not validator_path.is_file():
        required = ("schema_version", "assessment_id", "title", "classification", "created_at", "objective", "scope", "asset_context", "sources", "findings", "detections", "control_validations", "limitations", "residual_risk", "human_review")
        errors = [f"schema_required:$:{name}" for name in required if name not in document]
        if document.get("schema_version") != "1.1":
            errors.append("schema_const:$.schema_version")
        return errors or ["schema_validator_unavailable"]
    spec = importlib.util.spec_from_file_location("loto_schema_validator", validator_path)
    if not spec or not spec.loader:
        return ["schema_validator_unavailable"]
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    schema = json.loads(schema_path.read_text(encoding="utf-8-sig"))
    return module.validate(document, schema)


def load_assessment(path: pathlib.Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict) or not isinstance(value.get("findings"), list):
        raise TypeError("El assessment debe ser un objeto JSON con findings[].")
    return value
