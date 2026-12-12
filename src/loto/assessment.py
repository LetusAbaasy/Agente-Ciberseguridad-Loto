"""Modelos y operaciones locales mínimas para assessments."""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import pathlib
import sys
import xml.etree.ElementTree as ET
from typing import Any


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
        raw = payload.get("findings") or payload.get("results") or payload.get("runs", [{}])[0].get("results", []) if isinstance(payload.get("runs", [{}]), list) else []
        if not isinstance(raw, list):
            raw = []
        for row in raw:
            if isinstance(row, dict):
                message = row.get("message") if isinstance(row.get("message"), dict) else {}
                title = message.get("text") or row.get("title") or row.get("ruleId") or "Resultado importado"
                findings.append(_finding(len(findings) + 1, str(title), str(row.get("level") or row.get("severity") or "not_determined").lower(), source_record=row))
        if not findings and payload.get("schema_version"):
            findings = payload.get("findings", [])
    return {"schema_version": "1.1", "assessment_id": f"LOTO-{digest[:12]}", "title": f"Resultados locales ({kind})", "classification": "Confidencial", "profile": profile, "objective": "Normalizar una entrada local sin ejecutar herramientas ni consultas externas.", "scope": {"environment": "advisory", "authorization_required": True}, "policy": {"external_queries": "approval-required" if profile != "lab" else "blocked", "active_scans": "approval-required" if profile == "production" else "blocked", "mutations": "approval-required" if profile == "production" else "blocked", "deletions": "approval-required" if profile == "production" else "blocked"}, "sources": [{"source_id": "SRC-LOCAL-INPUT", "source_type": "local", "sha256": digest}], "findings": findings, "limitations": ["La entrada se leyó localmente; no se ejecutaron escaneos ni consultas externas."], "human_review": {"required": True, "pending_decisions": ["Confirmar el perfil activo y su política.", "Confirmar alcance, hallazgos, propietario y riesgo residual."]}}


def _legacy_modules() -> tuple[Any, Any] | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        parser_path = parent / "scripts" / "loto_import_parsers.py"
        import_path = parent / "scripts" / "loto_assessment_import.py"
        if parser_path.is_file() and import_path.is_file():
            parser_spec = importlib.util.spec_from_file_location("loto_legacy_parsers", parser_path)
            import_spec = importlib.util.spec_from_file_location("loto_legacy_import", import_path)
            if parser_spec and import_spec and parser_spec.loader and import_spec.loader:
                parser = importlib.util.module_from_spec(parser_spec)
                importer = importlib.util.module_from_spec(import_spec)
                sys.modules[parser_spec.name] = parser
                sys.modules[import_spec.name] = importer
                parser_spec.loader.exec_module(parser)
                import_spec.loader.exec_module(importer)
                return parser, importer
    return None


def normalize_input(path: pathlib.Path, input_format: str = "auto", max_records: int = 50000, profile: str = "fast-triage") -> tuple[str, dict[str, Any], str]:
    legacy = _legacy_modules()
    legacy_importer = legacy[1] if legacy else None
    if legacy:
        parser, importer = legacy
        supported = getattr(parser, "FORMATS", ())
        if input_format != "auto" and input_format not in supported:
            legacy = None
        else:
            detected, records, digest = parser.parse_input(path, input_format, max_records)
            if isinstance(records, dict):
                document = records
            else:
                document = importer.build_assessment(records, detected, digest, "Confidencial", "advisory")
            for finding in document.get("findings", []):
                technical = finding.get("reporting", {}).get("technical_analysis", {})
                if not technical.get("description"):
                    technical["description"] = str(finding.get("title") or "Resultado importado")
            document["profile"] = profile
            document.setdefault("policy", {"external_queries": "approval-required" if profile != "lab" else "blocked", "active_scans": "approval-required" if profile == "production" else "blocked", "mutations": "approval-required" if profile == "production" else "blocked", "deletions": "approval-required" if profile == "production" else "blocked"})
            return detected, document, digest
    if legacy_importer:
        importer = legacy_importer
        kind, payload, digest = read_input(path)
        rows = payload if isinstance(payload, list) else payload.get("findings", []) if isinstance(payload, dict) else []
        records = []
        for row in rows:
            row = row if isinstance(row, dict) else {"title": str(row)}
            records.append({"title": str(row.get("title") or row.get("name") or row.get("message") or "Resultado importado"), "severity": str(row.get("severity") or "not_determined").lower(), "asset": str(row.get("asset") or "local-input"), "description": str(row.get("description") or row.get("title") or "Resultado importado localmente"), "recommendation": str(row.get("recommendation") or "Validar el resultado y su contexto."), "source_record": "", "cve_ids": [], "cwe_ids": [], "cvss_score": None, "cvss_version": None, "cvss_vector": None, "cvss_calculated": False, "cvss_error": "No se proporcionó un vector CVSS completo.", "epss_score": None, "epss_percentile": None, "epss_date": None, "kev_status": "", "kev_date_added": None, "kev_due_date": None, "kev_ransomware": None, "kev_checked_at": None, "observed_at": None})
        document = importer.build_assessment(records, kind, digest, "Confidencial", "advisory")
        document["profile"] = profile
        document["policy"] = {"external_queries": "approval-required" if profile != "lab" else "blocked", "active_scans": "approval-required" if profile == "production" else "blocked", "mutations": "approval-required" if profile == "production" else "blocked", "deletions": "approval-required" if profile == "production" else "blocked"}
        return kind, document, digest
    kind, payload, digest = read_input(path)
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
        raise ValueError("El assessment debe ser un objeto JSON con findings[].")
    return value
