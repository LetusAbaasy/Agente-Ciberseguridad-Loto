"""Migraciones explícitas y auditables del contrato assessment."""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .adapters import LegacyScriptAdapter
from .assessment import schema_errors
from .validation import issues_as_dict, structure_errors

CURRENT_SCHEMA_VERSION = "1.1"
SUPPORTED_SOURCE_VERSIONS = ("1.0", "1.1")
_ID = re.compile(r"^[A-Za-z0-9._-]{3,128}$")


class MigrationError(ValueError):
    def __init__(self, code: str, path: str, message: str):
        super().__init__(message)
        self.issue = {"code": code, "path": path, "message": message}


@dataclass(frozen=True)
class MigrationResult:
    document: dict[str, Any]
    report: dict[str, Any]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _profile_policy(profile: str) -> dict[str, str]:
    return {
        "external_queries": "allowed-within-authorized-lab" if profile == "lab" else "approval-required",
        "active_scans": "allowed-within-authorized-lab" if profile == "lab" else ("approval-required" if profile == "production" else "blocked"),
        "mutations": "allowed-within-authorized-lab" if profile == "lab" else ("approval-required" if profile == "production" else "blocked"),
        "deletions": "allowed-within-authorized-lab" if profile == "lab" else ("approval-required" if profile == "production" else "blocked"),
    }


def migrate_document(document: dict[str, Any], source_sha256: str, profile: str = "fast-triage", adapter: LegacyScriptAdapter | None = None) -> MigrationResult:
    source_version = str(document.get("schema_version") or "")
    if source_version not in SUPPORTED_SOURCE_VERSIONS:
        raise MigrationError("unsupported_schema_version", "$.schema_version", f"Versión no soportada: {source_version or 'ausente'}. Se admiten 1.0 y 1.1.")
    if source_version == CURRENT_SCHEMA_VERSION:
        errors = schema_errors(document)
        if errors:
            raise MigrationError("invalid_source", "$", json.dumps(issues_as_dict(structure_errors(errors)), ensure_ascii=False))
        result = copy.deepcopy(document)
        return MigrationResult(result, {
            "status": "unchanged",
            "source_version": source_version,
            "target_version": CURRENT_SCHEMA_VERSION,
            "source_sha256": source_sha256,
            "preserved_fields": sorted(document),
            "transformed_fields": [],
            "omitted_fields": [],
            "human_review_required": True,
        })

    findings = document.get("findings")
    if not isinstance(findings, list):
        raise MigrationError("invalid_legacy_findings", "$.findings", "El assessment 1.0 debe contener findings[].")
    bridge = adapter or LegacyScriptAdapter.discover()
    if bridge is None:
        raise MigrationError("legacy_adapter_unavailable", "$", "No está disponible el adaptador local necesario para migrar assessment 1.0.")
    records = bridge.records_from_findings(findings)
    migrated = bridge.build_assessment(records, "assessment-1.0", source_sha256, str(document.get("classification") or "Confidencial"), "advisory")
    migrated["profile"] = profile
    migrated["policy"] = _profile_policy(profile)

    preserved: list[str] = ["classification", "findings"]
    transformed = ["schema_version", "findings"]
    for field in ("title", "objective", "created_at", "residual_risk"):
        value = document.get(field)
        if isinstance(value, str) and len(value.strip()) >= 3:
            migrated[field] = value
            preserved.append(field)
    assessment_id = document.get("assessment_id")
    if isinstance(assessment_id, str) and _ID.fullmatch(assessment_id):
        migrated["assessment_id"] = assessment_id
        preserved.append("assessment_id")
    old_limitations = document.get("limitations")
    if isinstance(old_limitations, list):
        migrated["limitations"] = [str(item) for item in old_limitations]
        preserved.append("limitations")
    migrated.setdefault("limitations", []).append("Migrado desde assessment 1.0; revisar el informe de migración para campos transformados u omitidos.")
    review = document.get("human_review")
    pending = review.get("pending_decisions", []) if isinstance(review, dict) else []
    migrated["human_review"]["pending_decisions"] = [str(item) for item in pending] + ["Revisar y aprobar la migración desde assessment 1.0."]
    if pending:
        preserved.append("human_review.pending_decisions")

    understood = {"schema_version", "assessment_id", "title", "classification", "created_at", "objective", "scope", "asset_context", "sources", "findings", "detections", "control_validations", "limitations", "residual_risk", "human_review", "profile", "policy"}
    omitted = sorted(key for key in document if key not in understood)
    for field in ("scope", "asset_context", "sources", "detections", "control_validations"):
        if field in document:
            omitted.append(field + " (reconstruido para evitar referencias inconsistentes)")
    errors = schema_errors(migrated)
    if errors:
        raise MigrationError("invalid_migration_output", "$", json.dumps(issues_as_dict(structure_errors(errors)), ensure_ascii=False))
    report = {
        "status": "migrated",
        "source_version": source_version,
        "target_version": CURRENT_SCHEMA_VERSION,
        "source_sha256": source_sha256,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "preserved_fields": sorted(set(preserved)),
        "transformed_fields": sorted(set(transformed)),
        "omitted_fields": sorted(set(omitted)),
        "finding_count_before": len(findings),
        "finding_count_after": len(migrated.get("findings", [])),
        "silent_loss": False,
        "human_review_required": True,
    }
    return MigrationResult(migrated, report)


def migrate_path(source: pathlib.Path, output: pathlib.Path, report_path: pathlib.Path, profile: str = "fast-triage") -> dict[str, Any]:
    if output.exists() or report_path.exists():
        raise MigrationError("output_exists", "$", "La salida o el informe ya existen; no se sobrescribirán.")
    data = source.read_bytes()
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MigrationError("invalid_json", "$", f"JSON inválido: {exc}") from exc
    if not isinstance(document, dict):
        raise MigrationError("invalid_document", "$", "El assessment debe ser un objeto JSON.")
    result = migrate_document(document, _sha256(data), profile)
    output.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result.document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report_path.write_text(json.dumps(result.report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {**result.report, "output": output.as_posix(), "report": report_path.as_posix()}
