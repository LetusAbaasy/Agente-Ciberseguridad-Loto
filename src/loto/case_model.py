"""Modelado estructurado de casos DFIR/SOC con evidencia y cadena de custodia."""
from __future__ import annotations

import hashlib
import json
import pathlib
from datetime import datetime, timezone
from typing import Any

VALID_ENTITY_TYPES = {"activity", "asset", "hypothesis", "evidence", "finding", "actor"}
VALID_CONFIDENCE = {"low", "medium", "high", "confirmed"}
VALID_STATUSES = {"draft", "under_review", "confirmed", "contradicted", "closed"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load(path: pathlib.Path) -> dict[str, Any]:
    if not path.is_file():
        return {
            "schema_version": "1.0",
            "created_at": _utc_now(),
            "status": "draft",
            "entities": [],
            "relationships": [],
            "chain_of_custody": [],
            "comments": [],
            "decisions": [],
            "reviews": [],
        }
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("El modelo de caso debe ser un objeto JSON.")
    return value


def _save(path: pathlib.Path, model: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(model, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _entity_id(entity_type: str, label: str) -> str:
    digest = hashlib.sha256(f"{entity_type}:{label}".encode("utf-8")).hexdigest()[:16]
    return f"{entity_type}-{digest}"


def init_case_model(path: pathlib.Path, case_id: str) -> dict[str, Any]:
    model = _load(path)
    model.setdefault("case_id", case_id)
    model.setdefault("status", "draft")
    _save(path, model)
    return model


def add_case_entity(
    path: pathlib.Path,
    *,
    entity_type: str,
    label: str,
    confidence: str = "medium",
    evidence_refs: list[str] | None = None,
    contradiction: str | None = None,
) -> dict[str, Any]:
    if entity_type not in VALID_ENTITY_TYPES:
        raise ValueError(f"Tipo de entidad no admitido: {entity_type}")
    if confidence not in VALID_CONFIDENCE:
        raise ValueError(f"Nivel de confianza no admitido: {confidence}")
    if not label.strip():
        raise ValueError("La etiqueta de entidad no puede estar vacía.")
    model = _load(path)
    entity_id = _entity_id(entity_type, label)
    existing = next((item for item in model["entities"] if item.get("id") == entity_id), None)
    if existing is not None:
        raise ValueError("La entidad ya existe.")
    entity = {
        "id": entity_id,
        "type": entity_type,
        "label": label.strip(),
        "confidence": confidence,
        "evidence_refs": sorted(set(evidence_refs or [])),
        "contradiction": contradiction,
        "created_at": _utc_now(),
    }
    model["entities"].append(entity)
    _save(path, model)
    return entity


def add_case_relationship(
    path: pathlib.Path,
    *,
    source: str,
    target: str,
    relation: str,
    evidence_refs: list[str] | None = None,
) -> dict[str, Any]:
    if not relation.strip():
        raise ValueError("La relación no puede estar vacía.")
    model = _load(path)
    ids = {entity["id"] for entity in model["entities"]}
    if source not in ids or target not in ids:
        raise ValueError("source y target deben existir en el modelo de caso.")
    relationship = {
        "source": source,
        "target": target,
        "relation": relation.strip(),
        "evidence_refs": sorted(set(evidence_refs or [])),
        "created_at": _utc_now(),
    }
    model["relationships"].append(relationship)
    _save(path, model)
    return relationship


def add_evidence_record(
    path: pathlib.Path,
    *,
    evidence_id: str,
    sha256: str,
    collector: str,
    acquired_at: str,
    location: str,
) -> dict[str, Any]:
    if len(sha256.lower()) != 64:
        raise ValueError("sha256 debe contener 64 caracteres.")
    model = _load(path)
    record = {
        "evidence_id": evidence_id,
        "sha256": sha256.lower(),
        "collector": collector,
        "acquired_at": acquired_at,
        "location": location,
        "recorded_at": _utc_now(),
    }
    model["chain_of_custody"].append(record)
    _save(path, model)
    return record


def set_case_status(path: pathlib.Path, status: str) -> dict[str, Any]:
    if status not in VALID_STATUSES:
        raise ValueError(f"Estado no admitido: {status}")
    model = _load(path)
    model["status"] = status
    model["status_changed_at"] = _utc_now()
    _save(path, model)
    return model


def verify_case_model(path: pathlib.Path) -> dict[str, Any]:
    model = _load(path)
    errors: list[str] = []
    ids = {entity["id"] for entity in model.get("entities", []) if isinstance(entity, dict)}
    for relationship in model.get("relationships", []):
        if relationship.get("source") not in ids or relationship.get("target") not in ids:
            errors.append("relationship_unknown_endpoint")
    for record in model.get("chain_of_custody", []):
        if len(str(record.get("sha256") or "")) != 64:
            errors.append("invalid_evidence_sha256")
    return {
        "status": "verified" if not errors else "failed",
        "entities": len(model.get("entities", [])),
        "relationships": len(model.get("relationships", [])),
        "custody_records": len(model.get("chain_of_custody", [])),
        "errors": sorted(set(errors)),
    }
