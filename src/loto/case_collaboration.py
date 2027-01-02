"""Colaboración local: comentarios, decisiones y revisiones por dos personas."""
from __future__ import annotations

import hashlib
import json
import pathlib
from datetime import datetime, timezone
from typing import Any, cast

VALID_REVIEW_DECISIONS = {"approved", "rejected", "changes_requested"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load(path: pathlib.Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schema_version": "1.0", "comments": [], "decisions": [], "reviews": []}
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("El registro de colaboración debe ser un objeto JSON.")
    return value


def _save(path: pathlib.Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def add_comment(path: pathlib.Path, *, author: str, text: str, entity_ref: str | None = None) -> dict[str, Any]:
    if not author.strip() or not text.strip():
        raise ValueError("author y text son obligatorios.")
    payload = _load(path)
    comment = {
        "id": hashlib.sha256(f"{author}:{text}:{_utc_now()}".encode()).hexdigest()[:16],
        "author": author.strip(),
        "text": text.strip(),
        "entity_ref": entity_ref,
        "created_at": _utc_now(),
    }
    payload["comments"].append(comment)
    _save(path, payload)
    return comment


def record_decision(path: pathlib.Path, *, author: str, decision: str, rationale: str, entity_refs: list[str] | None = None) -> dict[str, Any]:
    if not author.strip() or not decision.strip() or not rationale.strip():
        raise ValueError("author, decision y rationale son obligatorios.")
    payload = _load(path)
    record = {
        "id": hashlib.sha256(f"{author}:{decision}:{rationale}:{_utc_now()}".encode()).hexdigest()[:16],
        "author": author.strip(),
        "decision": decision.strip(),
        "rationale": rationale.strip(),
        "entity_refs": sorted(set(entity_refs or [])),
        "recorded_at": _utc_now(),
    }
    payload["decisions"].append(record)
    _save(path, payload)
    return record


def request_two_person_review(path: pathlib.Path, *, primary_reviewer: str, required_secondary_reviewer: str) -> dict[str, Any]:
    if not primary_reviewer.strip() or not required_secondary_reviewer.strip():
        raise ValueError("Los revisores son obligatorios.")
    if primary_reviewer.strip().casefold() == required_secondary_reviewer.strip().casefold():
        raise ValueError("La revisión por dos personas requiere dos identidades distintas.")
    payload = _load(path)
    review = {
        "id": hashlib.sha256(f"{primary_reviewer}:{required_secondary_reviewer}:{_utc_now()}".encode()).hexdigest()[:16],
        "primary_reviewer": primary_reviewer.strip(),
        "required_secondary_reviewer": required_secondary_reviewer.strip(),
        "decisions": [],
        "status": "pending",
        "created_at": _utc_now(),
    }
    payload["reviews"].append(review)
    _save(path, payload)
    return cast(dict[str, Any], review)


def submit_review(path: pathlib.Path, *, review_id: str, reviewer: str, decision: str, rationale: str) -> dict[str, Any]:
    if decision not in VALID_REVIEW_DECISIONS:
        raise ValueError(f"Decisión de revisión no admitida: {decision}")
    payload = _load(path)
    review = next((item for item in payload["reviews"] if item["id"] == review_id), None)
    if review is None:
        raise KeyError("review_id no existe.")
    allowed = {review["primary_reviewer"], review["required_secondary_reviewer"]}
    if reviewer not in allowed:
        raise ValueError("El revisor no pertenece al conjunto autorizado.")
    if any(item["reviewer"] == reviewer for item in review["decisions"]):
        raise ValueError("El revisor ya emitió una decisión.")
    review["decisions"].append({
        "reviewer": reviewer,
        "decision": decision,
        "rationale": rationale.strip(),
        "recorded_at": _utc_now(),
    })
    approvals = {item["reviewer"] for item in review["decisions"] if item["decision"] == "approved"}
    rejections = [item for item in review["decisions"] if item["decision"] in {"rejected", "changes_requested"}]
    if rejections:
        review["status"] = "rejected" if rejections[0]["decision"] == "rejected" else "changes_requested"
    elif allowed.issubset(approvals):
        review["status"] = "approved"
    else:
        review["status"] = "pending"
    _save(path, payload)
    return cast(dict[str, Any], review)


def verify_review_status(path: pathlib.Path) -> dict[str, Any]:
    payload = _load(path)
    pending = [review["id"] for review in payload["reviews"] if review["status"] != "approved"]
    return {
        "status": "verified" if not pending and payload["reviews"] else "pending",
        "reviews": len(payload["reviews"]),
        "approved": sum(review["status"] == "approved" for review in payload["reviews"]),
        "pending_or_rejected": len(pending),
    }


def sign_collaboration_package(
    package_path: pathlib.Path,
    private_key_path: pathlib.Path,
) -> dict[str, Any]:
    """Firma localmente el paquete de comentarios, decisiones y revisiones."""
    if not package_path.is_file():
        raise FileNotFoundError("El paquete de colaboración no existe.")
    if not private_key_path.is_file():
        raise FileNotFoundError("La clave privada no existe.")
    from .signing import sign_file_ed25519
    return sign_file_ed25519(package_path, private_key_path)
