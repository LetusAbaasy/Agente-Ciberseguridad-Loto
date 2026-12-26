"""Gestión portable de traspasos (handoffs) con cifrado en reposo opcional.

Replica el contrato de ``scripts/Invoke-LotoHandoff.ps1`` (esquema 1.0, revisiones,
retención, purga confirmada y límites de tamaño) añadiendo cifrado autenticado
opcional ``LOTOENC1`` mediante ``loto.crypto_store``.
"""
from __future__ import annotations

import json
import pathlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .crypto_store import (
    DEFAULT_ITERATIONS,
    EncryptionError,
    atomic_write_bytes,
    encrypt_bytes,
    read_maybe_encrypted_file,
    resolve_passphrase,
)

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
RESERVED_WINDOWS = frozenset({"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)})
ALLOWED_CLASSIFICATIONS = ("Pública", "Interna", "Confidencial")
REQUIRED_FIELDS = (
    "classification",
    "objective",
    "origin",
    "destination",
    "facts",
    "inferences",
    "evidence_refs",
    "actions",
    "pending",
    "decisions",
    "limits",
)
STRING_FIELDS = ("objective", "origin", "destination")
LIST_FIELDS = ("facts", "inferences", "evidence_refs", "actions", "pending", "decisions", "limits")
MAX_ENVELOPE_CHARS = 8000
_AAD_PREFIX = b"loto-handoff-v1:"


def _validate_case_id(case_id: str) -> None:
    if not CASE_ID_RE.fullmatch(case_id) or case_id.lower() in RESERVED_WINDOWS:
        raise ValueError("Identificador de caso inválido o reservado.")


def _validate_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("El resumen debe ser un objeto JSON.")
    allowed = set(REQUIRED_FIELDS)
    for name in REQUIRED_FIELDS:
        if name not in payload:
            raise ValueError(f"Falta el campo de traspaso: {name}")
    for name in payload:
        if name not in allowed:
            raise ValueError(f"Campo de traspaso no admitido: {name}")
    if payload["classification"] not in ALLOWED_CLASSIFICATIONS:
        raise ValueError("Clasificación no admitida para el traspaso.")
    for name in STRING_FIELDS:
        val = payload[name]
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"El campo {name} debe ser texto no vacío.")
    for name in LIST_FIELDS:
        val = payload[name]
        if not isinstance(val, list):
            raise ValueError(f"El campo {name} debe ser una lista.")
        for item in val:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"Los elementos de {name} deben ser texto no vacío.")
    return payload


def _aad(case_id: str) -> bytes:
    return _AAD_PREFIX + case_id.encode("utf-8")


def _parse_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Las fechas del traspaso requieren zona horaria.")
    return dt


def _load_existing(
    path: pathlib.Path,
    case_id: str,
    passphrase: str | None,
) -> tuple[dict[str, Any] | None, bool]:
    if not path.is_file():
        return None, False
    raw, was_encrypted = read_maybe_encrypted_file(path, passphrase, aad=_aad(case_id))
    text = raw.decode("utf-8")
    if len(text) > MAX_ENVELOPE_CHARS:
        raise ValueError("El traspaso existente supera el límite de tamaño.")
    envelope = json.loads(text)
    if (
        not isinstance(envelope, dict)
        or envelope.get("schema_version") != "1.0"
        or envelope.get("case_id") != case_id
        or type(envelope.get("revision")) is not int
        or envelope["revision"] < 1
    ):
        raise ValueError("El traspaso existente es inválido o pertenece a otro caso.")
    retention = envelope.get("retention_days")
    if type(retention) is not int or not (1 <= retention <= 3650):
        raise ValueError("La retención del traspaso no es válida.")
    created = _parse_iso(str(envelope["created_at"]))
    activity = _parse_iso(str(envelope["last_activity_at"]))
    expires = _parse_iso(str(envelope["expires_at"]))
    if activity < created or expires != activity + timedelta(days=retention):
        raise ValueError("Las fechas del traspaso no son coherentes.")
    _validate_payload(envelope.get("payload"))
    return envelope, was_encrypted


def _save_envelope(
    path: pathlib.Path,
    case_id: str,
    envelope: dict[str, Any],
    passphrase: str | None,
    *,
    encrypt: bool,
    iterations: int,
) -> bool:
    text = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
    if len(text) > MAX_ENVELOPE_CHARS:
        raise ValueError("El traspaso completo supera el límite de 8000 caracteres.")
    raw = text.encode("utf-8")
    if encrypt:
        if not passphrase:
            raise EncryptionError("Se requiere frase de paso o LOTO_ENCRYPTION_KEY para cifrar el traspaso.")
        blob = encrypt_bytes(raw, passphrase, aad=_aad(case_id), iterations=iterations)
        atomic_write_bytes(path, blob)
        return True
    atomic_write_bytes(path, raw)
    return False


def write_handoff(
    path: pathlib.Path,
    case_id: str,
    payload: dict[str, Any],
    *,
    expected_revision: int = 0,
    retention_days: int = 30,
    passphrase: str | None = None,
    encrypt: bool = False,
    iterations: int = DEFAULT_ITERATIONS,
) -> dict[str, Any]:
    """Escribe o actualiza un traspaso con control de revisión y cifrado opcional."""
    _validate_case_id(case_id)
    if not (1 <= retention_days <= 3650):
        raise ValueError("retention_days debe estar entre 1 y 3650.")
    key = resolve_passphrase(passphrase)
    existing, was_encrypted = _load_existing(path, case_id, key)
    if existing is None and expected_revision != 0:
        raise ValueError("La revisión del traspaso cambió; no se sobrescribió.")
    if existing is not None and expected_revision != existing["revision"]:
        raise ValueError("La revisión del traspaso cambió; no se sobrescribió.")
    clean_payload = _validate_payload(payload)
    now = datetime.now(timezone.utc)
    revision = 1 if existing is None else existing["revision"] + 1
    created_at = now.isoformat() if existing is None else str(existing["created_at"])
    expires_at = (now + timedelta(days=retention_days)).isoformat()
    envelope = {
        "schema_version": "1.0",
        "case_id": case_id,
        "revision": revision,
        "created_at": created_at,
        "last_activity_at": now.isoformat(),
        "retention_days": retention_days,
        "expires_at": expires_at,
        "payload": clean_payload,
    }
    should_encrypt = encrypt or was_encrypted
    encrypted = _save_envelope(path, case_id, envelope, key, encrypt=should_encrypt, iterations=iterations)
    return {
        "status": "written",
        "case_id": case_id,
        "revision": revision,
        "expires_at": expires_at,
        "encrypted": encrypted,
        "path": str(path),
        "payload": clean_payload,
    }


def read_handoff(
    path: pathlib.Path,
    case_id: str,
    *,
    passphrase: str | None = None,
    iterations: int = DEFAULT_ITERATIONS,
) -> dict[str, Any]:
    """Lee un traspaso (plano o cifrado) e incrementa su revisión de actividad."""
    _validate_case_id(case_id)
    key = resolve_passphrase(passphrase)
    existing, was_encrypted = _load_existing(path, case_id, key)
    if existing is None:
        raise FileNotFoundError("No existe un traspaso para el caso.")
    now = datetime.now(timezone.utc)
    retention = int(existing["retention_days"])
    revision = int(existing["revision"]) + 1
    expires_at = (now + timedelta(days=retention)).isoformat()
    envelope = {
        "schema_version": "1.0",
        "case_id": case_id,
        "revision": revision,
        "created_at": str(existing["created_at"]),
        "last_activity_at": now.isoformat(),
        "retention_days": retention,
        "expires_at": expires_at,
        "payload": existing["payload"],
    }
    encrypted = _save_envelope(path, case_id, envelope, key, encrypt=was_encrypted, iterations=iterations)
    return {
        "status": "read",
        "case_id": case_id,
        "revision": revision,
        "expires_at": expires_at,
        "encrypted": encrypted,
        "path": str(path),
        "payload": existing["payload"],
    }


def inspect_handoff(
    path: pathlib.Path,
    case_id: str,
    *,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """Inspecciona el estado de vigencia y cifrado de un traspaso sin modificarlo."""
    _validate_case_id(case_id)
    key = resolve_passphrase(passphrase)
    existing, was_encrypted = _load_existing(path, case_id, key)
    if existing is None:
        raise FileNotFoundError("No existe un traspaso para el caso.")
    now = datetime.now(timezone.utc)
    expires = _parse_iso(str(existing["expires_at"]))
    return {
        "status": "pendiente_de_purga" if now >= expires else "vigente",
        "case_id": case_id,
        "revision": existing["revision"],
        "expires_at": existing["expires_at"],
        "encrypted": was_encrypted,
        "path": str(path),
    }


def purge_handoff(
    path: pathlib.Path,
    case_id: str,
    *,
    expected_revision: int,
    confirm_purge: bool = False,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """Elimina un traspaso caducado solo si coincide la revisión y hay confirmación explícita."""
    _validate_case_id(case_id)
    if not confirm_purge:
        raise ValueError("La purga requiere confirmación explícita.")
    key = resolve_passphrase(passphrase)
    existing, _ = _load_existing(path, case_id, key)
    if existing is None:
        raise FileNotFoundError("No existe un traspaso para el caso.")
    if expected_revision != int(existing["revision"]):
        raise ValueError("El traspaso cambió; no se eliminó.")
    now = datetime.now(timezone.utc)
    if now < _parse_iso(str(existing["expires_at"])):
        raise ValueError("El traspaso no ha caducado.")
    path.unlink()
    return {"status": "purged", "case_id": case_id, "revision": existing["revision"]}
