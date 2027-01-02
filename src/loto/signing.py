"""Firma y verificación Ed25519 opcional (requiere el extra `agente-loto[crypto]`)."""
from __future__ import annotations

import base64
import hashlib
import importlib
import json
import pathlib
from collections.abc import Mapping
from typing import Any


def _load_ed25519() -> Any:
    try:
        serialization = importlib.import_module("cryptography.hazmat.primitives.serialization")
        ed25519 = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
    except ImportError as exc:
        raise RuntimeError(
            "La firma Ed25519 requiere el extra opcional: pip install \"agente-loto[crypto]\""
        ) from exc
    return ed25519, serialization


def generate_ed25519_keypair(
    private_path: pathlib.Path,
    public_path: pathlib.Path,
) -> dict[str, str]:
    """Genera un par de claves Ed25519 en formato PEM (sin cifrar; proteger ACL del archivo privado)."""
    ed25519, serialization = _load_ed25519()
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(priv_pem)
    public_path.write_bytes(pub_pem)
    return {
        "status": "generated",
        "algorithm": "Ed25519",
        "private_key": private_path.resolve().as_posix(),
        "public_key": public_path.resolve().as_posix(),
    }


def sign_file_ed25519(
    file_path: pathlib.Path,
    private_key_path: pathlib.Path,
    sig_path: pathlib.Path | None = None,
) -> dict[str, str]:
    """Firma un archivo con clave privada Ed25519 y guarda la firma en Base64 (`.sig`)."""
    _, serialization = _load_ed25519()
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    signature = priv.sign(file_path.read_bytes())
    target = sig_path or file_path.with_suffix(file_path.suffix + ".sig")
    target.write_text(base64.b64encode(signature).decode("ascii") + "\n", encoding="utf-8")
    return {
        "status": "signed",
        "algorithm": "Ed25519",
        "file": file_path.resolve().as_posix(),
        "signature": target.resolve().as_posix(),
    }


def verify_file_ed25519(
    file_path: pathlib.Path,
    public_key_path: pathlib.Path,
    sig_path: pathlib.Path,
) -> dict[str, Any]:
    """Verifica una firma Base64 Ed25519 contra la clave pública."""
    _, serialization = _load_ed25519()
    pub = serialization.load_pem_public_key(public_key_path.read_bytes())
    sig_bytes = base64.b64decode(sig_path.read_text(encoding="utf-8").strip())
    try:
        pub.verify(sig_bytes, file_path.read_bytes())
        return {"status": "verified", "valid": True, "algorithm": "Ed25519"}
    except Exception:
        return {"status": "invalid", "valid": False, "algorithm": "Ed25519"}


def _canonical_approval(approval: Mapping[str, Any]) -> bytes:
    if any(not isinstance(key, str) for key in approval):
        raise ValueError("Las claves del documento de aprobación deben ser cadenas.")
    payload = {key: value for key, value in approval.items() if key != "signature"}
    try:
        return json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"La aprobación contiene datos no serializables: {exc}") from exc


def _ed25519_key_id(public_key: Any, serialization: Any) -> str:
    encoded = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(encoded).hexdigest()


def sign_approval(
    approval: Mapping[str, Any],
    private_key_path: pathlib.Path,
) -> dict[str, Any]:
    """Firma los campos canónicos de una aprobación con Ed25519."""
    ed25519, serialization = _load_ed25519()
    private_key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(private_key, ed25519.Ed25519PrivateKey):
        raise ValueError("La clave privada debe ser Ed25519.")
    if "signature" in approval:
        raise ValueError("La aprobación ya contiene una firma; elimínela antes de volver a firmar.")
    signed = dict(approval)
    signature = private_key.sign(_canonical_approval(signed))
    signed["signature"] = {
        "algorithm": "Ed25519",
        "key_id": _ed25519_key_id(private_key.public_key(), serialization),
        "value": base64.b64encode(signature).decode("ascii"),
    }
    return signed


def verify_approval(
    approval: Mapping[str, Any],
    public_key_path: pathlib.Path,
) -> dict[str, Any]:
    """Verifica una aprobación firmada y el fingerprint de la clave pública confiada."""
    ed25519, serialization = _load_ed25519()
    invalid_signature = importlib.import_module("cryptography.exceptions").InvalidSignature

    public_key = serialization.load_pem_public_key(public_key_path.read_bytes())
    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise ValueError("La clave pública debe ser Ed25519.")
    signature_data = approval.get("signature")
    if not isinstance(signature_data, Mapping) or signature_data.get("algorithm") != "Ed25519":
        return {"status": "invalid", "valid": False, "reason": "missing-or-unsupported-signature"}
    key_id = _ed25519_key_id(public_key, serialization)
    if signature_data.get("key_id") != key_id:
        return {"status": "invalid", "valid": False, "reason": "key-id-mismatch"}
    encoded_signature = signature_data.get("value")
    if not isinstance(encoded_signature, str):
        return {"status": "invalid", "valid": False, "reason": "invalid-signature-encoding"}
    try:
        signature = base64.b64decode(encoded_signature, validate=True)
        public_key.verify(signature, _canonical_approval(approval))
    except (ValueError, TypeError):
        return {"status": "invalid", "valid": False, "reason": "invalid-signature"}
    except invalid_signature:
        return {"status": "invalid", "valid": False, "reason": "invalid-signature"}
    return {"status": "verified", "valid": True, "algorithm": "Ed25519", "key_id": key_id}


def sign_approval_file(
    input_path: pathlib.Path,
    output_path: pathlib.Path,
    private_key_path: pathlib.Path,
) -> dict[str, Any]:
    """Firma un JSON de aprobación y escribe un nuevo archivo sin sobrescribir."""
    payload = json.loads(input_path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict):
        raise ValueError("El archivo de aprobación debe contener un objeto JSON.")
    if output_path.exists():
        raise FileExistsError(f"El archivo de salida ya existe: {output_path}")
    signed = sign_approval(payload, private_key_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(signed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    signature_data = signed["signature"]
    return {
        "status": "signed",
        "output": output_path.resolve().as_posix(),
        "algorithm": "Ed25519",
        "key_id": signature_data["key_id"],
    }

    def read_bytes(self) -> bytes:
        return self.value
