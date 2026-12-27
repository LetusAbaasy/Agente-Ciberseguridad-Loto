"""Firma y verificación Ed25519 opcional (requiere el extra `agente-loto[crypto]`)."""
from __future__ import annotations

import base64
import pathlib
from typing import Any


def _load_ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives import serialization  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives.asymmetric import ed25519  # type: ignore[import-not-found]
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
