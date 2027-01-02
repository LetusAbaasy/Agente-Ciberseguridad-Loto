"""Respaldo cifrado multiplataforma para Linux, macOS y Windows.

Soporta cifrado nativo ``LOTOENC1`` (100 % biblioteca estándar vía ``crypto_store``)
y, opcionalmente, delegación al binario externo ``age`` cuando esté instalado.
"""
from __future__ import annotations

import hashlib
import io
import json
import pathlib
import shutil
import subprocess  # noqa: S404
import tarfile
from typing import Any

from .crypto_store import DEFAULT_ENV_VAR, EncryptionError, decrypt_bytes, encrypt_bytes, resolve_passphrase

DEFAULT_MAX_BACKUP_BYTES = 1024 * 1024 * 1024
DEFAULT_MAX_BACKUP_FILES = 100_000


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def preview_backup(
    source_dir: pathlib.Path,
    *,
    max_bytes: int = DEFAULT_MAX_BACKUP_BYTES,
    max_files: int = DEFAULT_MAX_BACKUP_FILES,
) -> dict[str, Any]:
    """Estima tamaño y número de archivos sin crear ni cifrar el respaldo."""
    resolved = source_dir.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"El directorio origen no existe: {resolved}")
    if max_bytes < 1 or max_files < 1:
        raise ValueError("Los límites de respaldo deben ser mayores que cero.")
    files_count = 0
    total_bytes = 0
    skipped_symlinks = 0
    for item in sorted(resolved.rglob("*")):
        if item.is_symlink():
            skipped_symlinks += 1
            continue
        if not item.is_file():
            continue
        files_count += 1
        total_bytes += item.stat().st_size
        if files_count > max_files or total_bytes > max_bytes:
            break
    exceeded = files_count > max_files or total_bytes > max_bytes
    return {
        "status": "preview",
        "source": resolved.as_posix(),
        "files_count": files_count,
        "bytes": total_bytes,
        "skipped_symlinks": skipped_symlinks,
        "max_files": max_files,
        "max_bytes": max_bytes,
        "exceeded": exceeded,
        "estimated_tar_uncompressed_bytes": total_bytes,
    }


def create_tar_bytes(
    source_dir: pathlib.Path,
    *,
    max_bytes: int = DEFAULT_MAX_BACKUP_BYTES,
    max_files: int = DEFAULT_MAX_BACKUP_FILES,
) -> tuple[bytes, dict[str, str]]:
    """Empaqueta un directorio en un tar.gz en memoria y devuelve su manifiesto SHA-256."""
    resolved = source_dir.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"El directorio origen no existe: {resolved}")
    if max_bytes < 1 or max_files < 1:
        raise ValueError("Los límites de respaldo deben ser mayores que cero.")
    manifest: dict[str, str] = {}
    total_bytes = 0
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for item in sorted(resolved.rglob("*")):
            if item.is_symlink() or not item.is_file():
                continue
            if len(manifest) >= max_files:
                raise ValueError(f"El respaldo excede el límite configurable de {max_files} archivos.")
            rel = item.relative_to(resolved).as_posix()
            size = item.stat().st_size
            total_bytes += size
            if total_bytes > max_bytes:
                raise ValueError(f"El respaldo excede el límite configurable de {max_bytes} bytes.")
            manifest[rel] = _sha256_file(item)
            archive.add(item, arcname=rel)
    return buf.getvalue(), manifest


def backup_directory(
    source_dir: pathlib.Path,
    output_file: pathlib.Path,
    *,
    backend: str = "auto",
    recipient: str | None = None,
    passphrase: str | None = None,
    passphrase_env: str = DEFAULT_ENV_VAR,
    max_bytes: int = DEFAULT_MAX_BACKUP_BYTES,
    max_files: int = DEFAULT_MAX_BACKUP_FILES,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Crea un respaldo cifrado multiplataforma con manifiesto SHA-256 adjunto.

    ``backend`` admite ``"lotoenc1"`` (stdlib), ``"age"`` (binario externo) o ``"auto"``.
    """
    preview = preview_backup(source_dir, max_bytes=max_bytes, max_files=max_files)
    if preview["exceeded"]:
        raise ValueError(
            f"El respaldo excede los límites configurados: "
            f"{preview['files_count']} archivos / {preview['bytes']} bytes "
            f"(máx. {max_files} / {max_bytes})."
        )
    if dry_run:
        preview["status"] = "dry-run"
        return preview
    tar_bytes, manifest = create_tar_bytes(source_dir, max_bytes=max_bytes, max_files=max_files)
    out = output_file.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    chosen = backend.strip().lower()
    age_bin = shutil.which("age")
    if chosen == "auto":
        chosen = "age" if (age_bin and recipient) else "lotoenc1"

    if chosen == "age":
        if not age_bin:
            raise FileNotFoundError("El binario 'age' no está disponible en PATH.")
        if not recipient:
            raise ValueError("Se requiere --recipient para el backend 'age'.")
        result = subprocess.run(  # noqa: S603
            [age_bin, "-r", recipient, "-o", str(out)],
            input=tar_bytes,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            err = result.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"age falló al cifrar el respaldo: {err}")
    elif chosen == "lotoenc1":
        secret = resolve_passphrase(passphrase, passphrase_env)
        if not secret:
            raise EncryptionError(
                f"Se requiere frase de paso o la variable {passphrase_env} para el backend lotoenc1."
            )
        encrypted = encrypt_bytes(tar_bytes, secret, aad=b"loto-backup-v1")
        out.write_bytes(encrypted)
    else:
        raise ValueError(f"Backend de respaldo no soportado: {backend}")

    manifest_path = out.with_suffix(out.suffix + ".manifest.json")
    manifest_payload = {
        "backup_file": out.name,
        "backend": chosen,
        "files_count": len(manifest),
        "backup_sha256": _sha256_file(out),
        "files": manifest,
    }
    manifest_path.write_text(json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "status": "backed-up",
        "backend": chosen,
        "output": out.as_posix(),
        "manifest": manifest_path.as_posix(),
        "files_count": len(manifest),
        "backup_sha256": manifest_payload["backup_sha256"],
    }


def restore_backup(
    backup_file: pathlib.Path,
    target_dir: pathlib.Path,
    *,
    passphrase: str | None = None,
    passphrase_env: str = DEFAULT_ENV_VAR,
    max_bytes: int = DEFAULT_MAX_BACKUP_BYTES,
    max_files: int = DEFAULT_MAX_BACKUP_FILES,
) -> dict[str, Any]:
    """Descifra y extrae de forma segura (sin path traversal) un respaldo ``lotoenc1``."""
    src = backup_file.resolve()
    dest = target_dir.resolve()
    secret = resolve_passphrase(passphrase, passphrase_env)
    if not secret:
        raise EncryptionError(
            f"Se requiere frase de paso o la variable {passphrase_env} para restaurar el respaldo."
        )
    if max_bytes < 1 or max_files < 1:
        raise ValueError("Los límites de restauración deben ser mayores que cero.")
    tar_bytes = decrypt_bytes(src.read_bytes(), secret, aad=b"loto-backup-v1")
    dest.mkdir(parents=True, exist_ok=True)
    extracted = 0
    extracted_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            if extracted >= max_files:
                raise ValueError(f"El respaldo excede el límite configurable de {max_files} archivos.")
            extracted_bytes += member.size
            if extracted_bytes > max_bytes:
                raise ValueError(f"El respaldo excede el límite configurable de {max_bytes} bytes.")
            member_path = (dest / member.name).resolve()
            try:
                member_path.relative_to(dest)
            except ValueError as exc:
                raise ValueError(f"Entrada de respaldo insegura (path traversal): {member.name}") from exc
            member_path.parent.mkdir(parents=True, exist_ok=True)
            source_obj = archive.extractfile(member)
            if source_obj is not None:
                member_path.write_bytes(source_obj.read())
                extracted += 1
    return {
        "status": "restored",
        "target": dest.as_posix(),
        "files_extracted": extracted,
    }
