"""Generación y verificación multiplataforma de ``MANIFEST.sha256.json`` (equivalente Python de Update-Manifest.ps1)."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import re
import stat
from typing import Any

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".c",
        ".cff",
        ".cfg",
        ".csv",
        ".css",
        ".html",
        ".ini",
        ".js",
        ".json",
        ".md",
        ".mmd",
        ".ps1",
        ".psm1",
        ".py",
        ".rst",
        ".sh",
        ".sha256",
        ".svg",
        ".toml",
        ".txt",
        ".xml",
        ".yml",
        ".yaml",
    }
)
VALID_CLASSIFICATIONS: tuple[str, ...] = ("Pública", "Interna", "Confidencial", "Restringida")

_ALWAYS_EXCLUDE_RE = re.compile(
    r"^(?:\.git(?:/|$)|\.codebase-memory/graph\.db\.zst$)"
    r"|(^|/)(?:__pycache__|\.mypy_cache|\.ruff_cache)(?:/|$)"
    r"|\.(?:pyc|pyo)$"
    r"|(^|/)\.coverage(?:\..*)?$"
)
_PACKAGE_EXCLUDE_RE = re.compile(
    r"^(?:\.codebase-memory|\.github|\.githooks|\.clinerules|\.loto-local)(?:/|$)"
    r"|^\.gitattributes$"
    r"|(^|/)\.gitignore$"
    r"|(^|/)\.mcp\.json$"
    r"|(^|/)\.pytest_cache(?:/|$)"
)


def _assert_safe_path(path: pathlib.Path) -> None:
    absolute = pathlib.Path(os.path.abspath(os.fspath(path)))
    for ancestor in reversed((absolute, *absolute.parents)):
        try:
            info = ancestor.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
            raise ValueError(f"No se permiten enlaces simbólicos o junctions en la ruta: {ancestor}")


def _is_reparse_point(info: os.stat_result) -> bool:
    file_attributes = getattr(info, "st_file_attributes", 0)
    return bool(file_attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _file_digest(path: pathlib.Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if path.suffix.lower() in TEXT_EXTENSIONS:
        raw = raw.replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw).hexdigest().upper()
    return {"size_bytes": len(raw), "sha256": digest}


def _collect_entries(root: pathlib.Path, excluded: pathlib.Path) -> list[dict[str, Any]]:
    is_project_package = (root / ".github" / "agents").is_dir() and (
        root / "scripts" / "New-SecurityAssessment.ps1"
    ).is_file()
    entries: list[dict[str, Any]] = []
    stack: list[pathlib.Path] = [root]
    excluded_resolved = excluded.resolve()

    while stack:
        current = stack.pop()
        for child in sorted(current.iterdir(), key=lambda p: p.name):
            relative = child.relative_to(root).as_posix()
            if _ALWAYS_EXCLUDE_RE.search(relative):
                continue
            if is_project_package and _PACKAGE_EXCLUDE_RE.search(relative):
                continue
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"No se permiten enlaces simbólicos en el paquete: {child}")
            if _is_reparse_point(info):
                raise ValueError(f"No se permiten junctions o reparse points en el paquete: {child}")
            if stat.S_ISDIR(info.st_mode):
                stack.append(child)
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if child.resolve() == excluded_resolved:
                continue
            digest = _file_digest(child)
            entries.append(
                {
                    "path": relative,
                    "size_bytes": int(digest["size_bytes"]),
                    "sha256": str(digest["sha256"]),
                }
            )
    entries.sort(key=lambda item: str(item["path"]))
    return entries


def create_manifest(
    root: pathlib.Path,
    *,
    manifest_name: str = "MANIFEST.sha256.json",
    classification: str = "Pública",
) -> dict[str, Any]:
    """Genera un ``MANIFEST.sha256.json`` compatible con ``Update-Manifest.ps1``."""
    if classification not in VALID_CLASSIFICATIONS:
        raise ValueError(f"Clasificación no válida: {classification}")
    _assert_safe_path(pathlib.Path(os.path.abspath(os.fspath(root))))
    root_resolved = root.resolve()
    if not root_resolved.is_dir():
        raise ValueError(f"Raíz inválida: {root_resolved}")
    manifest_path = pathlib.Path(manifest_name)
    if not manifest_path.is_absolute():
        manifest_path = root_resolved / manifest_path
    manifest_path = manifest_path.resolve()
    try:
        manifest_path.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("El manifiesto debe permanecer dentro del paquete.") from exc
    _assert_safe_path(root_resolved)
    _assert_safe_path(manifest_path)

    entries = _collect_entries(root_resolved, manifest_path)
    if not entries:
        raise ValueError("El paquete no contiene archivos.")
    payload: dict[str, Any] = {
        "manifest_version": "1.0",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "classification": classification,
        "root_name": root_resolved.name,
        "hash_algorithm": "SHA-256",
        "file_count": len(entries),
        "files": entries,
        "human_review_required_before_distribution": True,
    }
    manifest_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "status": "created",
        "manifest": manifest_path.as_posix(),
        "file_count": len(entries),
    }


def verify_manifest(
    root: pathlib.Path,
    *,
    manifest_name: str = "MANIFEST.sha256.json",
) -> dict[str, Any]:
    """Verifica integridad, tamaño, hashes y metadatos de ``MANIFEST.sha256.json``."""
    _assert_safe_path(pathlib.Path(os.path.abspath(os.fspath(root))))
    root_resolved = root.resolve()
    if not root_resolved.is_dir():
        raise ValueError(f"Raíz inválida: {root_resolved}")
    manifest_path = pathlib.Path(manifest_name)
    if not manifest_path.is_absolute():
        manifest_path = root_resolved / manifest_path
    manifest_path = manifest_path.resolve()
    try:
        manifest_path.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("El manifiesto debe permanecer dentro del paquete.") from exc
    _assert_safe_path(root_resolved)
    _assert_safe_path(manifest_path)
    if not manifest_path.is_file():
        raise FileNotFoundError(f"No existe el manifiesto: {manifest_path}")

    payload: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    actual_entries = _collect_entries(root_resolved, manifest_path)
    actual = {str(item["path"]): item for item in actual_entries}
    expected: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    raw_files_obj = payload.get("files")
    raw_files: list[Any] = raw_files_obj if isinstance(raw_files_obj, list) else []
    for entry in raw_files:
        if not isinstance(entry, dict):
            continue
        rel = str(entry.get("path") or "")
        if rel in expected:
            errors.append(f"duplicate:{rel}")
            continue
        expected[rel] = entry
        if rel not in actual:
            errors.append(f"missing:{rel}")
            continue
        if int(entry.get("size_bytes", -1)) != int(actual[rel]["size_bytes"]):
            errors.append(f"size:{rel}")
        if str(entry.get("sha256") or "").upper() != str(actual[rel]["sha256"]).upper():
            errors.append(f"sha256:{rel}")

    for rel in actual:
        if rel not in expected:
            errors.append(f"unexpected:{rel}")

    if int(payload.get("file_count", -1)) != len(expected):
        errors.append("manifest_file_count")
    if str(payload.get("hash_algorithm") or "") != "SHA-256":
        errors.append("hash_algorithm")
    if str(payload.get("classification") or "") not in VALID_CLASSIFICATIONS:
        errors.append("classification")
    if payload.get("human_review_required_before_distribution") is not True:
        errors.append("human_review_required_before_distribution")

    return {
        "status": "verified" if not errors else "failed",
        "manifest": manifest_path.as_posix(),
        "checked_files": len(actual),
        "errors": errors,
    }
