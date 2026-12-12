"""Registro local de procedencia, licencia, versión y hash."""
from __future__ import annotations

import hashlib
import pathlib
from typing import Any


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record(path: pathlib.Path, license_name: str | None = None, version: str | None = None, origin: str | None = None) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"La ruta no es un archivo regular: {path}")
    return {
        "path": path.as_posix(),
        "origin": origin or "local-unclassified",
        "license": license_name or "not-determined",
        "version": version,
        "sha256": sha256(path),
        "size_bytes": path.stat().st_size,
        "redistribution": "review-required" if license_name in (None, "", "not-determined") else "pending-human-review",
    }
