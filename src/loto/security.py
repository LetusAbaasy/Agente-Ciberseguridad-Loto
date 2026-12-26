"""Comprobaciones locales de endurecimiento y SBOM básico."""
from __future__ import annotations

import hashlib
import pathlib
import re
from typing import Any

_SECRET = re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[:=]\s*[^\s,;&]+")


def _hash(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_sbom(root: pathlib.Path) -> dict[str, Any]:
    root = root.resolve()
    files = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts or ".loto-local" in path.parts or "__pycache__" in path.parts:
            continue
        files.append({"path": path.relative_to(root).as_posix(), "sha256": _hash(path), "size": path.stat().st_size})
    from . import __version__

    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "type": "file", "metadata": {"component": {"name": "agente-loto", "version": __version__}}, "components": files}


def release_check(root: pathlib.Path) -> dict[str, Any]:
    findings = []
    for path in root.rglob("*"):
        if not path.is_file() or ".git" in path.parts or ".loto-local" in path.parts or "__pycache__" in path.parts:
            continue
        if path.stat().st_size > 10 * 1024 * 1024:
            findings.append({"path": path.relative_to(root).as_posix(), "check": "large_file", "status": "review-required"})
            continue
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (UnicodeDecodeError, OSError):
            continue
        if _SECRET.search(text):
            findings.append({"path": path.relative_to(root).as_posix(), "check": "secret-marker", "status": "review-required"})
    return {"status": "review-required" if findings else "passed", "findings": findings, "network_used": False, "human_review_required": True, "notes": ["Heurística local; no sustituye revisión de secretos, licencias ni publicación."]}
