"""Comprobaciones locales de endurecimiento y SBOM básico."""
from __future__ import annotations

import datetime
import hashlib
import pathlib
import re
import uuid
from typing import Any

_SECRET = re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[:=]\s*[^\s,;&]+")
_SKIP_PARTS = frozenset({".git", ".loto-local", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build"})


def _hash(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_sbom(root: pathlib.Path) -> dict[str, Any]:
    root = root.resolve()
    components: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in _SKIP_PARTS for part in path.parts):
            continue
        rel_path = path.relative_to(root).as_posix()
        digest = _hash(path)
        size = path.stat().st_size
        components.append(
            {
                "type": "file",
                "bom-ref": rel_path,
                "name": rel_path,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [{"name": "loto:size", "value": str(size)}],
            }
        )
    from . import __version__

    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "bom-ref": f"agente-loto@{__version__}",
                "name": "agente-loto",
                "version": __version__,
            },
        },
        "components": components,
    }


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
