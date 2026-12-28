"""Casos locales reproducibles y verificación de evidencia."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import tempfile
from datetime import datetime, timezone
from typing import Any

CASE_DIRECTORIES = ("evidence", "reports", "graphs", "rules", "provenance", "audit")
_MANIFEST = "manifest.json"


def _hash(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_child(root: pathlib.Path, child: pathlib.Path) -> pathlib.Path:
    root = root.resolve()
    target = child.resolve()
    if target == root or not str(target).startswith(str(root) + os.sep):
        raise ValueError("La ruta debe permanecer dentro del caso.")
    if target.exists() and target.is_symlink():
        raise ValueError("No se admiten enlaces simbólicos en el caso.")
    return target


def _entries(root: pathlib.Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name == _MANIFEST:
            continue
        _safe_child(root, path)
        entries.append({"path": path.relative_to(root).as_posix(), "size_bytes": path.stat().st_size, "sha256": _hash(path)})
    return entries


def init_case(path: pathlib.Path, case_id: str, classification: str = "Confidencial", profile: str = "fast-triage", owner: str | None = None, retention: str = "not-defined") -> dict[str, Any]:
    if path.exists() and any(path.iterdir()):
        raise FileExistsError("El directorio del caso debe estar vacío.")
    path.mkdir(parents=True, exist_ok=True)
    for name in CASE_DIRECTORIES:
        (path / name).mkdir()
    case: dict[str, Any] = {"schema_version": "1.0", "case_id": case_id, "created_at": datetime.now(timezone.utc).isoformat(), "classification": classification, "profile": profile, "owner": owner, "retention": retention, "status": "open", "execution_allowed": False, "human_review_required": True, "network_used": False}
    (path / "case.json").write_text(json.dumps(case, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (path / "assessment.json").write_text(json.dumps({"schema_version": "1.1", "findings": []}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    create_manifest(path)
    case["next_steps"] = [
        f"loto case inspect {path}",
        f"loto validate {path / 'assessment.json'}",
        f"loto case verify {path}",
    ]
    return case


def create_manifest(path: pathlib.Path) -> dict[str, Any]:
    path = path.resolve()
    if not (path / "case.json").is_file():
        raise ValueError("No es un caso Loto válido: falta case.json.")
    entries = _entries(path)
    manifest = {"schema_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(), "root_name": path.name, "execution_allowed": False, "network_used": False, "files": entries}
    fd, temp_name = tempfile.mkstemp(prefix="loto-manifest-", suffix=".json", dir=path)
    os.close(fd)
    temp = pathlib.Path(temp_name)
    try:
        temp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temp.replace(path / _MANIFEST)
    finally:
        if temp.exists():
            temp.unlink()
    return manifest


def verify_case(path: pathlib.Path) -> dict[str, Any]:
    path = path.resolve()
    manifest_path = path / _MANIFEST
    if not manifest_path.is_file():
        return {"status": "failed", "errors": ["manifest_missing"], "execution_allowed": False}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    actual = {entry["path"]: entry for entry in _entries(path)}
    errors: list[str] = []
    expected = {entry["path"]: entry for entry in manifest.get("files", [])}
    for name, entry in expected.items():
        if name not in actual:
            errors.append("missing:" + name)
        else:
            if entry.get("size_bytes") != actual[name]["size_bytes"]:
                errors.append("size:" + name)
            if entry.get("sha256") != actual[name]["sha256"]:
                errors.append("sha256:" + name)
    errors.extend("unexpected:" + name for name in actual if name not in expected)
    return {"status": "verified" if not errors else "failed", "checked_files": len(actual), "errors": errors, "execution_allowed": False}


def inspect_case(path: pathlib.Path) -> dict[str, Any]:
    path = path.resolve()
    case_path = path / "case.json"
    if not case_path.is_file():
        raise ValueError("No es un caso Loto válido.")
    case = json.loads(case_path.read_text(encoding="utf-8-sig"))
    result = {"case": case, "directories": [name for name in CASE_DIRECTORIES if (path / name).is_dir()], "manifest": verify_case(path), "human_review_required": True}
    return result
