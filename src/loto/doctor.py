"""Diagnóstico local rápido (`loto doctor`) sin ejecución externa ni acceso a red."""
from __future__ import annotations

import datetime
import json
import pathlib
import sys
from typing import Any

from . import __version__
from .i18n import normalize_lang, t
from .schema import SCHEMA_PATH, load_schema


def _catalog_status(path: pathlib.Path, max_age_days: int = 30) -> dict[str, Any]:
    if not path.exists():
        return {"name": path.name, "path": path.as_posix(), "exists": False, "status": "missing"}
    try:
        stat = path.stat()
        mtime = datetime.datetime.fromtimestamp(stat.st_mtime, tz=datetime.timezone.utc)
        age_days = max(0, (datetime.datetime.now(datetime.timezone.utc) - mtime).days)
        status = "stale" if age_days > max_age_days else "ok"
        return {
            "name": path.name,
            "path": path.as_posix(),
            "exists": True,
            "size_bytes": stat.st_size,
            "modified_at": mtime.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "age_days": age_days,
            "status": status,
        }
    except OSError as exc:
        return {"name": path.name, "path": path.as_posix(), "exists": False, "status": "error", "error": str(exc)}


def _check_catalogs(root: pathlib.Path) -> list[dict[str, Any]]:
    candidates: list[pathlib.Path] = []
    search_dirs = [
        root / "data",
        root / ".loto-local" / "catalogs",
        root / ".loto-local" / "intel",
        pathlib.Path(__file__).resolve().parent / "data",
    ]
    keywords = ("kev", "epss", "nvd", "osv", "stix", "intel")
    seen: set[pathlib.Path] = set()
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        try:
            for item in sorted(directory.iterdir()):
                if item.is_file() and item not in seen:
                    lower = item.name.lower()
                    if any(kw in lower for kw in keywords) and item.suffix.lower() in (".json", ".jsonl", ".csv", ".sqlite", ".db"):
                        seen.add(item)
                        candidates.append(item)
        except OSError:
            continue
    return [_catalog_status(path) for path in candidates]


def _check_schema() -> dict[str, Any]:
    try:
        schema = load_schema()
        ok = isinstance(schema, dict) and bool(schema.get("properties"))
        return {
            "status": "ok" if ok else "invalid",
            "path": SCHEMA_PATH.as_posix() if hasattr(SCHEMA_PATH, "as_posix") else str(SCHEMA_PATH),
            "version": str(schema.get("title") or schema.get("$id") or "1.1"),
        }
    except Exception as exc:  # noqa: BLE001 - diagnostic report must never crash
        return {"status": "error", "error": str(exc)}


def _check_mcp_server() -> dict[str, Any]:
    try:
        from . import mcp_server

        tools = getattr(mcp_server, "TOOLS", None)
        tool_count = len(tools) if isinstance(tools, (list, dict, tuple)) else 0
        has_serve = callable(getattr(mcp_server, "serve_stdio", None))
        return {
            "status": "ok" if has_serve else "degraded",
            "serve_stdio_available": has_serve,
            "registered_tools": tool_count,
        }
    except Exception as exc:  # noqa: BLE001 - diagnostic report must never crash
        return {"status": "error", "error": str(exc)}


def run_doctor(root: pathlib.Path | None = None, lang: str = "es") -> dict[str, Any]:
    """Ejecuta diagnóstico local offline: Python, catálogos, esquemas y arranque MCP."""
    l_code = normalize_lang(lang)
    base = (root or pathlib.Path(".")).resolve()
    py_ok = sys.version_info >= (3, 10)
    catalogs = _check_catalogs(base)
    schema_info = _check_schema()
    mcp_info = _check_mcp_server()

    overall = "ready"
    if not py_ok or schema_info.get("status") != "ok" or mcp_info.get("status") == "error":
        overall = "degraded"

    return {
        "schema_version": "1.1",
        "status": overall,
        "version": __version__,
        "execution_allowed": False,
        "network_used": False,
        "python": sys.version.split()[0],
        "python_supported": py_ok,
        "catalogs": catalogs,
        "catalog_summary": {
            "found": len(catalogs),
            "stale": sum(1 for c in catalogs if c.get("status") == "stale"),
        },
        "schema": schema_info,
        "mcp_server": mcp_info,
        "notes": [t("doctor.offline_note", l_code)],
    }


def verify_bundle(manifest_path: pathlib.Path, root: pathlib.Path | None = None) -> dict[str, Any]:
    """Valida hashes SHA-256 de un paquete completo sin scripts externos de PowerShell."""
    import hashlib

    base = (root or manifest_path.parent).resolve()
    raw = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    entries: list[tuple[str, str]] = []
    if isinstance(raw, dict):
        files_block = raw.get("files") or raw.get("entries") or raw.get("hashes")
        if isinstance(files_block, dict):
            for rel, digest in files_block.items():
                if isinstance(rel, str) and isinstance(digest, str):
                    entries.append((rel, digest.strip().lower()))
        elif isinstance(files_block, list):
            for item in files_block:
                if isinstance(item, dict):
                    rel = item.get("path") or item.get("file") or item.get("name")
                    digest = item.get("sha256") or item.get("hash") or item.get("digest")
                    if isinstance(rel, str) and isinstance(digest, str):
                        entries.append((rel, digest.strip().lower()))
        else:
            for rel, digest in raw.items():
                if rel in ("schema_version", "generated_at", "algorithm", "bundle_id"):
                    continue
                if isinstance(rel, str) and isinstance(digest, str):
                    entries.append((rel, digest.strip().lower()))

    checked = 0
    mismatched: list[dict[str, str]] = []
    missing: list[str] = []
    for rel, expected in entries:
        target = (base / rel).resolve()
        try:
            target.relative_to(base)
        except ValueError:
            mismatched.append({"path": rel, "reason": "path_traversal_blocked"})
            continue
        if not target.is_file():
            missing.append(rel)
            continue
        hasher = hashlib.sha256()
        with target.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                hasher.update(chunk)
        actual = hasher.hexdigest().lower()
        checked += 1
        if actual != expected:
            mismatched.append({"path": rel, "expected": expected, "actual": actual})

    ok = not mismatched and not missing
    return {
        "schema_version": "1.0",
        "status": "passed" if ok else "failed",
        "manifest": manifest_path.as_posix(),
        "root": base.as_posix(),
        "checked_files": checked,
        "missing": missing,
        "mismatched": mismatched,
        "network_used": False,
    }
