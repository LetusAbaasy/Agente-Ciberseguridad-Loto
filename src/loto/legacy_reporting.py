"""Reemplazo Python, local y compatible con los cuatro scripts de reportes heredados.

No ejecuta escaneos, comandos ni consultas de red. Todas las operaciones están
limitadas a rutas locales explícitas y usan escritura sin sobrescritura accidental.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
from datetime import datetime, timezone
from typing import Any

from .assessment import schema_errors
from .exports import dashboard_dual, export_markdown, export_pdf

CLASSIFICATIONS = ("Pública", "Interna", "Confidencial", "Restringida")
TEXT_EXTENSIONS = {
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


def _resolve(path: str | pathlib.Path) -> pathlib.Path:
    return pathlib.Path(path).expanduser().resolve()


def _inside(child: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _digest(path: pathlib.Path) -> tuple[int, str]:
    data = path.read_bytes()
    if path.suffix.lower() in TEXT_EXTENSIONS:
        data = data.replace(b"\r\n", b"\n")
    return len(data), hashlib.sha256(data).hexdigest().upper()


def _manifest_entries(
    root: pathlib.Path, manifest: pathlib.Path
) -> list[dict[str, Any]]:
    project = (root / ".github" / "agents").is_dir() and (
        root / "scripts" / "New-SecurityAssessment.ps1"
    ).is_file()
    entries: list[dict[str, Any]] = []
    excluded_dirs = {".git", "__pycache__", ".mypy_cache", ".ruff_cache"}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.resolve() == manifest:
            continue
        relative = path.relative_to(root).as_posix()
        parts = relative.split("/")
        if (
            parts[0] in excluded_dirs
            or any(part == "__pycache__" for part in parts)
            or path.suffix.lower() in {".pyc", ".pyo"}
        ):
            continue
        if relative == ".codebase-memory/graph.db.zst" or relative.startswith(
            ".coverage"
        ):
            continue
        if project and (
            parts[0]
            in {
                ".github",
                ".githooks",
                ".clinerules",
                ".codebase-memory",
                ".loto-local",
                ".pytest_cache",
            }
            or relative in {".gitattributes", ".mcp.json"}
            or relative.endswith("/.gitignore")
            or relative == ".gitignore"
        ):
            continue
        size, sha = _digest(path)
        entries.append({"path": relative, "size_bytes": size, "sha256": sha})
    return entries


def create_manifest(
    root: str | pathlib.Path,
    manifest: str = "MANIFEST.sha256.json",
    classification: str = "Pública",
) -> dict[str, Any]:
    base = _resolve(root)
    target = (
        _resolve(manifest)
        if pathlib.Path(manifest).is_absolute()
        else (base / manifest).resolve()
    )
    if not _inside(target, base):
        raise ValueError("El manifiesto debe permanecer dentro de la raíz")
    if classification not in CLASSIFICATIONS:
        raise ValueError("Clasificación no válida")
    entries = _manifest_entries(base, target)
    if not entries:
        raise ValueError("El paquete no contiene archivos")
    payload = {
        "manifest_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "classification": classification,
        "root_name": base.name,
        "hash_algorithm": "SHA-256",
        "file_count": len(entries),
        "files": entries,
        "human_review_required_before_distribution": True,
    }
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return {"status": "created", "manifest": str(target), "file_count": len(entries)}


def verify_manifest(
    root: str | pathlib.Path, manifest: str = "MANIFEST.sha256.json"
) -> dict[str, Any]:
    base = _resolve(root)
    target = (
        _resolve(manifest)
        if pathlib.Path(manifest).is_absolute()
        else (base / manifest).resolve()
    )
    if not target.is_file():
        raise FileNotFoundError(f"No existe el manifiesto: {target}")
    payload = json.loads(target.read_text(encoding="utf-8-sig"))
    actual = {entry["path"]: entry for entry in _manifest_entries(base, target)}
    errors: list[str] = []
    expected: dict[str, Any] = {}
    for entry in payload.get("files", []):
        path = str(entry.get("path"))
        if path in expected:
            errors.append(f"duplicate:{path}")
            continue
        expected[path] = entry
        if path not in actual:
            errors.append(f"missing:{path}")
            continue
        if int(entry.get("size_bytes", -1)) != actual[path]["size_bytes"]:
            errors.append(f"size:{path}")
        if str(entry.get("sha256")) != actual[path]["sha256"]:
            errors.append(f"sha256:{path}")
    errors.extend(f"unexpected:{path}" for path in sorted(set(actual) - set(expected)))
    if int(payload.get("file_count", -1)) != len(expected):
        errors.append("manifest_file_count")
    if payload.get("hash_algorithm") != "SHA-256":
        errors.append("hash_algorithm")
    if payload.get("classification") not in CLASSIFICATIONS:
        errors.append("classification")
    if payload.get("human_review_required_before_distribution") is not True:
        errors.append("human_review_required_before_distribution")
    return {
        "status": "verified" if not errors else "failed",
        "manifest": str(target),
        "checked_files": len(actual),
        "errors": errors,
    }


def _artifact_links(root: pathlib.Path, dashboard_name: str) -> list[dict[str, str]]:
    links = [{"path": p.relative_to(root).as_posix(), "label": p.relative_to(root).as_posix()} for p in sorted(root.rglob("*")) if p.is_file() and not p.name.startswith(".")]
    if dashboard_name not in {item["path"] for item in links}:
        links.append({"path": dashboard_name, "label": dashboard_name})
    return sorted(links, key=lambda item: item["path"])


def validate_assessment(path: str | pathlib.Path) -> dict[str, Any]:
    target = _resolve(path)
    document = json.loads(target.read_text(encoding="utf-8-sig"))
    errors = schema_errors(document)
    return {
        "status": "validated" if not errors else "failed",
        "path": str(target),
        "errors": errors,
        "warnings": [],
        "human_review_required": True,
    }


def generate_assessment(
    input_path: str | pathlib.Path,
    output: str | pathlib.Path,
    *,
    input_format: str = "auto",
    classification: str = "Confidencial",
    environment: str = "advisory",
    max_records: int = 50000,
    root: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    from .assessment import normalize_input

    source, target = _resolve(input_path), _resolve(output)
    repo = _resolve(root) if root else pathlib.Path(__file__).resolve().parents[2]
    local = repo / ".loto-local"
    if _inside(target, repo) and not _inside(target, local):
        raise ValueError("La salida dentro del repositorio debe estar en .loto-local")
    if not source.is_file():
        raise FileNotFoundError(f"No existe la entrada: {source}")
    if source.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("La entrada excede 64 MiB")
    if _inside(source, target):
        raise ValueError("La salida no puede contener la entrada")
    if target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise ValueError("La carpeta de salida debe estar vacía")
    target.mkdir(parents=True, exist_ok=True)
    profile = environment if environment in {"lab", "production"} else "fast-triage"
    detected, document, _ = normalize_input(source, input_format, max_records, profile)
    document["classification"] = classification
    document.setdefault("scope", {})["environment"] = environment
    errors = schema_errors(document)
    if errors:
        raise ValueError(
            "Assessment incompatible con schema 1.1: " + ", ".join(errors[:20])
        )
    (target / "assessment.json").write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    export_markdown(document, target / "report.md", lang="es", include_charts=True)
    export_pdf(document, target / "report.pdf", lang="es")
    dashboard_dual(document, target / "dashboard.html", lang="es", artifact_links=_artifact_links(target, "dashboard.html"))
    created = create_manifest(target, classification=classification)
    verified = verify_manifest(target)
    if verified["status"] != "verified":
        raise ValueError("El manifiesto no verificó")
    return {
        "status": "generated",
        "format": detected,
        "finding_count": len(document.get("findings", [])),
        "assessment": str(target / "assessment.json"),
        "markdown": str(target / "report.md"),
        "pdf": str(target / "report.pdf"),
        "dashboard": str(target / "dashboard.html"),
        "manifest": created["manifest"],
        "assessment_validation": "validated",
        "manifest_validation": "verified",
        "external_queries_performed": False,
        "human_review_required": True,
    }


def add_chat_history(
    workspace: str | pathlib.Path,
    case_id: str,
    summary: str,
    *,
    status: str = "completed",
    artifacts: list[str] | None = None,
    sources: list[str] | None = None,
    classification: str = "Confidencial",
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    base = _resolve(workspace)
    config = json.loads((base / "workspace.json").read_text(encoding="utf-8-sig"))
    if _resolve(config.get("workspace", "")) != base:
        raise ValueError("La ruta no coincide con workspace.json")
    if classification not in CLASSIFICATIONS or status not in {
        "open",
        "in_progress",
        "completed",
        "blocked",
    }:
        raise ValueError("Estado o clasificación no válido")
    history = base / (
        "chat-history" if config.get("language") == "en" else "historial-chats"
    )
    history.mkdir(parents=True, exist_ok=True)
    safe_id = re.sub(r"[^A-Za-z0-9._-]", "-", case_id)
    stamp = (timestamp or datetime.now()).strftime("%Y%m%d-%H%M%S")
    file = history / f"{stamp}-{safe_id}.md"
    if file.exists():
        raise FileExistsError(f"La entrada ya existe: {file}")

    def bullets(values: list[str] | None, empty: str) -> str:
        return (
            "\n".join(f"- `{str(value).replace('`', '')}`" for value in (values or []))
            or f"- {empty}"
        )

    body = f"# Historial de chat — {safe_id}\n\n- **Fecha:** {(timestamp or datetime.now()).isoformat(timespec='seconds')}\n- **Clasificación:** {classification}\n- **Estado:** {status}\n- **Workspace:** `{base}`\n\n## Resumen saneado\n\n{summary}\n\n## Artefactos\n\n{bullets(artifacts, 'Ninguno')}\n\n## Fuentes\n\n{bullets(sources, 'Ninguna')}\n\n> Esta entrada es un resumen contextual, no una autorización ni una exportación íntegra del chat.\n"
    file.write_text(body, encoding="utf-8", newline="\n")
    index = history / "INDEX.md"
    row = f"| {(timestamp or datetime.now()).strftime('%Y-%m-%d')} | {safe_id} | {status} | [{file.name}]({file.name}) |"
    if index.exists():
        index.write_text(
            index.read_text(encoding="utf-8") + row + "\n",
            encoding="utf-8",
            newline="\n",
        )
    else:
        index.write_text(
            f"# Índice del historial de chats\n\n| Fecha | Caso | Estado | Entrada |\n|---|---|---|---|\n{row}\n",
            encoding="utf-8",
            newline="\n",
        )
    entries = []
    for item in sorted(history.iterdir()):
        if item.is_file() and item.name != "MANIFEST.sha256.json":
            entries.append(
                {
                    "path": item.name,
                    "sha256": hashlib.sha256(item.read_bytes()).hexdigest().upper(),
                    "bytes": item.stat().st_size,
                }
            )
    (history / "MANIFEST.sha256.json").write_text(
        json.dumps({"files": entries}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return {
        "status": "created",
        "path": str(file),
        "classification": classification,
        "case_id": safe_id,
    }
