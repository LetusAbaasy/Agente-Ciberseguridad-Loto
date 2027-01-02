"""Resolución y validación del espacio de trabajo local (.loto-local) de Loto.

Replica en Python multiplataforma las convenciones de ``scripts/Resolve-LotoWorkspace.ps1``
y ``scripts/Initialize-LotoWorkspace.ps1`` usando únicamente biblioteca estándar.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

SUPPORTED_SCHEMA_VERSIONS = ("1.0", "1.1")
SUPPORTED_LANGUAGES = ("es", "en")
SUPPORTED_PROFILES = ("Lab", "Production")

FOLDER_NAMES: dict[str, dict[str, str]] = {
    "es": {
        "authorizations": "autorizaciones",
        "backups": "backups",
        "cache": "cache",
        "chat_history": "historial-chats",
        "inventory": "inventario",
        "library": "biblioteca",
        "templates": "plantillas",
        "results": "resultados",
    },
    "en": {
        "authorizations": "authorizations",
        "backups": "backups",
        "cache": "cache",
        "chat_history": "chat-history",
        "inventory": "inventory",
        "library": "library",
        "templates": "templates",
        "results": "results",
    },
}


def profile_policy(profile: str) -> dict[str, str]:
    if profile == "Lab":
        return {
            "external_queries": "allowed-within-authorized-lab",
            "active_scans": "allowed-within-authorized-lab",
            "mutations": "allowed-within-authorized-lab",
            "deletions": "allowed-within-authorized-lab",
        }
    return {
        "external_queries": "approval-required",
        "active_scans": "approval-required",
        "mutations": "approval-required",
        "deletions": "approval-required",
    }


def _assert_no_symlink(path: pathlib.Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"No se permiten enlaces simbólicos en el workspace: {path}")


def _parse_iso_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def find_repository_root(start: pathlib.Path | None = None) -> pathlib.Path:
    """Encuentra la raíz del repositorio buscando ``.loto-local/workspace.json`` hacia arriba."""
    origin = pathlib.Path(start or pathlib.Path.cwd()).resolve()
    if origin.is_file():
        origin = origin.parent
    for candidate in (origin, *origin.parents):
        if (candidate / ".loto-local" / "workspace.json").is_file():
            return candidate
    return origin


@dataclass(frozen=True)
class LotoWorkspace:
    repository_root: pathlib.Path
    config_path: pathlib.Path
    workspace: pathlib.Path
    language: str
    profile: str
    audit_required: bool
    authorizations: pathlib.Path
    backups: pathlib.Path
    cache: pathlib.Path
    cache_file: pathlib.Path
    chat_history: pathlib.Path
    inventory: pathlib.Path
    library: pathlib.Path
    dfir: pathlib.Path
    templates: pathlib.Path
    results: pathlib.Path
    intel_dir: pathlib.Path
    intel_db: pathlib.Path

    @property
    def policy(self) -> dict[str, str]:
        return profile_policy(self.profile)

    @property
    def profile_label(self) -> str:
        if self.profile == "Lab":
            return "Laboratorio: automatización amplia dentro de un laboratorio aislado, autorizado y reversible."
        return "Producción: validaciones y autorizaciones requeridas antes de operar."

    def folder_map(self) -> dict[str, pathlib.Path]:
        return {
            "authorizations": self.authorizations,
            "backups": self.backups,
            "cache": self.cache,
            "chat_history": self.chat_history,
            "inventory": self.inventory,
            "templates": self.templates,
            "results": self.results,
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "repository_root": str(self.repository_root),
            "config_path": str(self.config_path),
            "workspace": str(self.workspace),
            "language": self.language,
            "profile": self.profile,
            "profile_label": self.profile_label,
            "audit_required": self.audit_required,
            "policy": self.policy,
            "folders": {key: str(path) for key, path in self.folder_map().items()},
            "library": str(self.library),
            "dfir": str(self.dfir),
            "cache_file": str(self.cache_file),
            "intel_db": str(self.intel_db),
        }


def resolve_workspace(
    repository_root: pathlib.Path | str | None = None,
    *,
    require_config: bool = False,
    require_results: bool = False,
) -> LotoWorkspace | None:
    """Resuelve el workspace configurado en ``.loto-local/workspace.json``.

    Si no existe configuración y ``require_config`` es ``False``, devuelve ``None``.
    """
    repo = pathlib.Path(repository_root).resolve() if repository_root else find_repository_root()
    config_path = repo / ".loto-local" / "workspace.json"
    if not config_path.is_file():
        if require_config:
            raise ValueError(f"No existe la configuración del workspace Loto: {config_path}")
        return None
    _assert_no_symlink(config_path)
    raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError(f"Configuración de workspace inválida: {config_path}")

    schema_version = str(raw.get("schema_version") or "")
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"La configuración del workspace no usa un esquema soportado: {schema_version!r}")

    ws_value = raw.get("workspace")
    if not isinstance(ws_value, str) or not ws_value.strip():
        raise ValueError("La configuración del workspace no declara 'workspace'.")
    ws_path = pathlib.Path(ws_value)
    if not ws_path.is_absolute():
        if os.name != "nt" and re.match(r"^[A-Za-z]:[\\/]", ws_value):
            normalized_win = ws_value.replace("\\", "/").rstrip("/")
            if normalized_win.endswith("/.loto-local") and (repo / ".loto-local").is_dir():
                ws_path = (repo / ".loto-local").resolve()
            else:
                raise ValueError(
                    "El workspace configurado es una ruta absoluta de Windows y no es accesible desde POSIX/Docker: "
                    f"{ws_value}"
                )
        else:
            raise ValueError("El workspace configurado debe ser una ruta absoluta.")
    _assert_no_symlink(ws_path)
    if not ws_path.is_dir():
        raise ValueError(f"El workspace configurado no existe: {ws_path}")

    lang = str(raw.get("language") or "es")
    if lang not in SUPPORTED_LANGUAGES:
        raise ValueError(f"Idioma de workspace no soportado: {lang!r}")

    profile = str(raw.get("profile") or "Production")
    if profile not in SUPPORTED_PROFILES:
        profile = "Production"

    audit_required = bool(raw.get("audit_required", True))
    names = FOLDER_NAMES[lang]

    inventory = ws_path / names["inventory"]
    cache = ws_path / names["cache"]
    results = ws_path / names["results"]
    if require_results and not results.is_dir():
        raise ValueError(f"No existe el directorio de resultados del workspace: {results}")

    intel_dir = ws_path / "intel"
    return LotoWorkspace(
        repository_root=repo,
        config_path=config_path,
        workspace=ws_path,
        language=lang,
        profile=profile,
        audit_required=audit_required,
        authorizations=ws_path / names["authorizations"],
        backups=ws_path / names["backups"],
        cache=cache,
        cache_file=cache / "indicator-cache.json",
        chat_history=ws_path / names["chat_history"],
        inventory=inventory,
        library=inventory / names["library"],
        dfir=inventory / "dfir",
        templates=ws_path / names["templates"],
        results=results,
        intel_dir=intel_dir,
        intel_db=intel_dir / "loto-intel.sqlite",
    )


def latest_library_snapshot(library_dir: pathlib.Path) -> pathlib.Path | None:
    """Devuelve el snapshot más reciente ``snapshot-*`` dentro de la biblioteca local."""
    if not library_dir.is_dir():
        return None
    snapshots = [
        item for item in library_dir.iterdir()
        if item.is_dir() and not item.is_symlink() and item.name.startswith("snapshot-")
    ]
    if not snapshots:
        return None
    snapshots.sort(key=lambda item: item.name, reverse=True)
    return snapshots[0]


def _check_authorizations(auth_dir: pathlib.Path, now: datetime) -> dict[str, Any]:
    result: dict[str, Any] = {"files": 0, "active": [], "expired": [], "invalid": []}
    if not auth_dir.is_dir():
        return result
    for item in sorted(auth_dir.iterdir()):
        if not item.is_file():
            continue
        result["files"] += 1
        if item.suffix.lower() != ".json":
            continue
        try:
            data = json.loads(item.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            result["invalid"].append(item.name)
            continue
        valid_until = _parse_iso_datetime(data.get("valid_until"))
        enabled = bool(data.get("enabled", False))
        if enabled and valid_until and valid_until >= now:
            result["active"].append({"file": item.name, "valid_until": valid_until.isoformat()})
        elif valid_until and valid_until < now:
            result["expired"].append({"file": item.name, "valid_until": valid_until.isoformat()})
    return result


def _check_library(library_dir: pathlib.Path, now: datetime, max_age_days: int) -> dict[str, Any]:
    snapshot = latest_library_snapshot(library_dir)
    if snapshot is None:
        return {"present": False, "snapshot": None, "age_days": None, "stale": True, "sources": {}}
    info: dict[str, Any] = {
        "present": True,
        "snapshot": snapshot.name,
        "path": str(snapshot),
        "age_days": None,
        "stale": False,
        "sources": {},
    }
    meta_path = snapshot / "snapshot.json"
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            meta = {}
        downloaded_at = _parse_iso_datetime(meta.get("downloaded_at"))
        if downloaded_at:
            age_days = round((now - downloaded_at).total_seconds() / 86400, 1)
            info["downloaded_at"] = downloaded_at.isoformat()
            info["age_days"] = age_days
            info["stale"] = age_days > max_age_days
        sources = meta.get("sources")
        if isinstance(sources, dict):
            for name, details in sources.items():
                if isinstance(details, dict):
                    as_of = details.get("as_of")
                    if not as_of and isinstance(details.get("pages"), list):
                        page_dates = [
                            str(p["as_of"])
                            for p in details["pages"]
                            if isinstance(p, dict) and p.get("as_of")
                        ]
                        if page_dates:
                            as_of = max(page_dates)
                    info["sources"][name] = {
                        "as_of": as_of,
                        "size_bytes": details.get("size_bytes"),
                        "sha256": details.get("sha256"),
                    }
    else:
        for child in sorted(snapshot.iterdir()):
            if child.is_file():
                info["sources"][child.name] = {"size_bytes": child.stat().st_size}
    return info


def _check_chat_history_index(chat_dir: pathlib.Path) -> dict[str, Any]:
    index_path = chat_dir / "INDEX.md"
    if not index_path.is_file():
        return {"index_present": False, "encoding_ok": True, "replacement_chars": 0}
    text = index_path.read_text(encoding="utf-8", errors="replace")
    bad_count = text.count("\ufffd")
    return {
        "index_present": True,
        "encoding_ok": bad_count == 0,
        "replacement_chars": bad_count,
    }


def validate_workspace(
    repository_root: pathlib.Path | str | None = None,
    *,
    max_catalog_age_days: int = 7,
) -> dict[str, Any]:
    """Valida el estado completo del workspace configurado y sus artefactos operativos."""
    ws = resolve_workspace(repository_root, require_config=True)
    if ws is None:
        raise ValueError("El workspace no pudo resolverse.")
    now = datetime.now(timezone.utc)
    warnings: list[str] = []
    errors: list[str] = []

    folder_status: dict[str, dict[str, Any]] = {}
    for key, path in ws.folder_map().items():
        exists = path.is_dir()
        count = sum(1 for _ in path.iterdir()) if exists else 0
        folder_status[key] = {"path": str(path), "name": path.name, "exists": exists, "items": count}
        if not exists:
            errors.append(f"Falta la carpeta del workspace: {path}")

    auth_status = _check_authorizations(ws.authorizations, now)
    if auth_status["invalid"]:
        errors.append(f"Autorizaciones JSON inválidas: {', '.join(auth_status['invalid'])}")
    if auth_status["expired"] and not auth_status["active"]:
        warnings.append("Todas las autorizaciones JSON registradas están vencidas.")

    library_status = _check_library(ws.library, now, max_catalog_age_days)
    if not library_status["present"]:
        warnings.append(f"No hay snapshots locales en la biblioteca: {ws.library}")
    elif library_status["stale"]:
        warnings.append(
            f"El snapshot local de catálogos ({library_status['snapshot']}) tiene {library_status['age_days']} días "
            f"(umbral: {max_catalog_age_days})."
        )

    cache_present = ws.cache_file.is_file()
    intel_db_present = ws.intel_db.is_file()
    if not intel_db_present:
        warnings.append(f"Aún no existe la base SQLite de inteligencia local: {ws.intel_db}")

    history_status = _check_chat_history_index(ws.chat_history)
    if history_status["index_present"] and not history_status["encoding_ok"]:
        warnings.append("INDEX.md del historial de chats contiene caracteres de reemplazo UTF-8.")

    status = "invalid" if errors else ("ok_with_warnings" if warnings else "ok")
    return {
        "status": status,
        "checked_at": now.isoformat(),
        "workspace": ws.as_dict(),
        "folders": folder_status,
        "authorizations": auth_status,
        "cache": {"file": str(ws.cache_file), "exists": cache_present},
        "library": library_status,
        "intel_db": {"path": str(ws.intel_db), "exists": intel_db_present},
        "chat_history": history_status,
        "errors": errors,
        "warnings": warnings,
    }
