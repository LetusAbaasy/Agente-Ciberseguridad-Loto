"""Plantillas declarativas de integraciones externas, deshabilitadas por defecto."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .privacy import minimize, request_external

DEFAULT_CACHE_PATH = Path(".loto-local") / "cache" / "indicator-cache.json"
DEFAULT_CACHE_TTL_SECONDS = 86_400

CONNECTORS: dict[str, dict[str, Any]] = {
    "virustotal": {"destination": "api.virustotal.com", "data": "minimized-indicator-only", "classification": "Pública", "approval": "required", "enabled": False},
    "shodan": {"destination": "api.shodan.io", "data": "minimized-indicator-only", "classification": "Pública", "approval": "required", "enabled": False},
    "github-advisories": {"destination": "api.github.com", "data": "package-and-version-only", "classification": "Pública", "approval": "required", "enabled": False},
    "wazuh": {"destination": "configured-private-endpoint", "data": "explicitly-selected-alert-fields", "classification": "Interna", "approval": "required", "enabled": False},
    "abuseipdb": {"destination": "api.abuseipdb.com", "data": "minimized-ip-only", "classification": "Pública", "approval": "required", "enabled": False},
    "misp": {"destination": "configured-private-endpoint", "data": "minimized-indicator-only", "classification": "Interna", "approval": "required", "enabled": False},
    "otx": {"destination": "otx.alienvault.com", "data": "minimized-indicator-only", "classification": "Pública", "approval": "required", "enabled": False},
    "urlhaus": {"destination": "urlhaus-api.abuse.ch", "data": "minimized-url-or-hash-only", "classification": "Pública", "approval": "required", "enabled": False},
    "malwarebazaar": {"destination": "mb-api.abuse.ch", "data": "minimized-file-hash-only", "classification": "Pública", "approval": "required", "enabled": False},
}


def _coerce_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _cache_key(connector_name: str, indicator: str, classification: str, destination: str) -> str:
    payload = json.dumps(
        {
            "connector": connector_name.strip().lower(),
            "indicator": minimize(indicator).strip().lower(),
            "classification": classification.strip(),
            "destination": destination.strip().lower(),
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".loto-cache-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(raw)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class IndicatorCache:
    """Caché local en disco con TTL para evitar repetir consultas de indicadores ya resueltos."""

    def __init__(self, path: str | Path = DEFAULT_CACHE_PATH, ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS) -> None:
        if ttl_seconds <= 0:
            raise ValueError("El TTL de la caché debe ser mayor que 0 segundos.")
        self.path = Path(path)
        self.ttl_seconds = int(ttl_seconds)

    def _load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"schema_version": "1.0", "entries": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            return {"schema_version": "1.0", "entries": {}}
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            return {"schema_version": "1.0", "entries": {}}
        return data

    def _save(self, data: dict[str, Any]) -> None:
        _atomic_write_json(self.path, data)

    def get(
        self,
        connector_name: str,
        indicator: str,
        *,
        classification: str = "Pública",
        destination: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        template = connector(connector_name)
        selected_destination = destination or template["destination"]
        key = _cache_key(connector_name, indicator, classification, selected_destination)
        data = self._load()
        entry = data["entries"].get(key)
        if not isinstance(entry, dict):
            return None
        current = _coerce_now(now)
        expires_epoch = entry.get("epoch_expires")
        if not isinstance(expires_epoch, (int, float)) or current.timestamp() >= float(expires_epoch):
            return None
        return dict(entry)

    def set(
        self,
        connector_name: str,
        indicator: str,
        result: Mapping[str, Any],
        *,
        classification: str = "Pública",
        destination: str | None = None,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        template = connector(connector_name)
        selected_destination = destination or template["destination"]
        ttl = self.ttl_seconds if ttl_seconds is None else int(ttl_seconds)
        if ttl <= 0:
            raise ValueError("El TTL de la caché debe ser mayor que 0 segundos.")
        current = _coerce_now(now)
        expires = current + timedelta(seconds=ttl)
        key = _cache_key(connector_name, indicator, classification, selected_destination)
        entry: dict[str, Any] = {
            "connector": connector_name,
            "indicator": minimize(indicator),
            "classification": classification,
            "destination": selected_destination,
            "cached_at": current.isoformat(),
            "expires_at": expires.isoformat(),
            "epoch_expires": expires.timestamp(),
            "ttl_seconds": ttl,
            "result": dict(result),
        }
        data = self._load()
        data["schema_version"] = "1.0"
        data["entries"][key] = entry
        self._save(data)
        return dict(entry)

    def purge_expired(self, now: datetime | None = None) -> int:
        current_ts = _coerce_now(now).timestamp()
        data = self._load()
        entries = data["entries"]
        expired_keys = [
            key
            for key, entry in entries.items()
            if not isinstance(entry, dict)
            or not isinstance(entry.get("epoch_expires"), (int, float))
            or current_ts >= float(entry["epoch_expires"])
        ]
        if not expired_keys:
            return 0
        for key in expired_keys:
            entries.pop(key, None)
        self._save(data)
        return len(expired_keys)

    def stats(self, now: datetime | None = None) -> dict[str, Any]:
        current_ts = _coerce_now(now).timestamp()
        data = self._load()
        entries = data["entries"]
        valid = 0
        expired = 0
        for entry in entries.values():
            expires_epoch = entry.get("epoch_expires") if isinstance(entry, dict) else None
            if isinstance(expires_epoch, (int, float)) and current_ts < float(expires_epoch):
                valid += 1
            else:
                expired += 1
        return {
            "status": "ready",
            "path": self.path.as_posix(),
            "exists": self.path.is_file(),
            "default_ttl_seconds": self.ttl_seconds,
            "total_entries": len(entries),
            "valid_entries": valid,
            "expired_entries": expired,
            "network_used": False,
        }


def connector(name: str) -> dict[str, Any]:
    if name not in CONNECTORS:
        raise ValueError(f"Conector no soportado: {name}")
    return {"name": name, **CONNECTORS[name], "allowed_destinations": [CONNECTORS[name]["destination"]], "network_used": False, "host_hook_scope": ["web_fetch when the host executes it"], "not_intercepted": ["shell", "processes", "other MCP", "other tools"], "public_provenance_from_url_syntax": False}


def request(
    name: str,
    indicator: str,
    classification: str,
    destination: str | None = None,
    approved: bool = False,
    retention: str = "not-defined",
    secure_channel: bool = False,
    audit_output: str | None = None,
    *,
    approval: Mapping[str, Any] | None = None,
    identity: str | None = None,
    case: str | None = None,
    case_id: str | None = None,
    scope: Any = None,
    now: Any = None,
    cache_path: str | Path | None = None,
    cache_ttl: int = DEFAULT_CACHE_TTL_SECONDS,
    use_cache: bool = True,
) -> dict[str, Any]:
    template = connector(name)
    if not indicator.strip():
        raise ValueError("El indicador no puede estar vacío.")
    selected_destination = destination or template["destination"]
    cache = IndicatorCache(cache_path, ttl_seconds=cache_ttl) if cache_path is not None else None
    if cache is not None and use_cache:
        cached = cache.get(
            name,
            indicator,
            classification=classification,
            destination=selected_destination,
            now=now if isinstance(now, datetime) else None,
        )
        if cached is not None:
            hit = dict(cached.get("result") or {})
            hit.update(
                {
                    "connector": name,
                    "cache_hit": True,
                    "cached_at": cached["cached_at"],
                    "expires_at": cached["expires_at"],
                    "cache_path": cache.path.as_posix(),
                    "network_used": False,
                }
            )
            return hit

    result = request_external(
        indicator=indicator,
        destination=selected_destination,
        purpose=f"consulta del conector {name}",
        classification=classification,
        approved=approved,
        secure_channel=secure_channel,
        retention=retention,
        audit_path=Path(audit_output) if audit_output else None,
        approval=approval,
        identity=identity,
        case=case,
        case_id=case_id,
        scope=scope,
        allowed_destinations=[template["destination"]],
        now=now,
    )
    result["connector"] = name
    result["cache_hit"] = False
    if cache is not None and use_cache and result.get("status") == "ready-not-executed":
        saved = cache.set(
            name,
            indicator,
            result,
            classification=classification,
            destination=selected_destination,
            ttl_seconds=cache_ttl,
            now=now if isinstance(now, datetime) else None,
        )
        result["cached_at"] = saved["cached_at"]
        result["expires_at"] = saved["expires_at"]
        result["cache_path"] = cache.path.as_posix()
    return result
