"""Plantillas declarativas de integraciones externas y adaptador opt-in controlado."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

from .privacy import _canonical_destination, _is_global_ip, minimize, request_external

DEFAULT_CACHE_PATH = Path(".loto-local") / "cache" / "indicator-cache.json"
DEFAULT_CACHE_TTL_SECONDS = 86_400
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_PRIVATE_ENDPOINT_CONNECTORS = frozenset({"wazuh", "misp"})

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


@dataclass(frozen=True)
class TransportPolicy:
    """Política opt-in de ejecución controlada para conectores externos."""

    enabled: bool = False
    allowed_destinations: tuple[str, ...] = ()
    rate_limit_per_minute: int = 30
    max_retries: int = 3
    base_backoff_seconds: float = 0.5
    max_backoff_seconds: float = 30.0
    timeout_seconds: float = 10.0
    require_https: bool = True
    allow_private_destinations: bool = False

    def __post_init__(self) -> None:
        if self.rate_limit_per_minute <= 0:
            raise ValueError("rate_limit_per_minute debe ser mayor que 0.")
        if self.max_retries < 0:
            raise ValueError("max_retries no puede ser negativo.")
        if self.base_backoff_seconds < 0:
            raise ValueError("base_backoff_seconds no puede ser negativo.")
        if self.max_backoff_seconds < self.base_backoff_seconds:
            raise ValueError("max_backoff_seconds debe ser >= base_backoff_seconds.")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds debe ser mayor que 0.")


@dataclass(frozen=True)
class TransportResponse:
    """Respuesta normalizada del adaptador de transporte."""

    status_code: int
    body: str | bytes | Mapping[str, Any]
    headers: Mapping[str, str] = field(default_factory=dict)

    def as_payload(self) -> Any:
        if isinstance(self.body, Mapping):
            return dict(self.body)
        raw_text = self.body.decode("utf-8", errors="replace") if isinstance(self.body, (bytes, bytearray)) else str(self.body)
        stripped = raw_text.strip()
        if not stripped:
            return None
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return {"raw": stripped[:4096], "truncated": len(stripped) > 4096}

    def header(self, name: str) -> str | None:
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return None


class ConnectorTransport(Protocol):
    """Interfaz mínima para adaptadores de transporte reales o simulados."""

    def send(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 10.0,
    ) -> TransportResponse: ...


class DestinationRateLimiter:
    """Limitador de tasa por destino con ventana deslizante de 60 segundos."""

    def __init__(
        self,
        requests_per_minute: int = 30,
        *,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if requests_per_minute <= 0:
            raise ValueError("requests_per_minute debe ser mayor que 0.")
        if window_seconds <= 0:
            raise ValueError("window_seconds debe ser mayor que 0.")
        self.requests_per_minute = int(requests_per_minute)
        self.window_seconds = float(window_seconds)
        self._clock = clock
        self._sleeper = sleeper
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}

    def acquire(self, destination: str) -> float:
        key = destination.strip().lower()
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                bucket = self._events.setdefault(key, deque())
                cutoff = now - self.window_seconds
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if len(bucket) < self.requests_per_minute:
                    bucket.append(now)
                    return waited
                delay = max(0.0, (bucket[0] + self.window_seconds) - now)
            if delay > 0:
                self._sleeper(delay)
                waited += delay
            else:
                with self._lock:
                    bucket = self._events.setdefault(key, deque())
                    bucket.append(self._clock())
                    return waited


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Evita redirecciones automáticas hacia hosts fuera de la allowlist."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class UrllibTransport:
    """Adaptador HTTPS ligero basado en stdlib sin dependencias externas."""

    def __init__(self, *, require_https: bool = True) -> None:
        self.require_https = require_https
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def send(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 10.0,
    ) -> TransportResponse:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if self.require_https and scheme != "https":
            raise ValueError(f"Se requiere HTTPS para ejecutar consultas externas: {url}")
        if scheme not in {"http", "https"}:
            raise ValueError(f"Esquema no soportado: {scheme}")
        req = urllib.request.Request(
            url,
            data=body,
            headers=dict(headers or {}),
            method=method.upper(),
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw_headers = {str(k): str(v) for k, v in resp.headers.items()}
                return TransportResponse(
                    status_code=int(resp.getcode() or 200),
                    body=resp.read(),
                    headers=raw_headers,
                )
        except urllib.error.HTTPError as exc:
            raw_headers = {str(k): str(v) for k, v in (exc.headers.items() if exc.headers else ())}
            try:
                error_body = exc.read()
            except Exception:
                error_body = b""
            return TransportResponse(
                status_code=int(exc.code),
                body=error_body,
                headers=raw_headers,
            )


def _is_private_or_loopback_host(host: str) -> bool:
    clean = host.strip().rstrip(".").strip("[]").lower()
    if clean in {"localhost", "127.0.0.1", "::1"} or clean.endswith((".localhost", ".local", ".internal")):
        return True
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return not _is_global_ip(ip_obj)


def _build_connector_url(name: str, indicator: str, destination: str) -> str:
    clean_dest = destination.strip()
    base = clean_dest if "://" in clean_dest else f"https://{clean_dest}"
    parsed = urlsplit(base)
    host_netloc = parsed.netloc
    scheme = parsed.scheme.lower() or "https"
    encoded = quote(minimize(indicator), safe="")
    if name == "virustotal":
        return f"{scheme}://{host_netloc}/api/v3/search?query={encoded}"
    if name == "shodan":
        return f"{scheme}://{host_netloc}/shodan/host/{encoded}"
    if name == "github-advisories":
        return f"{scheme}://{host_netloc}/advisories?affects={encoded}"
    if name == "abuseipdb":
        return f"{scheme}://{host_netloc}/api/v2/check?ipAddress={encoded}"
    if name == "otx":
        return f"{scheme}://{host_netloc}/api/v1/indicators/export?q={encoded}"
    if name == "urlhaus":
        return f"{scheme}://{host_netloc}/v1/url/"
    if name == "malwarebazaar":
        return f"{scheme}://{host_netloc}/api/v1/"
    if name == "wazuh":
        return f"{scheme}://{host_netloc}/alerts?q={encoded}"
    if name == "misp":
        return f"{scheme}://{host_netloc}/attributes/restSearch"
    return f"{scheme}://{host_netloc}/"


def _build_connector_request(
    name: str,
    indicator: str,
    destination: str,
    *,
    api_key: str | None = None,
) -> tuple[str, str, dict[str, str], bytes | None]:
    """Construye (url, method, headers, body) para un conector usando el indicador minimizado."""
    url = _build_connector_url(name, indicator, destination)
    minimized = minimize(indicator)
    method = "GET"
    headers: dict[str, str] = {"Accept": "application/json"}
    body: bytes | None = None

    if name == "virustotal" and api_key:
        headers["x-apikey"] = api_key
    elif name == "shodan" and api_key:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}key={quote(api_key, safe='')}"
    elif name == "github-advisories":
        headers["Accept"] = "application/vnd.github+json"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    elif name == "abuseipdb" and api_key:
        headers["Key"] = api_key
    elif name == "otx" and api_key:
        headers["X-OTX-API-KEY"] = api_key
    elif name == "urlhaus":
        method = "POST"
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = f"url={quote(minimized, safe='')}".encode("utf-8")
        if api_key:
            headers["Auth-Key"] = api_key
    elif name == "malwarebazaar":
        method = "POST"
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = f"query=get_info&hash={quote(minimized, safe='')}".encode("utf-8")
        if api_key:
            headers["Auth-Key"] = api_key
    elif name == "misp":
        method = "POST"
        headers["Content-Type"] = "application/json"
        body = json.dumps({"value": minimized}, ensure_ascii=False).encode("utf-8")
        if api_key:
            headers["Authorization"] = api_key
    elif name == "wazuh" and api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    return url, method, headers, body


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        delay = float(value.strip())
    except ValueError:
        return None
    return max(0.0, delay)


def _compute_backoff(attempt: int, policy: TransportPolicy, retry_after: float | None = None) -> float:
    exponential = policy.base_backoff_seconds * (2 ** attempt)
    delay = max(exponential, retry_after) if retry_after is not None else exponential
    return min(policy.max_backoff_seconds, max(0.0, delay))


def _resolve_allowed_destinations(name: str, template: Mapping[str, Any], policy: TransportPolicy) -> list[str]:
    connector_default = str(template["destination"])
    if policy.allowed_destinations:
        policy_allowed = [_canonical_destination(item) for item in policy.allowed_destinations]
        policy_allowed = [item for item in policy_allowed if item]
        if name in _PRIVATE_ENDPOINT_CONNECTORS:
            return sorted(set(policy_allowed))
        canonical_default = _canonical_destination(connector_default)
        return [canonical_default] if canonical_default in policy_allowed else []
    canonical_default = _canonical_destination(connector_default)
    return [canonical_default] if canonical_default else []


def connector(name: str) -> dict[str, Any]:
    if name not in CONNECTORS:
        raise ValueError(f"Conector no soportado: {name}")
    return {
        "name": name,
        **CONNECTORS[name],
        "allowed_destinations": [CONNECTORS[name]["destination"]],
        "network_used": False,
        "host_hook_scope": ["web_fetch when the host executes it"],
        "not_intercepted": ["shell", "processes", "other MCP", "other tools"],
        "public_provenance_from_url_syntax": False,
    }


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
    signature_public_key: str | Path | None = None,
    require_signed_approval: bool = False,
    profile: str = "fast-triage",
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
        signature_public_key=Path(signature_public_key) if signature_public_key is not None else None,
        require_signature=require_signed_approval,
        profile=profile,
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


def execute_request(
    name: str,
    indicator: str,
    classification: str,
    destination: str | None = None,
    approved: bool = False,
    retention: str = "not-defined",
    secure_channel: bool = False,
    audit_output: str | None = None,
    *,
    policy: TransportPolicy | None = None,
    transport: ConnectorTransport | None = None,
    rate_limiter: DestinationRateLimiter | None = None,
    headers: Mapping[str, str] | None = None,
    method: str | None = None,
    body: bytes | None = None,
    api_key: str | None = None,
    approval: Mapping[str, Any] | None = None,
    identity: str | None = None,
    case: str | None = None,
    case_id: str | None = None,
    scope: Any = None,
    signature_public_key: str | Path | None = None,
    require_signed_approval: bool = False,
    profile: str = "fast-triage",
    now: datetime | None = None,
    cache_path: str | Path | None = None,
    cache_ttl: int = DEFAULT_CACHE_TTL_SECONDS,
    use_cache: bool = True,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Ejecución opt-in controlada con allowlist estricta, rate-limiting, backoff y caché TTL."""
    template = connector(name)
    if not indicator.strip():
        raise ValueError("El indicador no puede estar vacío.")
    active_policy = policy if policy is not None else TransportPolicy()
    selected_destination = destination or str(template["destination"])
    canonical_dest = _canonical_destination(selected_destination)

    cache = IndicatorCache(cache_path, ttl_seconds=cache_ttl) if cache_path is not None else None
    if cache is not None and use_cache:
        cached = cache.get(
            name,
            indicator,
            classification=classification,
            destination=selected_destination,
            now=now,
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

    allowed = _resolve_allowed_destinations(name, template, active_policy)
    gate = request_external(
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
        allowed_destinations=allowed if allowed else [str(template["destination"])],
        now=now,
        signature_public_key=Path(signature_public_key) if signature_public_key is not None else None,
        require_signature=require_signed_approval,
        profile=profile,
    )
    gate["connector"] = name
    gate["cache_hit"] = False
    gate["executed"] = False

    if gate.get("status") != "ready-not-executed":
        return gate

    if not active_policy.enabled:
        gate["reason"] = "transport-disabled"
        return gate

    if not canonical_dest or canonical_dest not in allowed:
        gate.update(
            {
                "status": "destination-not-allowlisted",
                "reason": "strict-allowlist-rejected",
                "network_used": False,
            }
        )
        return gate

    dest_host = canonical_dest.split(":", 1)[0]
    if not active_policy.allow_private_destinations and _is_private_or_loopback_host(dest_host):
        gate.update(
            {
                "status": "destination-blocked",
                "reason": "private-or-loopback-destination-blocked",
                "network_used": False,
            }
        )
        return gate

    built_url, built_method, built_headers, built_body = _build_connector_request(
        name,
        indicator,
        selected_destination,
        api_key=api_key,
    )
    target_url = built_url
    active_method = (method or built_method).upper()
    active_headers = dict(built_headers)
    if headers:
        active_headers.update(headers)
    active_body = body if body is not None else built_body
    if active_policy.require_https and urlsplit(target_url).scheme.lower() != "https":
        gate.update(
            {
                "status": "secure-channel-required",
                "reason": "https-required",
                "network_used": False,
            }
        )
        return gate

    active_limiter = rate_limiter or DestinationRateLimiter(
        requests_per_minute=active_policy.rate_limit_per_minute,
        sleeper=sleeper,
    )
    active_transport = transport or UrllibTransport(require_https=active_policy.require_https)

    attempts = 0
    backoff_waited = 0.0
    rate_limit_waited = 0.0
    last_error: str | None = None
    last_status_code: int | None = None

    for attempt in range(active_policy.max_retries + 1):
        attempts += 1
        rate_limit_waited += active_limiter.acquire(canonical_dest)
        try:
            response = active_transport.send(
                target_url,
                method=active_method,
                headers=active_headers,
                body=active_body,
                timeout=active_policy.timeout_seconds,
            )
            last_status_code = response.status_code
        except (TimeoutError, ConnectionError, urllib.error.URLError, OSError) as exc:
            last_error = str(exc)
            if attempt < active_policy.max_retries:
                delay = _compute_backoff(attempt, active_policy)
                if delay > 0:
                    sleeper(delay)
                    backoff_waited += delay
                continue
            break

        if 200 <= response.status_code < 300:
            outcome: dict[str, Any] = {
                **gate,
                "status": "executed",
                "result": "ok",
                "executed": True,
                "network_used": True,
                "target_url": target_url,
                "status_code": response.status_code,
                "data": response.as_payload(),
                "attempts": attempts,
                "rate_limit_seconds_waited": round(rate_limit_waited, 6),
                "backoff_seconds_waited": round(backoff_waited, 6),
            }
            if cache is not None and use_cache:
                saved = cache.set(
                    name,
                    indicator,
                    outcome,
                    classification=classification,
                    destination=selected_destination,
                    ttl_seconds=cache_ttl,
                    now=now,
                )
                outcome["cached_at"] = saved["cached_at"]
                outcome["expires_at"] = saved["expires_at"]
                outcome["cache_path"] = cache.path.as_posix()
            if audit_output:
                from .observability import append_event
                append_event(Path(audit_output), "external.executed", connector=name, destination=canonical_dest, status_code=response.status_code, attempts=attempts)
            return outcome

        last_error = f"HTTP {response.status_code}"
        if response.status_code in _RETRYABLE_STATUS_CODES and attempt < active_policy.max_retries:
            retry_after = _parse_retry_after(response.header("Retry-After"))
            delay = _compute_backoff(attempt, active_policy, retry_after=retry_after)
            if delay > 0:
                sleeper(delay)
                backoff_waited += delay
            continue
        break

    failure: dict[str, Any] = {
        **gate,
        "status": "transport-error",
        "result": "error",
        "executed": True,
        "network_used": True,
        "target_url": target_url,
        "status_code": last_status_code,
        "error": last_error or "unknown-transport-error",
        "attempts": attempts,
        "rate_limit_seconds_waited": round(rate_limit_waited, 6),
        "backoff_seconds_waited": round(backoff_waited, 6),
    }
    if audit_output:
        from .observability import append_event
        append_event(Path(audit_output), "external.error", connector=name, destination=canonical_dest, status_code=last_status_code, attempts=attempts, error=failure["error"])
    return failure
