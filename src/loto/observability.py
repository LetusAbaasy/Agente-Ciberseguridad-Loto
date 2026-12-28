"""Logging JSONL local con redacción, integridad encadenada y retención."""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any, TextIO

_SENSITIVE = re.compile(r"password|passwd|token|secret|api[_-]?key|authorization|cookie|credential", re.IGNORECASE)
_GENESIS = "0" * 64


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): "[REDACTED]" if _SENSITIVE.search(str(key)) else redact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _last_hash(stream: TextIO) -> str:
    stream.seek(0)
    previous = _GENESIS
    for line in stream:
        if line.strip():
            previous = json.loads(line)["hash"]
    stream.seek(0, 2)
    return previous


def write_event(stream: TextIO, event: str, **fields: Any) -> None:
    previous = _last_hash(stream) if stream.seekable() else _GENESIS
    payload = {"timestamp": datetime.now(timezone.utc).isoformat(), "event": event, **redact(fields), "previous_hash": previous}
    payload["hash"] = _digest(payload)
    stream.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    stream.flush()


def append_event(path: pathlib.Path, event: str, **fields: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8", newline="\n") as stream:
        write_event(stream, event, **fields)


def verify_audit(path: pathlib.Path) -> dict[str, Any]:
    previous = _GENESIS
    count = 0
    errors: list[str] = []
    if not path.is_file():
        return {"status": "missing", "events": 0, "errors": ["audit-not-found"]}
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
            expected = payload.pop("hash")
            if payload.get("previous_hash") != previous or _digest(payload) != expected:
                errors.append(f"line:{number}")
            previous = expected
            count += 1
        except (ValueError, KeyError, TypeError):
            errors.append(f"line:{number}")
    return {"status": "verified" if not errors else "failed", "events": count, "errors": errors}


def purge_audit(path: pathlib.Path, retention_days: int, now: datetime | None = None) -> dict[str, Any]:
    if retention_days < 1:
        raise ValueError("retention_days debe ser mayor que cero")
    if not path.is_file():
        return {"status": "missing", "removed": 0, "retention_days": retention_days}
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=retention_days)
    kept: list[dict[str, Any]] = []
    removed = 0
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        try:
            item = json.loads(line)
            timestamp = datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
            if timestamp < cutoff:
                removed += 1
            else:
                kept.append(item)
        except (ValueError, KeyError, TypeError):
            kept.append({"event": "invalid-record", "raw": line, "timestamp": datetime.now(timezone.utc).isoformat()})
    previous = _GENESIS
    output: list[str] = []
    for item in kept:
        item.pop("hash", None)
        item["previous_hash"] = previous
        item["hash"] = _digest(item)
        previous = item["hash"]
        output.append(json.dumps(item, ensure_ascii=False, separators=(",", ":")))
    path.write_text("\n".join(output) + ("\n" if output else ""), encoding="utf-8")
    return {"status": "purged", "removed": removed, "retention_days": retention_days}
