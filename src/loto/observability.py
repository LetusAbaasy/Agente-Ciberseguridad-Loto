"""Logging JSONL local con redacción defensiva de campos sensibles."""
from __future__ import annotations

import json
import pathlib
import re
from datetime import datetime, timezone
from typing import Any, TextIO

_SENSITIVE = re.compile(r"password|passwd|token|secret|api[_-]?key|authorization|cookie|credential", re.I)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): "[REDACTED]" if _SENSITIVE.search(str(key)) else redact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


def write_event(stream: TextIO, event: str, **fields: Any) -> None:
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **redact(fields),
    }
    stream.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    stream.flush()


def append_event(path: pathlib.Path, event: str, **fields: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        write_event(stream, event, **fields)
