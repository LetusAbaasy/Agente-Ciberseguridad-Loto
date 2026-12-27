"""Detector offline de posibles errores de codificación (UTF-8 / mojibake / '?' en palabras)."""
from __future__ import annotations

import pathlib
import re
from typing import Any

_BAD_Q_RE = re.compile(r"[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]\?[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]|\s\?[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]")
_MOJIBAKE_RE = re.compile(r"Ã[¡-¿]|Â[¡-¿]|â€|\ufffd")


def detect_encoding_issues(text: str, *, max_samples: int = 10) -> dict[str, Any]:
    """Detecta signos '?' incrustados en palabras y secuencias comunes de mojibake UTF-8."""
    q_hits = _BAD_Q_RE.findall(text)
    moji_hits = _MOJIBAKE_RE.findall(text)
    samples: list[str] = []
    for line in text.splitlines():
        if _BAD_Q_RE.search(line) or _MOJIBAKE_RE.search(line):
            cleaned = line.strip()
            if cleaned and cleaned not in samples:
                samples.append(cleaned[:140])
            if len(samples) >= max_samples:
                break
    return {
        "has_issues": bool(q_hits or moji_hits),
        "question_mark_in_words_count": len(q_hits),
        "mojibake_count": len(moji_hits),
        "samples": samples,
    }


def scan_file_encoding(path: pathlib.Path, *, max_samples: int = 10) -> dict[str, Any]:
    """Lee un archivo como UTF-8 y reporta errores de decodificación o corrupción textual."""
    resolved = path.resolve()
    try:
        content = resolved.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        return {
            "path": resolved.as_posix(),
            "valid_utf8": False,
            "error": str(exc),
            "has_issues": True,
            "question_mark_in_words_count": 0,
            "mojibake_count": 0,
            "samples": [],
        }
    report = detect_encoding_issues(content, max_samples=max_samples)
    report["path"] = resolved.as_posix()
    report["valid_utf8"] = True
    return report
