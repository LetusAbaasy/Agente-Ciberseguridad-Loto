"""Dominio de parsers clásicos de red, escáneres de vulnerabilidades y normalización."""
from __future__ import annotations

from ._import_parsers_impl import FORMATS, ImportParserError, convert_severity, cvss_v31_base_score, protect_text

__all__ = [
    "FORMATS",
    "ImportParserError",
    "convert_severity",
    "cvss_v31_base_score",
    "protect_text",
]
