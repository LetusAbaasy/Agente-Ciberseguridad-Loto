"""Fachada de compatibilidad: la implementación real vive en `.parsers_domains._import_parsers_impl`."""
from __future__ import annotations

from .parsers_domains._import_parsers_impl import (
    DEFAULT_MAX_RECORDS,
    FORMATS,
    MAX_ARCHIVE_ENTRIES,
    MAX_ARCHIVE_UNCOMPRESSED,
    MAX_INPUT_BYTES,
    MAX_MIME_PARTS,
    MAX_PCAP_PACKETS,
    MAX_STREAM_DECOMPRESSED,
    MAX_XML_DEPTH,
    ImportParserError,
    _Collector,
    convert_severity,
    cvss_v31_base_score,
    parse_input,
    protect_text,
)

__all__ = [
    "DEFAULT_MAX_RECORDS",
    "FORMATS",
    "MAX_ARCHIVE_ENTRIES",
    "MAX_ARCHIVE_UNCOMPRESSED",
    "MAX_INPUT_BYTES",
    "MAX_MIME_PARTS",
    "MAX_PCAP_PACKETS",
    "MAX_STREAM_DECOMPRESSED",
    "MAX_XML_DEPTH",
    "ImportParserError",
    "_Collector",
    "convert_severity",
    "cvss_v31_base_score",
    "parse_input",
    "protect_text",
]
