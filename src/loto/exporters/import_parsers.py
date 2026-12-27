"""Submódulo real de parsers de importación bajo `loto.exporters`."""
from __future__ import annotations

from ..bloodhound_ingest import ingest_bloodhound_into_assessment, load_bloodhound_bundle
from ..assessment_import import import_file
from ..import_parsers import FORMATS, ImportParserError
from ..modern_parsers import (
    deduplicate_findings,
    detect_and_parse_modern,
    parse_grype_json,
    parse_prowler_json,
    parse_semgrep_json,
)

SUPPORTED_FORMATS = set(FORMATS) | {"gitleaks", "checkov"}

__all__ = [
    "ImportParserError",
    "SUPPORTED_FORMATS",
    "deduplicate_findings",
    "detect_and_parse_modern",
    "import_file",
    "ingest_bloodhound_into_assessment",
    "load_bloodhound_bundle",
    "parse_grype_json",
    "parse_prowler_json",
    "parse_semgrep_json",
]
