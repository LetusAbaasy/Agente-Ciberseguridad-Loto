"""Subpaquete modular de parsers por dominio (clásicos, Cloud, contenedores e IA)."""
from __future__ import annotations

from .cloud_ai import (
    deduplicate_findings,
    detect_and_parse_modern,
    parse_cloudtrail_json,
    parse_codeql_dependabot_sarif,
    parse_grype_json,
    parse_k8s_audit_log,
    parse_llm_redteam_report,
    parse_osv_scanner_json,
    parse_prowler_json,
    parse_semgrep_json,
    parse_terraform_plan_json,
)
from .network_vuln import FORMATS, ImportParserError, convert_severity, cvss_v31_base_score, protect_text

__all__ = [
    "FORMATS",
    "ImportParserError",
    "convert_severity",
    "cvss_v31_base_score",
    "deduplicate_findings",
    "detect_and_parse_modern",
    "parse_cloudtrail_json",
    "parse_codeql_dependabot_sarif",
    "parse_grype_json",
    "parse_k8s_audit_log",
    "parse_llm_redteam_report",
    "parse_osv_scanner_json",
    "parse_prowler_json",
    "parse_semgrep_json",
    "parse_terraform_plan_json",
    "protect_text",
]
