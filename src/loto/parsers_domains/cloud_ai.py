"""Dominio de parsers modernos: Cloud, contenedores, SAST, auditoría e IA."""
from __future__ import annotations

from ..modern_parsers import (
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

__all__ = [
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
]
