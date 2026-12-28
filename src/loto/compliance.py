"""Evaluador offline de controles GRC (NIST CSF 2.0, ISO 27001:2022, CIS v8, PCI DSS 4.0.1, Ley 1581)."""
from __future__ import annotations

import json
import pathlib
from typing import Any

_BUILTIN_FRAMEWORKS: dict[str, dict[str, Any]] = {
    "nist-csf-2.0": {
        "name": "NIST Cybersecurity Framework 2.0",
        "controls": [
            {"id": "GV.OC-01", "title": "Organizational context & risk appetite", "keywords": ["governance", "policy", "owner", "sla"], "cwes": []},
            {"id": "ID.AM-01", "title": "Asset inventory maintained", "keywords": ["inventory", "asset", "unmanaged", "shadow"], "cwes": ["CWE-200"]},
            {"id": "ID.RA-01", "title": "Vulnerabilities identified and recorded", "keywords": ["cve", "vulnerability", "outdated", "patch", "kev"], "cwes": ["CWE-1104", "CWE-1395"]},
            {"id": "PR.AA-01", "title": "Identities and credentials managed", "keywords": ["auth", "credential", "password", "secret", "token", "mfa", "rbac", "iam"], "cwes": ["CWE-287", "CWE-306", "CWE-798", "CWE-522"]},
            {"id": "PR.DS-01", "title": "Data-at-rest and in-transit protection", "keywords": ["encryption", "tls", "ssl", "crypto", "plaintext", "cipher"], "cwes": ["CWE-311", "CWE-319", "CWE-326", "CWE-327"]},
            {"id": "PR.PS-01", "title": "Configuration and secure coding practices", "keywords": ["injection", "sqli", "xss", "ssrf", "rce", "misconfiguration", "csrf", "traversal"], "cwes": ["CWE-79", "CWE-89", "CWE-94", "CWE-918", "CWE-22", "CWE-352"]},
            {"id": "DE.CM-01", "title": "Networks and services monitored", "keywords": ["logging", "audit", "monitoring", "alert", "siem", "telemetry"], "cwes": ["CWE-778", "CWE-532"]},
            {"id": "RS.MA-01", "title": "Incident response management", "keywords": ["incident", "malware", "compromise", "exfiltration", "ransomware"], "cwes": []},
        ],
    },
    "iso-27001-2022": {
        "name": "ISO/IEC 27001:2022 Annex A",
        "controls": [
            {"id": "A.5.1", "title": "Policies for information security", "keywords": ["policy", "governance", "compliance"], "cwes": []},
            {"id": "A.5.15", "title": "Access control", "keywords": ["access", "rbac", "iam", "privilege", "idor", "authorization"], "cwes": ["CWE-284", "CWE-285", "CWE-639", "CWE-862"]},
            {"id": "A.8.8", "title": "Management of technical vulnerabilities", "keywords": ["cve", "patch", "outdated", "dependency", "kev", "vulnerability"], "cwes": ["CWE-1104", "CWE-1395"]},
            {"id": "A.8.9", "title": "Configuration management", "keywords": ["misconfiguration", "default", "hardening", "header", "cors"], "cwes": ["CWE-16", "CWE-276", "CWE-942"]},
            {"id": "A.8.15", "title": "Logging", "keywords": ["log", "audit", "telemetry", "monitoring"], "cwes": ["CWE-778"]},
            {"id": "A.8.24", "title": "Use of cryptography", "keywords": ["crypto", "tls", "ssl", "hash", "encryption", "secret", "key"], "cwes": ["CWE-326", "CWE-327", "CWE-328", "CWE-798"]},
            {"id": "A.8.28", "title": "Secure coding", "keywords": ["xss", "sqli", "injection", "ssrf", "deserialization", "rce"], "cwes": ["CWE-79", "CWE-89", "CWE-78", "CWE-502", "CWE-918"]},
        ],
    },
    "cis-v8": {
        "name": "CIS Controls v8",
        "controls": [
            {"id": "CIS-1", "title": "Inventory and Control of Enterprise Assets", "keywords": ["asset", "inventory", "host", "unmanaged"], "cwes": []},
            {"id": "CIS-3", "title": "Data Protection", "keywords": ["secret", "pii", "data", "leak", "exposure", "encryption"], "cwes": ["CWE-200", "CWE-311", "CWE-532"]},
            {"id": "CIS-4", "title": "Secure Configuration of Enterprise Assets and Software", "keywords": ["misconfiguration", "hardening", "default", "tls", "terraform", "kubernetes"], "cwes": ["CWE-16", "CWE-276"]},
            {"id": "CIS-5", "title": "Account Management", "keywords": ["account", "password", "auth", "mfa", "credential"], "cwes": ["CWE-287", "CWE-521", "CWE-798"]},
            {"id": "CIS-6", "title": "Access Control Management", "keywords": ["rbac", "iam", "privilege", "access", "authorization"], "cwes": ["CWE-284", "CWE-285", "CWE-862"]},
            {"id": "CIS-7", "title": "Continuous Vulnerability Management", "keywords": ["cve", "patch", "kev", "vulnerability", "outdated"], "cwes": ["CWE-1104"]},
            {"id": "CIS-8", "title": "Audit Log Management", "keywords": ["log", "audit", "monitoring", "cloudtrail"], "cwes": ["CWE-778"]},
            {"id": "CIS-16", "title": "Application Software Security", "keywords": ["xss", "sqli", "injection", "api", "ssrf", "owasp"], "cwes": ["CWE-79", "CWE-89", "CWE-918"]},
        ],
    },
    "pci-dss-4.0.1": {
        "name": "PCI DSS v4.0.1",
        "controls": [
            {"id": "Req-2", "title": "Apply Secure Configurations to All System Components", "keywords": ["misconfiguration", "default", "hardening", "vendor"], "cwes": ["CWE-16", "CWE-798"]},
            {"id": "Req-3", "title": "Protect Stored Account Data", "keywords": ["pan", "card", "encryption", "storage", "plaintext"], "cwes": ["CWE-311", "CWE-312", "CWE-327"]},
            {"id": "Req-4", "title": "Protect Cardholder Data with Strong Cryptography During Transmission", "keywords": ["tls", "ssl", "https", "certificate", "cipher"], "cwes": ["CWE-319", "CWE-326"]},
            {"id": "Req-6", "title": "Develop and Maintain Secure Systems and Software", "keywords": ["cve", "patch", "xss", "sqli", "injection", "owasp", "dependency"], "cwes": ["CWE-79", "CWE-89", "CWE-78", "CWE-1104"]},
            {"id": "Req-8", "title": "Identify Users and Authenticate Access", "keywords": ["auth", "password", "mfa", "session", "token"], "cwes": ["CWE-287", "CWE-384", "CWE-798"]},
            {"id": "Req-10", "title": "Log and Monitor All Access to System Components", "keywords": ["log", "audit", "monitoring", "siem"], "cwes": ["CWE-778"]},
        ],
    },
    "ley-1581-co": {
        "name": "Ley 1581 de 2012 (Colombia - Protección de Datos Personales)",
        "controls": [
            {"id": "Art-17-d", "title": "Conservar la información bajo condiciones de seguridad", "keywords": ["encryption", "tls", "leak", "exposure", "misconfiguration", "access"], "cwes": ["CWE-200", "CWE-311", "CWE-284"]},
            {"id": "Art-17-e", "title": "Garantizar acceso solo a personas autorizadas", "keywords": ["auth", "rbac", "iam", "idor", "credential", "secret"], "cwes": ["CWE-287", "CWE-639", "CWE-798", "CWE-862"]},
            {"id": "Art-17-n", "title": "Informar violaciones de códigos de seguridad", "keywords": ["logging", "audit", "incident", "breach", "exfiltration", "monitoring"], "cwes": ["CWE-778"]},
            {"id": "Art-18-f", "title": "Adoptar medidas para evitar adulteración o pérdida", "keywords": ["integrity", "sqli", "injection", "rce", "patch", "cve"], "cwes": ["CWE-89", "CWE-78", "CWE-1104"]},
        ],
    },
}

_SEVERITY_WEIGHT: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
    "informational": 0,
    "not_determined": 0,
}


def list_builtin_frameworks() -> list[dict[str, Any]]:
    """Lista los marcos GRC integrados disponibles offline."""
    return [
        {"id": key, "name": val["name"], "control_count": len(val["controls"])}
        for key, val in _BUILTIN_FRAMEWORKS.items()
    ]


def _load_framework(framework: str) -> tuple[str, dict[str, Any]]:
    key = framework.strip().lower()
    if key in _BUILTIN_FRAMEWORKS:
        return key, _BUILTIN_FRAMEWORKS[key]
    candidate = pathlib.Path(framework)
    if candidate.is_file():
        data = json.loads(candidate.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or not isinstance(data.get("controls"), list):
            raise ValueError("El archivo de marco debe ser un objeto JSON con la lista 'controls'.")
        return str(data.get("id") or candidate.stem), data
    available = ", ".join(sorted(_BUILTIN_FRAMEWORKS))
    raise ValueError(f"Marco GRC no soportado: '{framework}'. Disponibles: {available} o ruta JSON.")


def _extract_finding_signals(finding: dict[str, Any]) -> tuple[str, set[str]]:
    parts = [
        str(finding.get("title") or ""),
        str(finding.get("description") or ""),
        str(finding.get("category") or ""),
        str(finding.get("rule_id") or ""),
        str(finding.get("origin") or ""),
        str(finding.get("recommendation") or finding.get("remediation") or ""),
    ]
    cwes: set[str] = set()
    raw_cwe = finding.get("cwe") or finding.get("cwes") or []
    if isinstance(raw_cwe, str):
        cwes.add(raw_cwe.strip().upper())
    elif isinstance(raw_cwe, list):
        for item in raw_cwe:
            if isinstance(item, str) and item.strip():
                cwes.add(item.strip().upper())
            elif isinstance(item, dict) and item.get("id"):
                cwes.add(str(item["id"]).strip().upper())
    return " ".join(parts).lower(), cwes


def _maturity_from_findings(matched: list[dict[str, Any]]) -> float:
    if not matched:
        return 5.0
    max_w = max(_SEVERITY_WEIGHT.get(str(f.get("severity") or "").lower(), 0) for f in matched)
    if max_w >= 4:
        return 1.0
    if max_w == 3:
        return 2.0
    if max_w == 2:
        return 3.0
    if max_w == 1:
        return 4.0
    return 4.5


def evaluate_compliance(doc: dict[str, Any], framework: str = "nist-csf-2.0") -> dict[str, Any]:
    """Cruza hallazgos de un assessment contra un marco GRC y calcula brechas y madurez."""
    fw_id, fw = _load_framework(framework)
    findings = [f for f in doc.get("findings", []) if isinstance(f, dict)]
    controls = fw["controls"]

    control_results: list[dict[str, Any]] = []
    unmapped: list[str] = []
    mapped_ids: set[str] = set()

    prepared = [(f, *_extract_finding_signals(f)) for f in findings]

    for ctrl in controls:
        ctrl_id = str(ctrl.get("id") or "")
        title = str(ctrl.get("title") or "")
        keywords = [str(k).lower() for k in ctrl.get("keywords", []) if str(k).strip()]
        ctrl_cwes = {str(c).upper() for c in ctrl.get("cwes", []) if str(c).strip()}

        matched: list[dict[str, Any]] = []
        for f, text, f_cwes in prepared:
            if (ctrl_cwes and (ctrl_cwes & f_cwes)) or any(kw in text for kw in keywords):
                matched.append(f)
                fid = str(f.get("finding_id") or "")
                if fid:
                    mapped_ids.add(fid)

        status = "compliant_no_findings" if not matched else "gap_detected"
        maturity = _maturity_from_findings(matched)
        control_results.append({
            "control_id": ctrl_id,
            "title": title,
            "status": status,
            "finding_count": len(matched),
            "finding_ids": [str(f.get("finding_id") or "") for f in matched if f.get("finding_id")],
            "max_severity": (
                max(
                    (str(f.get("severity") or "info").lower() for f in matched),
                    key=lambda s: _SEVERITY_WEIGHT.get(s, 0),
                )
                if matched
                else "none"
            ),
            "maturity_score": maturity,
        })

    for f in findings:
        fid = str(f.get("finding_id") or "")
        if fid and fid not in mapped_ids:
            unmapped.append(fid)

    total = len(control_results)
    without_gaps = sum(1 for c in control_results if c["status"] == "compliant_no_findings")
    with_gaps = total - without_gaps
    avg_maturity = round(sum(float(c["maturity_score"]) for c in control_results) / total, 2) if total else 0.0
    coverage_pct = round((without_gaps / total) * 100.0, 1) if total else 0.0

    action_plan = sorted(
        [c for c in control_results if c["status"] == "gap_detected"],
        key=lambda c: (-_SEVERITY_WEIGHT.get(str(c["max_severity"]), 0), -int(c["finding_count"]), str(c["control_id"])),
    )

    return {
        "framework_id": fw_id,
        "framework_name": str(fw.get("name") or fw_id),
        "total_controls": total,
        "controls_without_gaps": without_gaps,
        "controls_with_gaps": with_gaps,
        "coverage_percent": coverage_pct,
        "maturity_score": avg_maturity,
        "unmapped_finding_ids": unmapped,
        "controls": control_results,
        "action_plan": action_plan,
        "disclaimer": "Evaluación heurística basada únicamente en hallazgos locales; no certifica cumplimiento formal.",
    }
