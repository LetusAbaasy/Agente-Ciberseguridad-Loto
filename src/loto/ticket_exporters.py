"""Exportadores offline sanitizados de tickets para Jira (CSV), GitHub Issues (JSON/MD) y ServiceNow."""
from __future__ import annotations

import csv
import io
import json
import pathlib
from typing import Any

from .i18n import normalize_lang, t
from .sanitize import sanitize_text
from .vex import active_findings

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    clean, _ = sanitize_text(str(value if value is not None else ""))
    if clean and clean[0] in _CSV_FORMULA_PREFIXES:
        return "'" + clean
    return clean


def _finding_row(finding: dict[str, Any]) -> dict[str, str]:
    fid = str(finding.get("finding_id") or "")
    title = str(finding.get("title") or fid or "Loto finding")
    severity = str(finding.get("severity") or "medium").lower()
    owner = str(finding.get("owner") or finding.get("assignee") or "unassigned")

    ssvc = finding.get("ssvc")
    ssvc_decision = ""
    sla_due = ""
    if isinstance(ssvc, dict):
        ssvc_decision = str(ssvc.get("decision") or "")
        sla_due = str(ssvc.get("sla_due_date") or ssvc.get("due_date") or "")
    sla_due = sla_due or str(finding.get("sla_due_date") or "")

    asset_raw = finding.get("asset")
    if isinstance(asset_raw, dict):
        asset = str(asset_raw.get("hostname") or asset_raw.get("ip") or asset_raw.get("url") or asset_raw.get("asset_id") or "")
    else:
        asset = str(asset_raw or "")

    evidence_raw = finding.get("evidence") or []
    evidence = json.dumps(evidence_raw, ensure_ascii=False) if isinstance(evidence_raw, (list, dict)) else str(evidence_raw)
    recommendation = str(finding.get("recommendation") or finding.get("remediation") or "")

    clean_title, _ = sanitize_text(title)
    clean_evidence, _ = sanitize_text(evidence)
    clean_rec, _ = sanitize_text(recommendation)
    return {
        "finding_id": fid,
        "summary": clean_title,
        "severity": severity,
        "owner": owner,
        "sla_due": sla_due,
        "ssvc_decision": ssvc_decision or "Track",
        "asset": sanitize_text(asset)[0],
        "recommendation": clean_rec,
        "evidence": clean_evidence[:2000],
    }


def _jira_priority(severity: str, ssvc_decision: str) -> str:
    if ssvc_decision == "Act" or severity == "critical":
        return "Highest"
    if ssvc_decision == "Attend" or severity == "high":
        return "High"
    if severity == "medium":
        return "Medium"
    return "Low"


def export_jira_csv(doc: dict[str, Any], output: pathlib.Path, lang: str = "es") -> dict[str, Any]:
    """Genera un CSV sanitizado listo para importar en Jira (sin fórmulas peligrosas)."""
    l_code = normalize_lang(lang)
    findings = active_findings(doc)
    headers = [
        "Summary",
        "Issue Type",
        "Priority",
        "Assignee",
        "Due Date",
        "Labels",
        "Description",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for finding in findings:
        row = _finding_row(finding)
        labels = f"loto,severity-{row['severity']},ssvc-{row['ssvc_decision'].replace('*', 'star')}"
        desc = (
            f"{t('tickets.human_review_banner', l_code)}\n"
            f"Finding ID: {row['finding_id']}\n"
            f"Asset: {row['asset']}\n"
            f"{t('report.ssvc_decision', l_code)}: {row['ssvc_decision']}\n"
            f"{t('report.sla_due', l_code)}: {row['sla_due'] or 'N/A'}\n"
            f"{t('report.remediation', l_code)}: {row['recommendation']}\n"
            f"{t('report.evidence', l_code)}: {row['evidence']}"
        )
        writer.writerow([
            _safe_csv_cell(f"{t('tickets.title_prefix', l_code)} {row['summary']}"),
            "Bug",
            _jira_priority(row["severity"], row["ssvc_decision"]),
            _safe_csv_cell(row["owner"]),
            _safe_csv_cell(row["sla_due"]),
            _safe_csv_cell(labels),
            _safe_csv_cell(desc),
        ])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(buf.getvalue(), encoding="utf-8")
    return {"format": "jira-csv", "count": len(findings), "output": output.as_posix()}


def export_github_issues(doc: dict[str, Any], output: pathlib.Path, lang: str = "es") -> dict[str, Any]:
    """Genera un archivo JSON o Markdown sanitizado para GitHub Issues."""
    l_code = normalize_lang(lang)
    findings = active_findings(doc)
    issues: list[dict[str, Any]] = []
    for finding in findings:
        row = _finding_row(finding)
        body = "\n".join([
            f"> {t('tickets.human_review_banner', l_code)}",
            "",
            f"- **Finding ID**: `{row['finding_id']}`",
            f"- **Asset**: `{row['asset']}`",
            f"- **{t('report.severity', l_code)}**: `{row['severity']}`",
            f"- **{t('report.ssvc_decision', l_code)}**: `{row['ssvc_decision']}`",
            f"- **{t('report.owner', l_code)}**: `{row['owner']}`",
            f"- **{t('report.sla_due', l_code)}**: `{row['sla_due'] or 'N/A'}`",
            "",
            f"### {t('report.remediation', l_code)}",
            row["recommendation"] or ("Revisar y remediar según evidencia." if l_code == "es" else "Review and remediate per evidence."),
            "",
            f"### {t('report.evidence', l_code)}",
            f"```json\n{row['evidence']}\n```",
        ])
        issues.append({
            "title": f"{t('tickets.title_prefix', l_code)} {row['summary']}",
            "labels": ["loto", f"severity:{row['severity']}", f"ssvc:{row['ssvc_decision']}"],
            "assignees": [] if row["owner"] == "unassigned" else [row["owner"]],
            "body": body,
            "metadata": {
                "finding_id": row["finding_id"],
                "sla_due": row["sla_due"],
                "ssvc_decision": row["ssvc_decision"],
                "offline_template": True,
            },
        })

    output.parent.mkdir(parents=True, exist_ok=True)
    if output.suffix.lower() == ".md":
        md_parts = [f"# GitHub Issues ({len(issues)})", "", t("tickets.human_review_banner", l_code), ""]
        for idx, issue in enumerate(issues, start=1):
            md_parts.extend([
                f"## {idx}. {issue['title']}",
                f"Labels: `{', '.join(issue['labels'])}`",
                "",
                issue["body"],
                "",
            ])
        output.write_text("\n".join(md_parts), encoding="utf-8")
    else:
        output.write_text(json.dumps({"schema_version": "1.0", "offline_template": True, "issues": issues}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"format": "github-issues", "count": len(issues), "output": output.as_posix()}


def export_servicenow(doc: dict[str, Any], output: pathlib.Path, lang: str = "es") -> dict[str, Any]:
    """Genera registros sanitizados para importación en ServiceNow (JSON o CSV)."""
    l_code = normalize_lang(lang)
    findings = active_findings(doc)
    urgency_map = {"critical": "1", "high": "2", "medium": "3", "low": "4", "info": "4"}
    records: list[dict[str, str]] = []
    for finding in findings:
        row = _finding_row(finding)
        records.append({
            "short_description": f"{t('tickets.title_prefix', l_code)} {row['summary']}",
            "urgency": urgency_map.get(row["severity"], "3"),
            "impact": urgency_map.get(row["severity"], "3"),
            "assignment_group": row["owner"],
            "due_date": row["sla_due"],
            "u_finding_id": row["finding_id"],
            "u_ssvc_decision": row["ssvc_decision"],
            "cmdb_ci": row["asset"],
            "description": (
                f"{t('tickets.human_review_banner', l_code)}\n"
                f"Remediation: {row['recommendation']}\n"
                f"Evidence: {row['evidence']}"
            ),
        })

    output.parent.mkdir(parents=True, exist_ok=True)
    if output.suffix.lower() == ".csv":
        headers = list(records[0].keys()) if records else [
            "short_description", "urgency", "impact", "assignment_group",
            "due_date", "u_finding_id", "u_ssvc_decision", "cmdb_ci", "description",
        ]
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(headers)
        for rec in records:
            writer.writerow([_safe_csv_cell(rec.get(h, "")) for h in headers])
        output.write_text(buf.getvalue(), encoding="utf-8")
    else:
        output.write_text(json.dumps({"schema_version": "1.0", "offline_template": True, "records": records}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"format": "servicenow", "count": len(records), "output": output.as_posix()}
