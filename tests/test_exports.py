"""Tests para las exportaciones PDF, DOCX y dashboard dual bilingüe."""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.exports import (  # noqa: E402
    dashboard_dual,
    diff_assessments,
    export_docx,
    export_pdf,
    serve_dashboard,
    validate_docx,
)


def _sample_assessment(assessment_id: str = "LOTO-TEST-01", extra_findings: int = 0) -> dict:
    findings = [
        {
            "finding_id": "F-001",
            "title": "Exposición pública de servicio crítico con configuración insegura",
            "severity": "critical",
            "status": "confirmed",
            "confidence": "high",
            "risk_adjustment": {"kev_status": "listed"},
            "asset": "gateway.local",
            "source_refs": ["SRC-SCAN-1", "SRC-LOG-2"],
            "recommendations": ["Restringir acceso en firewall y aplicar parche de seguridad."],
            "cve_ids": ["CVE-2026-0001"],
        },
        {
            "finding_id": "F-002",
            "title": "Ausencia de encabezados de seguridad HTTP en aplicación interna",
            "severity": "medium",
            "status": "unverified",
            "confidence": "medium",
            "risk_adjustment": {"kev_status": "not_listed"},
            "asset": "intranet.local",
            "source_refs": ["SRC-AUDIT-1"],
            "recommendations": ["Configurar CSP y HSTS tras revisión del equipo responsable."],
        },
    ]
    for idx in range(extra_findings):
        findings.append({
            "finding_id": f"F-{idx + 3:03d}",
            "title": f"Hallazgo de prueba número {idx + 1} con descripción extensa para validar ajuste de línea y paginación automática en el reporte PDF.",
            "severity": "low",
            "status": "unverified",
            "confidence": "low",
            "risk_adjustment": {"kev_status": "not_applicable"},
            "source_refs": [f"SRC-{idx + 1}"],
            "recommendations": ["Validar evidencia y documentar mitigación."],
        })
    return {
        "schema_version": "1.1",
        "assessment_id": assessment_id,
        "title": "Evaluación técnica de ciberseguridad — Pruebas locales",
        "classification": "Confidencial",
        "profile": "fast-triage",
        "created_at": "2026-12-25T10:00:00-05:00",
        "objective": "Verificar exportación estructurada offline con caracteres UTF-8 (á, é, í, ó, ú, ñ).",
        "findings": findings,
        "limitations": ["No se ejecutaron escaneos activos ni consultas externas."],
        "human_review": {"required": True, "pending_decisions": ["Confirmar propietario de remediación."]},
    }


class ExportsTests(unittest.TestCase):
    def test_export_pdf_structure_utf8_wrap_and_diagrams(self) -> None:
        mermaid_src = (
            "flowchart LR\n"
            '  gw["gateway.local"]\n'
            '  f1["F-001"]\n'
            "  gw -->|has-finding| f1\n"
        )
        svg_src = '<svg width="200" height="80" viewBox="0 0 200 80"><rect x="10" y="10" width="80" height="30"/><line x1="90" y1="25" x2="120" y2="25"/><text x="15" y="30">Nodo A</text></svg>'
        doc = _sample_assessment(extra_findings=22)
        with tempfile.TemporaryDirectory() as tmp:
            pdf_mermaid = pathlib.Path(tmp) / "report_mermaid.pdf"
            pdf_svg = pathlib.Path(tmp) / "report_svg.pdf"
            export_pdf(doc, pdf_mermaid, graph_text=mermaid_src, lang="es")
            export_pdf(doc, pdf_svg, graph_text=svg_src, lang="es")
            raw = pdf_mermaid.read_bytes()
            self.assertTrue(raw.startswith(b"%PDF-1.4"))
            self.assertIn(b"/WinAnsiEncoding", raw)
            self.assertIn(b"/ToUnicode", raw)
            self.assertIn(b"xref", raw)
            self.assertIn(b"%%EOF", raw)
            # Multi-page output for 24 findings with wrapped text
            self.assertIn(b"/Count ", raw)
            self.assertGreater(raw.count(b"/Type /Page "), 1)
            # Spanish header/footer present in WinAnsi bytes
            self.assertIn("Página 1 de".encode("cp1252"), raw)
            self.assertTrue(pdf_svg.read_bytes().startswith(b"%PDF-1.4"))

    def test_export_docx_is_structured_ooxml(self) -> None:
        doc = _sample_assessment()
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "report.docx"
            export_docx(doc, out, lang="es")
            self.assertEqual(validate_docx(out)["status"], "valid")
            with zipfile.ZipFile(out) as zf:
                names = set(zf.namelist())
                self.assertIn("word/styles.xml", names)
                self.assertIn("word/_rels/document.xml.rels", names)
                doc_xml = zf.read("word/document.xml")
                styles_xml = zf.read("word/styles.xml")
                # Well-formed XML
                ET.fromstring(doc_xml)
                ET.fromstring(styles_xml)
                text = doc_xml.decode("utf-8")
                self.assertNotIn("<w:br/>", text)
                self.assertIn('w:val="Title"', text)
                self.assertIn('w:val="Heading1"', text)
                self.assertIn("<w:tbl>", text)
                self.assertIn("Resumen ejecutivo por severidad", text)
                self.assertIn("Metadatos de clasificación", text)
                self.assertIn("F-001", text)
                self.assertIn("En KEV", text)

    def test_dashboard_dual_bilingual_filters_charts_and_diff(self) -> None:
        baseline = _sample_assessment("LOTO-BASE")
        current = _sample_assessment("LOTO-CURR")
        current["findings"][0]["status"] = "remediated"
        current["findings"].append({
            "finding_id": "F-003",
            "title": "Nuevo hallazgo de prueba",
            "severity": "high",
            "status": "unverified",
            "confidence": "high",
        })
        diff = diff_assessments(current, baseline)
        self.assertEqual(len(diff["added"]), 1)
        self.assertEqual(len(diff["changed"]), 1)
        self.assertEqual(diff["unchanged_count"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "dashboard.html"
            dashboard_dual(
                current,
                out,
                lang="es",
                baseline_doc=baseline,
                graph_text='flowchart LR\n  a["Activo"] -->|has-finding| b["F-001"]\n',
            )
            content = out.read_text(encoding="utf-8")
            self.assertIn('lang="es"', content)
            self.assertIn("offline", content.lower())
            self.assertIn("Panel de evaluación Loto", content)
            self.assertIn("Vista simple", content)
            self.assertIn("Vista técnica", content)
            self.assertIn("Comparación (Diff)", content)
            self.assertIn("f-severity", content)
            self.assertIn("f-status", content)
            self.assertIn("f-kev", content)
            self.assertIn("f-confidence", content)
            self.assertIn("f-search", content)
            self.assertIn('graph/graph.html', content)
            self.assertIn("f.finding_id + '\\nCVSS:", content)
            self.assertIn("lines.join('\\r\\n')", content)
            self.assertNotIn("Loto assessment dashboard", content)
            self.assertNotIn(">Simple view<", content)
            self.assertNotIn(">Technical view<", content)
            self.assertIn("LOTO-BASE", content)

    def test_serve_dashboard_rejects_non_loopback_host(self) -> None:
        doc = _sample_assessment()
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "dashboard.html"
            with self.assertRaises(ValueError):
                serve_dashboard(doc, out, lang="es", host="0.0.0.0", port=0)

    def test_dashboard_combined_filters_history_and_filtered_exports(self) -> None:
        t0 = _sample_assessment("SNAP-T0")
        t0["created_at"] = "2026-10-01T10:00:00Z"
        t0["findings"][0]["governance"] = {"owner": "SecOps", "sla_due_date": "2026-10-10", "compliance": ["NIST CSF 2.0", "ISO/IEC 27001:2022"]}
        t1 = _sample_assessment("SNAP-T1")
        t1["created_at"] = "2026-11-01T10:00:00Z"
        t1["findings"].append({
            "finding_id": "F-003",
            "title": "Hallazgo temporal en t1",
            "severity": "high",
            "status": "confirmed",
            "confidence": "high",
            "asset": "db.local",
            "governance": {"owner": "DBA", "sla_due_date": "2026-12-01"},
            "compliance_frameworks": ["PCI DSS 4.0.1"],
        })
        t2 = _sample_assessment("SNAP-T2")
        t2["created_at"] = "2026-12-26T10:00:00Z"
        t2["findings"][0]["governance"] = {"owner": "SecOps", "sla_due_date": "2026-11-15", "compliance": ["NIST CSF 2.0", "Ley 1581 de 2012"]}
        t2["findings"][1]["status"] = "remediated"

        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "dashboard.html"
            dashboard_dual(
                t2,
                out,
                lang="es",
                baseline_doc=t0,
                history_docs=[t0, t1],
            )
            content = out.read_text(encoding="utf-8")
            # New combined filters
            for fid in ("f-asset", "f-owner", "f-sla", "f-framework"):
                self.assertIn(fid, content)
            # Filtered export buttons
            self.assertIn("btn-export-filtered-json", content)
            self.assertIn("btn-export-filtered-csv", content)
            self.assertIn("Exportar filtrado (JSON)", content)
            self.assertIn("Exportar filtrado (CSV)", content)
            # Multi-snapshot history timeline (t0 -> t1 -> t2)
            self.assertIn("history_snapshots", content)
            self.assertIn("SNAP-T0", content)
            self.assertIn("SNAP-T1", content)
            self.assertIn("SNAP-T2", content)
            self.assertIn("history-files", content)
            self.assertIn("renderHistoryTrendSvg", content)
            self.assertIn("computeLifecycle", content)
            # Extracted metadata present in JSON state
            self.assertIn("SecOps", content)
            self.assertIn("NIST CSF 2.0", content)
            self.assertIn("Ley 1581 de 2012", content)
            self.assertIn("overdue", content)


if __name__ == "__main__":
    unittest.main()
