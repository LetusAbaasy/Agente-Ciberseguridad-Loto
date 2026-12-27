"""Tests para exporters_extra (SARIF, ATT&CK Navigator, charts dir), reportes mejorados y nuevas tools MCP."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.exporters_extra import (  # noqa: E402
    export_attack_navigator_layer,
    export_charts_dir,
    export_sarif,
)
from loto.exports import export_docx, export_markdown, export_pdf, validate_docx  # noqa: E402
from loto.mcp_server import TOOLS, handle_message  # noqa: E402


def _rich_doc(assessment_id: str = "LOTO-RICH-01") -> dict:
    return {
        "schema_version": "1.1",
        "assessment_id": assessment_id,
        "title": "Evaluación integral con SLA y cumplimiento",
        "classification": "Confidencial",
        "profile": "fast-triage",
        "created_at": "2026-12-26T10:00:00Z",
        "findings": [
            {
                "finding_id": "F-001",
                "title": "Ejecución remota de comandos",
                "severity": "critical",
                "status": "confirmed",
                "confidence": "high",
                "asset": "gateway.local",
                "governance": {"owner": "SecOps", "sla_due_date": "2026-11-01", "compliance": ["NIST CSF 2.0", "ISO/IEC 27001:2022"]},
                "risk_adjustment": {"kev_status": "listed", "cvss_score": 9.8, "epss_score": 0.92},
                "cve_ids": ["CVE-2026-1111"],
                "cwe_ids": ["CWE-78"],
                "attack_techniques": ["T1190", "T1059.004"],
                "recommendations": ["Aplicar parche de emergencia y restringir exposición."],
            },
            {
                "finding_id": "F-002",
                "title": "Encabezados HTTP débiles",
                "severity": "medium",
                "status": "remediated",
                "confidence": "medium",
                "asset": "portal.local",
                "governance": {"owner": "AppSec", "sla_due_date": "2027-02-01", "compliance": ["PCI DSS 4.0.1"]},
                "cwe_ids": ["CWE-693"],
                "attack_techniques": ["T1190"],
                "recommendations": ["Mantener CSP y HSTS en proxy inverso."],
            },
        ],
    }


class ExportersExtraAndReportsTests(unittest.TestCase):
    def test_export_sarif_and_attack_layer_and_charts_dir(self) -> None:
        doc = _rich_doc()
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = pathlib.Path(tmp) / "out.sarif"
            layer_path = pathlib.Path(tmp) / "layer.json"
            charts_dir = pathlib.Path(tmp) / "charts"

            res_sarif = export_sarif(doc, sarif_path, lang="es")
            self.assertEqual(res_sarif["results"], 2)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CWE-78")

            res_layer = export_attack_navigator_layer(doc, layer_path, lang="es")
            self.assertEqual(res_layer["techniques"], 2)
            layer = json.loads(layer_path.read_text(encoding="utf-8"))
            self.assertEqual(layer["versions"]["layer"], "4.5")
            tids = {t["techniqueID"] for t in layer["techniques"]}
            self.assertEqual(tids, {"T1059.004", "T1190"})

            res_charts = export_charts_dir(doc, charts_dir, lang="es")
            self.assertEqual(res_charts["count"], 5)
            self.assertTrue((charts_dir / "asset_heatmap.svg").is_file())
            self.assertTrue((charts_dir / "cvss_epss_scatter.svg").is_file())

    def test_markdown_pdf_docx_include_sla_owners_and_frameworks(self) -> None:
        doc = _rich_doc()
        with tempfile.TemporaryDirectory() as tmp:
            md_path = pathlib.Path(tmp) / "report.md"
            pdf_path = pathlib.Path(tmp) / "report.pdf"
            docx_path = pathlib.Path(tmp) / "report.docx"

            export_markdown(doc, md_path, lang="es", include_charts=True)
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("SecOps", md_text)
            self.assertIn("NIST CSF 2.0", md_text)
            self.assertIn("report-charts/asset_heatmap.svg", md_text)
            self.assertTrue((pathlib.Path(tmp) / "report-charts" / "asset_heatmap.svg").is_file())

            export_pdf(doc, pdf_path, lang="es")
            pdf_raw = pdf_path.read_bytes()
            self.assertTrue(pdf_raw.startswith(b"%PDF-1.4"))
            self.assertIn(b"SecOps", pdf_raw)
            self.assertIn(b"NIST CSF 2.0", pdf_raw)

            export_docx(doc, docx_path, lang="es")
            self.assertEqual(validate_docx(docx_path)["status"], "valid")
            with zipfile.ZipFile(docx_path) as zf:
                doc_xml = zf.read("word/document.xml").decode("utf-8")
                self.assertIn("SecOps", doc_xml)
                self.assertIn("NIST CSF 2.0", doc_xml)
                self.assertIn("PCI DSS 4.0.1", doc_xml)

    def test_mcp_server_exposes_loto_charts_and_loto_diff(self) -> None:
        names = {t["name"] for t in TOOLS}
        self.assertIn("loto_charts", names)
        self.assertIn("loto_diff", names)

        base_doc = _rich_doc("BASE-1")
        curr_doc = _rich_doc("CURR-1")
        curr_doc["findings"].append({
            "finding_id": "F-003",
            "title": "Nuevo hallazgo",
            "severity": "high",
            "status": "open",
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "base.json").write_text(json.dumps(base_doc), encoding="utf-8")
            (root / "curr.json").write_text(json.dumps(curr_doc), encoding="utf-8")

            charts_resp = handle_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "loto_charts", "arguments": {"path": "curr.json", "lang": "es"}}},
                root=root,
            )
            self.assertIsNotNone(charts_resp)
            charts_payload = json.loads(charts_resp["result"]["content"][0]["text"])
            self.assertIn("asset_heatmap", charts_payload["charts"])

            diff_resp = handle_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "loto_diff", "arguments": {"baseline_path": "base.json", "current_path": "curr.json"}}},
                root=root,
            )
            self.assertIsNotNone(diff_resp)
            diff_payload = json.loads(diff_resp["result"]["content"][0]["text"])
            self.assertEqual(len(diff_payload["added"]), 1)


if __name__ == "__main__":
    unittest.main()
