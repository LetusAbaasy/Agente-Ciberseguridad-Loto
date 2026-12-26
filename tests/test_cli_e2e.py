"""Pruebas end-to-end del flujo completo de la CLI y validación estructural de salidas."""
from __future__ import annotations

import json
import pathlib
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.cli import main  # noqa: E402
from loto.exports import validate_docx  # noqa: E402


class CliEndToEndTests(unittest.TestCase):
    def _write_json(self, path: pathlib.Path, payload: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def test_full_case_import_diff_export_verify_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            case_dir = root / "caso-e2e"

            # 1. Inicializar caso reproducible
            self.assertEqual(
                main([
                    "--lang", "es",
                    "case", "init", str(case_dir),
                    "--case-id", "CASE-E2E-001",
                    "--classification", "Confidencial",
                    "--profile", "fast-triage",
                    "--owner", "equipo-defensivo",
                    "--retention", "90d",
                ]),
                0,
            )
            self.assertTrue((case_dir / "case.json").is_file())
            self.assertTrue((case_dir / "manifest.json").is_file())
            self.assertEqual(main(["case", "verify", str(case_dir)]), 0)

            # 2. Preparar e importar dos entradas (base y actual)
            raw_baseline = case_dir / "evidence" / "scan_base.json"
            raw_current = case_dir / "evidence" / "scan_curr.json"
            self._write_json(raw_baseline, {
                "findings": [
                    {
                        "title": "Servicio TLS obsoleto en gateway",
                        "severity": "high",
                        "asset": "gateway.local",
                        "cve_ids": ["CVE-2026-1001"],
                    },
                    {
                        "title": "Encabezados HTTP ausentes en intranet",
                        "severity": "medium",
                        "asset": "intranet.local",
                    },
                ],
            })
            self._write_json(raw_current, {
                "findings": [
                    {
                        "title": "Servicio TLS obsoleto en gateway",
                        "severity": "critical",
                        "asset": "gateway.local",
                        "cve_ids": ["CVE-2026-1001"],
                    },
                    {
                        "title": "Encabezados HTTP ausentes en intranet",
                        "severity": "medium",
                        "asset": "intranet.local",
                    },
                    {
                        "title": "Credencial expuesta en repositorio de pruebas",
                        "severity": "high",
                        "asset": "repo.local",
                        "token": "secret-do-not-leak",
                    },
                ],
            })

            base_assessment = case_dir / "evidence" / "assessment_base.json"
            curr_assessment = case_dir / "assessment.json"
            self.assertEqual(
                main(["--lang", "es", "import", str(raw_baseline), "--output", str(base_assessment)]),
                0,
            )
            self.assertEqual(
                main(["--lang", "es", "import", str(raw_current), "--output", str(curr_assessment)]),
                0,
            )
            self.assertNotIn("secret-do-not-leak", curr_assessment.read_text(encoding="utf-8"))

            # 3. Diff JSON y HTML
            diff_json = case_dir / "reports" / "diff.json"
            diff_html = case_dir / "reports" / "diff.html"
            self.assertEqual(
                main(["--lang", "es", "diff", str(base_assessment), str(curr_assessment), "--output", str(diff_json)]),
                0,
            )
            diff_data = json.loads(diff_json.read_text(encoding="utf-8"))
            self.assertEqual(diff_data["counts"]["added"], 1)
            self.assertEqual(diff_data["counts"]["changed"], 1)
            self.assertEqual(diff_data["counts"]["unchanged"], 1)
            self.assertTrue(diff_data["human_review_required"])
            self.assertFalse(diff_data["network_used"])

            self.assertEqual(
                main([
                    "--lang", "es",
                    "diff", str(base_assessment), str(curr_assessment),
                    "--format", "html",
                    "--output", str(diff_html),
                ]),
                0,
            )
            diff_html_text = diff_html.read_text(encoding="utf-8")
            self.assertIn('lang="es"', diff_html_text)
            self.assertIn("Comparación histórica de assessments", diff_html_text)
            self.assertIn("offline", diff_html_text.lower())

            # 4. Generar grafo de ataque offline
            graph_dir = case_dir / "graphs"
            self.assertEqual(main(["--lang", "es", "graph", str(curr_assessment), "--output", str(graph_dir)]), 0)
            graph_mmd = graph_dir / "graph.mmd"
            self.assertTrue(graph_mmd.is_file())
            self.assertIn("flowchart", graph_mmd.read_text(encoding="utf-8"))

            # 5. Exportar dashboard, Markdown, PDF y DOCX
            dashboard_out = case_dir / "reports" / "dashboard.html"
            md_out = case_dir / "reports" / "informe.md"
            pdf_out = case_dir / "reports" / "informe.pdf"
            docx_out = case_dir / "reports" / "informe.docx"

            self.assertEqual(
                main([
                    "--lang", "es",
                    "export", str(curr_assessment),
                    "--format", "dashboard",
                    "--diff", str(base_assessment),
                    "--graph", str(graph_mmd),
                    "--output", str(dashboard_out),
                ]),
                0,
            )
            self.assertEqual(
                main(["--lang", "es", "export", str(curr_assessment), "--format", "markdown", "--output", str(md_out)]),
                0,
            )
            self.assertEqual(
                main([
                    "--lang", "es",
                    "export", str(curr_assessment),
                    "--format", "pdf",
                    "--graph", str(graph_mmd),
                    "--output", str(pdf_out),
                ]),
                0,
            )
            self.assertEqual(
                main(["--lang", "es", "export", str(curr_assessment), "--format", "docx", "--output", str(docx_out)]),
                0,
            )

            # 6. Verificación estructural y visual de dashboard HTML
            dash_html = dashboard_out.read_text(encoding="utf-8")
            self.assertIn('lang="es"', dash_html)
            self.assertIn("Panel de evaluación Loto", dash_html)
            self.assertIn("Vista simple", dash_html)
            self.assertIn("Vista técnica", dash_html)
            self.assertIn("Comparación (Diff)", dash_html)
            for control_id in ("f-severity", "f-status", "f-kev", "f-confidence", "f-search"):
                self.assertIn(control_id, dash_html)
            # Asegurar que el dashboard no carga scripts ni hojas de estilo externas
            self.assertIsNone(re.search(r'<(?:script|link)[^>]+(?:src|href)=["\']https?://', dash_html, re.IGNORECASE))

            # 7. Verificación estructural de Markdown
            md_text = md_out.read_text(encoding="utf-8")
            self.assertIn("Evaluación de seguridad Loto", md_text)
            self.assertIn("Hallazgos", md_text)
            self.assertIn("AUTO-0001", md_text)
            self.assertIn("Servicio TLS obsoleto en gateway", md_text)

            # 8. Verificación estructural de PDF
            pdf_bytes = pdf_out.read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
            self.assertIn(b"/WinAnsiEncoding", pdf_bytes)
            self.assertIn(b"/ToUnicode", pdf_bytes)
            self.assertIn(b"/Type /Page ", pdf_bytes)
            self.assertIn(b"xref", pdf_bytes)
            self.assertIn(b"%%EOF", pdf_bytes)
            self.assertIn("Página 1 de".encode("cp1252"), pdf_bytes)

            # 9. Verificación estructural de DOCX
            self.assertEqual(validate_docx(docx_out)["status"], "valid")
            with zipfile.ZipFile(docx_out) as zf:
                names = set(zf.namelist())
                self.assertIn("word/document.xml", names)
                self.assertIn("word/styles.xml", names)
                self.assertIn("word/_rels/document.xml.rels", names)
                doc_xml = zf.read("word/document.xml")
                styles_xml = zf.read("word/styles.xml")
                ET.fromstring(doc_xml)
                ET.fromstring(styles_xml)
                doc_text = doc_xml.decode("utf-8")
                self.assertNotIn("<w:br/>", doc_text)
                self.assertIn('w:val="Title"', doc_text)
                self.assertIn('w:val="Heading1"', doc_text)
                self.assertIn("<w:tbl>", doc_text)
                self.assertIn("Resumen ejecutivo por severidad", doc_text)
                self.assertIn("Metadatos de clasificación", doc_text)

            # 10. Actualizar manifiesto y verificar integridad del caso completo
            self.assertEqual(main(["case", "manifest", str(case_dir)]), 0)
            self.assertEqual(main(["case", "verify", str(case_dir)]), 0)

            # 11. Confirmar detección de alteraciones y archivos inesperados
            md_out.write_text(md_text + "\nModificación no autorizada\n", encoding="utf-8")
            self.assertEqual(main(["case", "verify", str(case_dir)]), 1)
            md_out.write_text(md_text, encoding="utf-8")
            self.assertEqual(main(["case", "verify", str(case_dir)]), 0)
            extra = case_dir / "reports" / "no-registrado.txt"
            extra.write_text("archivo inesperado", encoding="utf-8")
            self.assertEqual(main(["case", "verify", str(case_dir)]), 1)

    def test_correlate_and_validate_refs_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            assessment = root / "assessment.json"
            corr_out = root / "correlated.json"
            refs_out = root / "refs.json"
            catalog = root / "catalog.json"

            self._write_json(catalog, {"ids": ["CVE-2026-1001", "CWE-79", "T1190"]})
            self._write_json(assessment, {
                "schema_version": "1.1",
                "findings": [
                    {
                        "finding_id": "F-1",
                        "title": "Hallazgo scanner A",
                        "asset": {"hostname": "app.local"},
                        "source": "scanner-a",
                        "cve_ids": ["CVE-2026-1001"],
                        "cwe_ids": ["CWE-79"],
                        "attack": ["T1190"],
                    },
                    {
                        "finding_id": "F-2",
                        "title": "Hallazgo scanner B",
                        "asset": {"hostname": "app.local"},
                        "source": "scanner-b",
                        "cve_ids": ["CVE-2026-1001"],
                        "cwe_ids": ["CWE-79"],
                        "attack": ["T1190"],
                    },
                ],
            })

            self.assertEqual(main(["correlate", str(assessment), "--output", str(corr_out)]), 0)
            corr = json.loads(corr_out.read_text(encoding="utf-8"))
            self.assertEqual(len(corr["findings"]), 1)
            self.assertEqual(corr["findings"][0]["aliases"], ["F-2"])
            self.assertEqual(corr["findings"][0]["sources"], ["scanner-a", "scanner-b"])

            self.assertEqual(
                main(["validate-refs", str(assessment), "--catalog", str(catalog), "--output", str(refs_out)]),
                0,
            )
            refs = json.loads(refs_out.read_text(encoding="utf-8"))
            self.assertEqual(refs["status"], "validated")
            self.assertEqual(refs["errors"], [])

            # Referencia inválida debe devolver código 1
            bad_assessment = root / "bad.json"
            bad_out = root / "bad_refs.json"
            self._write_json(bad_assessment, {
                "schema_version": "1.1",
                "findings": [{"finding_id": "F-BAD", "title": "Bad ref", "cve_ids": ["CVE-BAD"]}],
            })
            self.assertEqual(main(["validate-refs", str(bad_assessment), "--output", str(bad_out)]), 1)
            bad_refs = json.loads(bad_out.read_text(encoding="utf-8"))
            self.assertEqual(bad_refs["status"], "invalid")
            self.assertIn("invalid:CVE-BAD", bad_refs["errors"])


if __name__ == "__main__":
    unittest.main()
