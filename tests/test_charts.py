"""Tests para src/loto/charts.py y las gráficas interactivas del dashboard."""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.charts import (  # noqa: E402
    render_assessment_charts,
    render_interactive_charts_panel,
    svg_bar_chart,
    svg_donut_chart,
    svg_funnel_chart,
    svg_heatmap,
    svg_line_trend,
    svg_pareto_chart,
    svg_scatter_cvss_epss,
    svg_stacked_bar_chart,
)
from loto.exporters.pdf_unicode import render_printable_unicode_html  # noqa: E402
from loto.exports import dashboard_dual  # noqa: E402


class ChartsModuleTests(unittest.TestCase):
    def _assert_valid_svg(self, raw: str) -> None:
        self.assertIn("<svg", raw)
        self.assertIn("</svg>", raw)
        ET.fromstring(raw)

    def test_all_svg_generators_emit_well_formed_svg(self) -> None:
        self._assert_valid_svg(svg_bar_chart("Severidad", [("critical", 3), ("high", 5)]))
        self._assert_valid_svg(
            svg_stacked_bar_chart(
                "Backlog por owner",
                ["SecOps", "DBA"],
                [("Crit/High", [2, 1], "#b42318"), ("Med/Low", [3, 2], "#dc6803")],
            )
        )
        self._assert_valid_svg(
            svg_donut_chart(
                "Estado SLA",
                [("Vencido", 2, "#b42318"), ("Vigente", 5, "#027a48")],
            )
        )
        self._assert_valid_svg(
            svg_heatmap(
                "Activo × Severidad",
                ["critical", "high", "medium", "low"],
                ["gw.local", "db.local"],
                [[2, 1, 0, 1], [0, 3, 2, 0]],
            )
        )
        self._assert_valid_svg(
            svg_scatter_cvss_epss(
                "CVSS vs EPSS",
                [
                    {"finding_id": "F-1", "cvss": 9.8, "epss": 0.92, "kev_status": "listed"},
                    {"finding_id": "F-2", "cvss": 5.3, "epss": 12.5, "kev_status": "not_listed"},
                ],
            )
        )
        self._assert_valid_svg(
            svg_funnel_chart("Embudo", [("Detectados", 10), ("Confirmados", 6), ("Remediados", 3)])
        )
        self._assert_valid_svg(svg_pareto_chart("Pareto CWE", [("CWE-79", 6), ("CWE-89", 4), ("CWE-22", 2)]))
        self._assert_valid_svg(
            svg_line_trend("Tendencia", ["t0", "t1", "t2"], [("Total", [10, 7, 4], "#175cd3")])
        )

    def test_render_assessment_charts(self) -> None:
        doc = {
            "assessment_id": "LOTO-CHARTS-01",
            "findings": [
                {
                    "finding_id": "F-001",
                    "severity": "critical",
                    "status": "confirmed",
                    "asset": "gateway.local",
                    "owner": "SecOps",
                    "cvss_score": 9.8,
                    "epss_score": 0.87,
                    "kev_status": "listed",
                    "cwe_ids": ["CWE-79", "CWE-89"],
                },
                {
                    "finding_id": "F-002",
                    "severity": "medium",
                    "status": "remediated",
                    "asset": "app.local",
                    "cwe_ids": ["CWE-79"],
                },
            ],
        }
        charts = render_assessment_charts(doc, lang="es")
        self.assertEqual(
            set(charts.keys()),
            {"severity_bar", "asset_heatmap", "cvss_epss_scatter", "triage_funnel", "cwe_pareto"},
        )
        for svg in charts.values():
            self._assert_valid_svg(svg)

    def test_dashboard_includes_modern_interactive_charts_and_theme(self) -> None:
        doc = {
            "schema_version": "1.1",
            "assessment_id": "LOTO-VIZ-01",
            "title": "Prueba de visualizaciones",
            "classification": "Confidencial",
            "profile": "fast-triage",
            "findings": [
                {
                    "finding_id": "F-001",
                    "title": "RCE crítico",
                    "severity": "critical",
                    "status": "confirmed",
                    "confidence": "high",
                    "asset": "gateway.local",
                    "governance": {"owner": "SecOps", "sla_due_date": "2026-10-01"},
                    "risk_adjustment": {"kev_status": "listed", "cvss_score": 9.8, "epss_score": 0.91},
                    "cwe_ids": ["CWE-78"],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "dashboard.html"
            dashboard_dual(doc, out, lang="es")
            content = out.read_text(encoding="utf-8")
            for token in (
                "btn-theme",
                "data-theme",
                "prefers-color-scheme: dark",
                "svg-tooltip",
                "applyCrossFilter",
                "svgDonutChart",
                "svgFunnelChart",
                "svgScatterChart",
                "svgHeatmapChart",
                "svgOwnerStackedChart",
                "svgParetoCweChart",
                "data-dl-svg",
                "cvss_score",
                "epss_score",
            ):
                self.assertIn(token, content)

    def test_interactive_charts_panel_and_pdf_ua_html(self) -> None:
        doc = {
            "assessment_id": "LOTO-A11Y-01",
            "title": "Evaluación accesible",
            "findings": [
                {
                    "finding_id": "F-001",
                    "title": "Exposición de servicio",
                    "severity": "high",
                    "status": "open",
                    "asset": "api.local",
                    "cvss_score": 7.5,
                    "epss_score": 0.4,
                    "cwe_ids": ["CWE-284"],
                }
            ],
        }
        panel = render_interactive_charts_panel(doc, lang="es")
        for token in ("loto-interactive-charts", "data-tab", "data-theme-toggle", "data-dl-svg", "loto-svg-tooltip"):
            self.assertIn(token, panel)
        pdf_html = render_printable_unicode_html(doc, lang="es", audience="soc")
        for token in ('role="banner"', 'role="main"', 'role="contentinfo"', 'scope="col"', 'scope="row"', "<caption>", "skip-link"):
            self.assertIn(token, pdf_html)

    def test_dashboard_artifacts_hub_and_a11y(self) -> None:
        doc = {
            "schema_version": "1.1",
            "assessment_id": "LOTO-ART-01",
            "title": "Dashboard con artefactos",
            "findings": [],
        }
        artifacts = [
            {"path": "report.pdf", "label": "Informe PDF", "category": "report", "ext": "pdf", "size_bytes": "20480"},
            {"path": "attack-graph.html", "label": "Attack Graph", "category": "graph", "ext": "html", "size_bytes": "8192"},
            {"path": "charts/pareto.svg", "label": "Pareto CWE", "category": "chart", "ext": "svg", "size_bytes": "4096"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "dashboard.html"
            dashboard_dual(doc, out, lang="es", artifact_links=artifacts)
            content = out.read_text(encoding="utf-8")
            for token in (
                "tab-artifacts",
                "art-chip",
                "art-search",
                "art-card",
                "artifact-preview-dialog",
                "art-dlg-frame",
                "art-dlg-pre",
                "kpi-bar",
                "compliance-panel",
                "btn-import-triage",
                "triage-dirty-badge",
                "finding-detail-dialog",
                'role="tab"',
                "skip-link",
                "No hay artefactos enlazables.",
            ):
                self.assertIn(token, content)

    def test_bundle_brief_and_audience_pdf_templates(self) -> None:
        from loto.exporters.bundle import create_case_bundle, export_executive_brief

        doc = {
            "assessment_id": "LOTO-BUNDLE-01",
            "title": "Evaluación completa",
            "classification": "Confidencial",
            "findings": [
                {
                    "finding_id": "F-001",
                    "title": "Fallo crítico KEV",
                    "severity": "critical",
                    "status": "open",
                    "kev_status": "listed",
                    "compliance_frameworks": ["NIST CSF", "ISO 27001"],
                },
                {
                    "finding_id": "F-002",
                    "title": "Fallo alto",
                    "severity": "high",
                    "status": "remediated",
                    "compliance_frameworks": ["ISO 27001"],
                },
            ],
        }
        exec_html = render_printable_unicode_html(doc, lang="es", audience="executive")
        grc_html = render_printable_unicode_html(doc, lang="es", audience="grc")
        self.assertIn("Hoja de ruta de remediación", exec_html)
        self.assertIn("Visualizaciones clave", exec_html)
        self.assertIn("SHA-256", exec_html)
        self.assertIn("bookmark-level: 2", exec_html)
        self.assertIn("target-counter", exec_html)
        self.assertIn("break-inside: avoid", exec_html)
        self.assertIn("Matriz de riesgo 5×5", exec_html)
        self.assertIn('class="cover"', exec_html)
        self.assertNotIn("<caption>", exec_html)
        self.assertIn("ISO 27001", grc_html)
        self.assertIn("<caption>", grc_html)
        self.assertIn('id="finding-f-001"', grc_html)
        self.assertIn('href="#finding-f-001"', grc_html)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "report.pdf").write_bytes(b"%PDF-1.4")
            (root / "dashboard.html").write_text("<html></html>", encoding="utf-8")
            brief = export_executive_brief(doc, root / "brief.txt", lang="es")
            self.assertEqual(brief["status"], "exported")
            self.assertIn("F-001", (root / "brief.txt").read_text(encoding="utf-8"))
            bundle = create_case_bundle(root)
            self.assertEqual(bundle["status"], "bundled")
            self.assertGreaterEqual(bundle["file_count"], 3)

    def test_dashboard_js_regression_and_encoding_guard(self) -> None:
        from loto.encoding_guard import detect_encoding_issues
        from loto.exporters import dashboard_dual
        from loto.exporters.suite import export_executive_deck

        doc = {
            "schema_version": "1.1",
            "assessment_id": "REG-JS-01",
            "title": "Prueba de regresión JS",
            "findings": [
                {
                    "finding_id": "F-001",
                    "title": "Hallazgo crítico",
                    "severity": "critical",
                    "status": "open",
                    "confidence": "high",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            dash_path = root / "dashboard.html"
            dashboard_dual(doc, dash_path, lang="es")
            dash_html = dash_path.read_text(encoding="utf-8")
            self.assertNotIn("].join('\n')", dash_html)
            self.assertIn("].join('\\n')", dash_html)
            self.assertIn("critical+high", dash_html)

            deck_path = root / "deck.html"
            export_executive_deck(doc, deck_path, lang="es")
            deck_html = deck_path.read_text(encoding="utf-8")
            self.assertIn("Matriz de riesgo 5×5", deck_html)
            self.assertIn("@page{size:A4 landscape", deck_html)

        charts = render_assessment_charts(doc, lang="es")
        self.assertIn("Crítica", charts["severity_bar"])
        self.assertIn("Sin asignar", charts["asset_heatmap"])

        enc = detect_encoding_issues("Reporte de validaci?n y comprobaci?n")
        self.assertTrue(enc["has_issues"])
        self.assertGreaterEqual(enc["question_mark_in_words_count"], 2)


if __name__ == "__main__":
    unittest.main()
