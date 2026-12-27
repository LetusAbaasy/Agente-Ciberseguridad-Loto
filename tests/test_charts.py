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
    svg_bar_chart,
    svg_donut_chart,
    svg_funnel_chart,
    svg_heatmap,
    svg_line_trend,
    svg_pareto_chart,
    svg_scatter_cvss_epss,
    svg_stacked_bar_chart,
)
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


if __name__ == "__main__":
    unittest.main()
