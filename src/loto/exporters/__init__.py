"""Fachada de subpaquete para modularización incremental de exportadores sin romper imports previos."""
from __future__ import annotations

from ..charts import (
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
from ..exporters_extra import (
    export_attack_navigator_layer,
    export_charts_dir,
    export_sarif,
)
from ..exports import (
    dashboard_dual,
    diff_assessments,
    export_docx,
    export_markdown,
    export_pdf,
    serve_dashboard,
    validate_docx,
)

__all__ = [
    "dashboard_dual",
    "diff_assessments",
    "export_attack_navigator_layer",
    "export_charts_dir",
    "export_docx",
    "export_markdown",
    "export_pdf",
    "export_sarif",
    "render_assessment_charts",
    "serve_dashboard",
    "svg_bar_chart",
    "svg_donut_chart",
    "svg_funnel_chart",
    "svg_heatmap",
    "svg_line_trend",
    "svg_pareto_chart",
    "svg_scatter_cvss_epss",
    "svg_stacked_bar_chart",
    "validate_docx",
]
