"""Generadores SVG puros (stdlib, offline) reutilizables para dashboards, reportes y PDF."""
from __future__ import annotations

import html
from typing import Any, Mapping, Sequence

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "not_determined")
SEVERITY_COLORS = {
    "critical": "#B42318",
    "high": "#D92D20",
    "medium": "#DC6803",
    "low": "#1570EF",
    "info": "#475467",
    "not_determined": "#667085",
}


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _svg_open(width: int, height: int, title: str, *, css_class: str = "loto-chart") -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" class="{_esc(css_class)}" '
        f'role="img" aria-label="{_esc(title)}">'
        f"<title>{_esc(title)}</title>"
    )


def _lerp_heat_color(ratio: float) -> str:
    """Escala visual segura (azul claro -> ámbar -> rojo) para mapas de calor."""
    t = max(0.0, min(1.0, ratio))
    if t <= 0.0:
        return "var(--plot-empty, #f2f4f7)"
    if t < 0.35:
        return "#bfdbfe"
    if t < 0.65:
        return "#fdba74"
    if t < 0.85:
        return "#f97316"
    return "#b42318"


def svg_bar_chart(
    title: str,
    entries: Sequence[tuple[str, int | float]],
    *,
    colors: Sequence[str] | None = None,
    width: int = 340,
) -> str:
    """Genera un gráfico de barras horizontales SVG offline."""
    rows = list(entries) or [("—", 0)]
    max_val = max(1.0, max(float(v) for _, v in rows))
    row_h, top, bar_x, bar_w = 26, 30, 122, max(80, width - 168)
    height = top + len(rows) * row_h + 10
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
    ]
    for i, (label, val) in enumerate(rows):
        y = top + i * row_h
        color = colors[i] if colors and i < len(colors) else "#175cd3"
        w = max(4.0 if val > 0 else 0.0, (float(val) / max_val) * bar_w)
        parts.append(
            f'<text x="4" y="{y + 15}" font-size="11" fill="var(--muted, #344054)">{_esc(label[:18])}</text>'
            f'<rect x="{bar_x}" y="{y + 3}" width="{bar_w}" height="14" rx="3" fill="var(--bar-track, #eaecf0)"/>'
            f'<rect x="{bar_x}" y="{y + 3}" width="{w:.1f}" height="14" rx="3" fill="{_esc(color)}">'
            f"<title>{_esc(label)}: {_esc(val)}</title></rect>"
            f'<text x="{bar_x + bar_w + 6}" y="{y + 15}" font-size="11" font-weight="600" fill="var(--ink, #101828)">{_esc(val)}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def svg_stacked_bar_chart(
    title: str,
    categories: Sequence[str],
    series: Sequence[tuple[str, Sequence[int | float], str]],
    *,
    width: int = 440,
) -> str:
    """Genera un gráfico de barras horizontales apiladas SVG offline."""
    cats = list(categories) or ["—"]
    totals = [
        sum(float(vals[i]) if i < len(vals) else 0.0 for _, vals, _ in series)
        for i in range(len(cats))
    ]
    max_tot = max(1.0, max(totals))
    row_h, top, bar_x, bar_w = 28, 48, 128, max(120, width - 178)
    height = top + len(cats) * row_h + 12
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
    ]
    lx = 4
    for s_name, _, s_color in series:
        parts.append(
            f'<rect x="{lx}" y="27" width="9" height="9" rx="2" fill="{_esc(s_color)}"/>'
            f'<text x="{lx + 13}" y="35" font-size="10" fill="var(--muted, #475467)">{_esc(s_name)}</text>'
        )
        lx += max(56, len(s_name) * 6 + 24)
    for i, cat in enumerate(cats):
        y = top + i * row_h
        parts.append(
            f'<text x="4" y="{y + 15}" font-size="11" fill="var(--muted, #344054)">{_esc(cat[:18])}</text>'
            f'<rect x="{bar_x}" y="{y + 3}" width="{bar_w}" height="15" rx="3" fill="var(--bar-track, #eaecf0)"/>'
        )
        cx = float(bar_x)
        for s_name, vals, s_color in series:
            val = float(vals[i]) if i < len(vals) else 0.0
            if val <= 0:
                continue
            seg_w = (val / max_tot) * bar_w
            parts.append(
                f'<rect x="{cx:.1f}" y="{y + 3}" width="{seg_w:.1f}" height="15" fill="{_esc(s_color)}">'
                f"<title>{_esc(cat)} · {_esc(s_name)}: {_esc(int(val) if val.is_integer() else val)}</title></rect>"
            )
            cx += seg_w
        tot_lbl = int(totals[i]) if totals[i].is_integer() else round(totals[i], 1)
        parts.append(
            f'<text x="{bar_x + bar_w + 6}" y="{y + 15}" font-size="11" font-weight="600" fill="var(--ink, #101828)">{tot_lbl}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def svg_donut_chart(
    title: str,
    entries: Sequence[tuple[str, int | float, str]],
    *,
    width: int = 340,
    height: int = 190,
) -> str:
    """Genera un gráfico de dona SVG offline usando stroke-dasharray."""
    import math

    rows = [(lbl, max(0.0, float(v)), col) for lbl, v, col in entries]
    total = sum(v for _, v, _ in rows)
    cx, cy, r = 82.0, 106.0, 52.0
    circ = 2.0 * math.pi * r
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="var(--bar-track, #eaecf0)" stroke-width="20"/>',
    ]
    if total > 0:
        offset = 0.0
        for lbl, val, col in rows:
            if val <= 0:
                continue
            seg = (val / total) * circ
            parts.append(
                f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{_esc(col)}" stroke-width="20" '
                f'stroke-dasharray="{seg:.2f} {circ - seg:.2f}" stroke-dashoffset="{-offset:.2f}" '
                f'transform="rotate(-90 {cx} {cy})">'
                f"<title>{_esc(lbl)}: {int(val) if val.is_integer() else val}</title></circle>"
            )
            offset += seg
    tot_str = str(int(total) if total.is_integer() else round(total, 1))
    parts.append(
        f'<text x="{cx}" y="{cy + 4}" font-size="16" font-weight="700" text-anchor="middle" fill="var(--ink, #101828)">{_esc(tot_str)}</text>'
        f'<text x="{cx}" y="{cy + 18}" font-size="9" text-anchor="middle" fill="var(--muted, #475467)">Total</text>'
    )
    ly = 56
    for lbl, val, col in rows:
        pct = f"{(val / total * 100):.0f}%" if total > 0 else "0%"
        v_str = int(val) if val.is_integer() else round(val, 1)
        parts.append(
            f'<rect x="164" y="{ly - 9}" width="10" height="10" rx="2" fill="{_esc(col)}"/>'
            f'<text x="180" y="{ly}" font-size="11" fill="var(--ink, #101828)">{_esc(lbl[:16])} ({v_str} · {pct})</text>'
        )
        ly += 24
    parts.append("</svg>")
    return "".join(parts)


def svg_heatmap(
    title: str,
    x_labels: Sequence[str],
    y_labels: Sequence[str],
    matrix: Sequence[Sequence[int | float]],
    *,
    width: int = 480,
) -> str:
    """Genera un mapa de calor SVG offline (p. ej. Activo × Severidad o Matriz de riesgo)."""
    xs = list(x_labels) or ["—"]
    ys = list(y_labels) or ["—"]
    flat = [float(matrix[r][c]) for r in range(min(len(ys), len(matrix))) for c in range(min(len(xs), len(matrix[r])))]
    max_v = max(1.0, max(flat)) if flat else 1.0
    left_pad, top_pad = 128, 48
    cell_w = max(36, (width - left_pad - 12) // max(1, len(xs)))
    cell_h = 26
    height = top_pad + len(ys) * cell_h + 16
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
    ]
    for c, xl in enumerate(xs):
        cx = left_pad + c * cell_w + cell_w / 2
        parts.append(
            f'<text x="{cx:.1f}" y="38" font-size="10" font-weight="600" text-anchor="middle" fill="var(--muted, #475467)">{_esc(xl[:10])}</text>'
        )
    for r, yl in enumerate(ys):
        ry = top_pad + r * cell_h
        parts.append(
            f'<text x="4" y="{ry + 17}" font-size="10" fill="var(--ink, #101828)">{_esc(yl[:19])}</text>'
        )
        row_vals = matrix[r] if r < len(matrix) else []
        for c, xl in enumerate(xs):
            val = float(row_vals[c]) if c < len(row_vals) else 0.0
            ratio = val / max_v if max_v > 0 else 0.0
            fill = _lerp_heat_color(ratio)
            text_color = "#ffffff" if ratio >= 0.65 else "#101828"
            cx = left_pad + c * cell_w
            v_str = int(val) if val.is_integer() else round(val, 1)
            parts.append(
                f'<rect x="{cx + 1}" y="{ry + 1}" width="{cell_w - 2}" height="{cell_h - 2}" rx="3" fill="{fill}" stroke="var(--card, #ffffff)" stroke-width="1">'
                f"<title>{_esc(yl)} × {_esc(xl)}: {v_str}</title></rect>"
                f'<text x="{cx + cell_w / 2:.1f}" y="{ry + 17}" font-size="10" font-weight="600" text-anchor="middle" fill="{text_color}">{v_str}</text>'
            )
    parts.append("</svg>")
    return "".join(parts)


def svg_scatter_cvss_epss(
    title: str,
    points: Sequence[Mapping[str, Any]],
    *,
    width: int = 440,
    height: int = 250,
) -> str:
    """Genera un gráfico de dispersión CVSS (0–10) vs EPSS (0–100%), coloreado por KEV."""
    pad_l, pad_r, pad_t, pad_b = 46, 20, 32, 38
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
        f'<rect x="{pad_l}" y="{pad_t}" width="{plot_w}" height="{plot_h}" fill="var(--plot-bg, #fcfcfd)" stroke="var(--border, #d0d5dd)"/>',
    ]
    for g in range(5):
        gy = pad_t + (g / 4.0) * plot_h
        ep_lbl = f"{100 - g * 25}%"
        parts.append(
            f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{pad_l + plot_w}" y2="{gy:.1f}" stroke="var(--bar-track, #eaecf0)"/>'
            f'<text x="{pad_l - 6}" y="{gy + 4:.1f}" font-size="9" text-anchor="end" fill="var(--muted, #475467)">{ep_lbl}</text>'
        )
    for cv in (0, 2, 4, 6, 8, 10):
        gx = pad_l + (cv / 10.0) * plot_w
        parts.append(
            f'<line x1="{gx:.1f}" y1="{pad_t}" x2="{gx:.1f}" y2="{pad_t + plot_h}" stroke="var(--bar-track, #eaecf0)"/>'
            f'<text x="{gx:.1f}" y="{pad_t + plot_h + 14}" font-size="9" text-anchor="middle" fill="var(--muted, #475467)">{cv}</text>'
        )
    parts.append(
        f'<text x="{pad_l + plot_w / 2:.1f}" y="{height - 6}" font-size="10" text-anchor="middle" fill="var(--muted, #475467)">CVSS (0–10)</text>'
        f'<text x="14" y="{pad_t + plot_h / 2:.1f}" font-size="10" text-anchor="middle" fill="var(--muted, #475467)" transform="rotate(-90 14 {pad_t + plot_h / 2:.1f})">EPSS</text>'
    )
    for pt in points:
        try:
            cvss = max(0.0, min(10.0, float(pt["cvss"])))
            epss = float(pt["epss"])
            if epss > 1.0:
                epss = epss / 100.0
            epss = max(0.0, min(1.0, epss))
        except (KeyError, TypeError, ValueError):
            continue
        x = pad_l + (cvss / 10.0) * plot_w
        y = pad_t + plot_h - epss * plot_h
        is_kev = str(pt.get("kev_status") or "").lower() in {"listed", "yes", "true", "in_kev"}
        col = "#b42318" if is_kev else "#175cd3"
        fid = str(pt.get("finding_id") or "")
        ttl = f"{fid}: CVSS {cvss:.1f}, EPSS {epss * 100:.1f}%" + (" [KEV]" if is_kev else "")
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{5.5 if is_kev else 4.2}" fill="{col}" fill-opacity="0.82" stroke="#ffffff" stroke-width="1">'
            f"<title>{_esc(ttl)}</title></circle>"
        )
    parts.append("</svg>")
    return "".join(parts)


def svg_funnel_chart(
    title: str,
    stages: Sequence[tuple[str, int | float]],
    *,
    width: int = 360,
) -> str:
    """Genera un diagrama de embudo SVG offline para etapas de triage/remediación."""
    rows = list(stages) or [("—", 0)]
    max_v = max(1.0, max(float(v) for _, v in rows))
    row_h, top = 30, 32
    height = top + len(rows) * row_h + 12
    palette = ["#175cd3", "#2e90fa", "#dc6803", "#027a48", "#475467"]
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
    ]
    inner_w = width - 150
    for i, (lbl, val) in enumerate(rows):
        y = top + i * row_h
        ratio = float(val) / max_v if max_v > 0 else 0.0
        w = max(24.0 if val > 0 else 4.0, ratio * inner_w)
        x = 128 + (inner_w - w) / 2.0
        col = palette[i % len(palette)]
        parts.append(
            f'<text x="4" y="{y + 17}" font-size="11" fill="var(--muted, #344054)">{_esc(lbl[:18])}</text>'
            f'<rect x="{x:.1f}" y="{y + 3}" width="{w:.1f}" height="20" rx="4" fill="{col}">'
            f"<title>{_esc(lbl)}: {_esc(val)}</title></rect>"
            f'<text x="{x + w / 2:.1f}" y="{y + 17}" font-size="11" font-weight="700" text-anchor="middle" fill="#ffffff">{_esc(val)}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def svg_pareto_chart(
    title: str,
    entries: Sequence[tuple[str, int | float]],
    *,
    width: int = 440,
    height: int = 230,
) -> str:
    """Genera un diagrama Pareto (barras + curva acumulada %) SVG offline."""
    rows = sorted(entries, key=lambda kv: float(kv[1]), reverse=True)[:8]
    if not rows:
        rows = [("—", 0)]
    total = sum(max(0.0, float(v)) for _, v in rows) or 1.0
    max_v = max(1.0, max(float(v) for _, v in rows))
    pad_l, pad_r, pad_t, pad_b = 38, 38, 32, 46
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    slot_w = plot_w / max(1, len(rows))
    bar_w = max(14.0, slot_w * 0.62)
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
    ]
    cum = 0.0
    line_pts: list[str] = []
    for i, (lbl, val) in enumerate(rows):
        v = max(0.0, float(val))
        cum += v
        bh = (v / max_v) * plot_h
        bx = pad_l + i * slot_w + (slot_w - bar_w) / 2.0
        by = pad_t + plot_h - bh
        pct = (cum / total) * 100.0
        cx = bx + bar_w / 2.0
        cy = pad_t + plot_h - (pct / 100.0) * plot_h
        line_pts.append(f"{cx:.1f},{cy:.1f}")
        parts.append(
            f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="2" fill="#175cd3">'
            f"<title>{_esc(lbl)}: {int(v) if v.is_integer() else v} ({pct:.0f}% acum.)</title></rect>"
            f'<text x="{cx:.1f}" y="{pad_t + plot_h + 14}" font-size="9" text-anchor="middle" fill="var(--muted, #475467)">{_esc(lbl[:10])}</text>'
        )
    parts.append(f'<polyline fill="none" stroke="#dc6803" stroke-width="2" points="{" ".join(line_pts)}"/>')
    parts.append(
        f'<text x="{pad_l + plot_w + 4}" y="{pad_t + 8}" font-size="9" fill="#dc6803">100%</text>'
        f'<text x="{pad_l + plot_w + 4}" y="{pad_t + plot_h}" font-size="9" fill="#dc6803">0%</text>'
        "</svg>"
    )
    return "".join(parts)


def svg_line_trend(
    title: str,
    labels: Sequence[str],
    series: Sequence[tuple[str, Sequence[int | float], str]],
    *,
    width: int = 640,
    height: int = 200,
) -> str:
    """Genera un gráfico de líneas multi-serie SVG offline."""
    xs = list(labels) or ["t0"]
    all_vals = [float(v) for _, vals, _ in series for v in vals]
    max_v = max(1.0, max(all_vals)) if all_vals else 1.0
    pad_l, pad_r, pad_t, pad_b = 42, 24, 30, 38
    plot_w, plot_h = width - pad_l - pad_r, height - pad_t - pad_b
    x_of = (lambda i: pad_l + plot_w / 2.0) if len(xs) == 1 else (lambda i: pad_l + (i / (len(xs) - 1)) * plot_w)

    def y_of(v: float) -> float:
        return pad_t + plot_h - (v / max_v) * plot_h
    parts = [
        _svg_open(width, height, title),
        f'<text x="4" y="18" font-size="12" font-weight="700" fill="var(--ink, #101828)">{_esc(title)}</text>',
    ]
    for g in range(5):
        y = pad_t + (g / 4.0) * plot_h
        val = round(max_v * (1.0 - g / 4.0))
        parts.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{width - pad_r}" y2="{y:.1f}" stroke="var(--bar-track, #eaecf0)"/>'
            f'<text x="{pad_l - 6}" y="{y + 4:.1f}" font-size="10" text-anchor="end" fill="var(--muted, #475467)">{val}</text>'
        )
    for s_name, vals, s_color in series:
        pts = " ".join(f"{x_of(i):.1f},{y_of(float(v)):.1f}" for i, v in enumerate(vals[: len(xs)]))
        parts.append(f'<polyline fill="none" stroke="{_esc(s_color)}" stroke-width="2.2" points="{pts}"/>')
        for i, v in enumerate(vals[: len(xs)]):
            parts.append(
                f'<circle cx="{x_of(i):.1f}" cy="{y_of(float(v)):.1f}" r="3.5" fill="{_esc(s_color)}">'
                f"<title>{_esc(s_name)} ({_esc(xs[i])}): {_esc(v)}</title></circle>"
            )
    for i, xl in enumerate(xs):
        parts.append(
            f'<text x="{x_of(i):.1f}" y="{height - 12}" font-size="10" text-anchor="middle" fill="var(--muted, #475467)">{_esc(xl[:14])}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def render_assessment_charts(doc: Mapping[str, Any], *, lang: str = "es") -> dict[str, str]:
    """Genera un conjunto estándar de gráficos SVG offline desde un assessment 1.1."""
    findings = [f for f in doc.get("findings", []) if isinstance(f, Mapping)]
    sev_counts = {s: 0 for s in SEVERITY_ORDER}
    cwe_counts: dict[str, int] = {}
    asset_sev: dict[str, dict[str, int]] = {}
    points: list[dict[str, Any]] = []
    confirmed = assigned = remediated = 0
    for f in findings:
        sev = str(f.get("severity") or "not_determined").strip().lower()
        if sev not in sev_counts:
            sev = "not_determined"
        sev_counts[sev] += 1
        st = str(f.get("status") or "").strip().lower()
        if st in {"confirmed", "open", "active"}:
            confirmed += 1
        if st in {"remediated", "closed", "mitigated", "resolved"}:
            remediated += 1
        gov_raw = f.get("governance")
        gov: Mapping[str, Any] = gov_raw if isinstance(gov_raw, Mapping) else {}
        if f.get("owner") or gov.get("owner"):
            assigned += 1
        asset = str(f.get("asset") or "unassigned").strip() or "unassigned"
        asset_sev.setdefault(asset, {s: 0 for s in SEVERITY_ORDER[:4]})
        if sev in asset_sev[asset]:
            asset_sev[asset][sev] += 1
        for cwe in f.get("cwe_ids") or []:
            c = str(cwe).strip()
            if c:
                cwe_counts[c] = cwe_counts.get(c, 0) + 1
        cvss = f.get("cvss_score")
        epss = f.get("epss_score")
        if cvss is not None and epss is not None:
            ra_raw = f.get("risk_adjustment")
            ra: Mapping[str, Any] = ra_raw if isinstance(ra_raw, Mapping) else {}
            points.append({
                "finding_id": f.get("finding_id") or "",
                "cvss": cvss,
                "epss": epss,
                "kev_status": f.get("kev_status") or ra.get("kev_status") or "",
            })

    assets_sorted = sorted(asset_sev.keys(), key=lambda a: sum(asset_sev[a].values()), reverse=True)[:8]
    is_es = lang == "es"
    sev_labels_es = {
        "critical": "Crítica",
        "high": "Alta",
        "medium": "Media",
        "low": "Baja",
        "info": "Informativa",
        "not_determined": "No determinada",
    }
    def _sev_label(s: str) -> str:
        return sev_labels_es.get(s, s) if is_es else s

    heat_assets = [
        ("Sin asignar" if (is_es and a == "unassigned") else a) for a in assets_sorted
    ]
    sev_cols = list(SEVERITY_ORDER[:4])
    heat_matrix = [[asset_sev[a][s] for s in sev_cols] for a in assets_sorted]
    heat_cols = [_sev_label(s) for s in sev_cols]
    return {
        "severity_bar": svg_bar_chart(
            "Distribución por severidad" if is_es else "Distribution by severity",
            [(_sev_label(s), sev_counts[s]) for s in SEVERITY_ORDER],
            colors=[SEVERITY_COLORS[s] for s in SEVERITY_ORDER],
        ),
        "asset_heatmap": svg_heatmap(
            "Mapa de calor Activo × Severidad" if is_es else "Asset × Severity heatmap",
            heat_cols,
            heat_assets,
            heat_matrix,
        ),
        "cvss_epss_scatter": svg_scatter_cvss_epss(
            "Dispersión CVSS vs EPSS" if is_es else "CVSS vs EPSS scatter",
            points,
        ),
        "triage_funnel": svg_funnel_chart(
            "Embudo de triage" if is_es else "Triage funnel",
            [
                ("Detectados" if is_es else "Detected", len(findings)),
                ("Confirmados" if is_es else "Confirmed", confirmed),
                ("Asignados" if is_es else "Assigned", assigned),
                ("Remediados" if is_es else "Remediated", remediated),
            ],
        ),
        "cwe_pareto": svg_pareto_chart(
            "Pareto de CWE" if is_es else "CWE Pareto",
            list(cwe_counts.items()),
        ),
    }


def render_interactive_charts_panel(doc: Mapping[str, Any], *, lang: str = "es") -> str:
    """Genera un panel HTML+SVG interactivo y offline (sin CDNs) con pestañas, tooltip y descarga SVG."""
    is_es = lang == "es"
    charts = render_assessment_charts(doc, lang=lang)
    labels: dict[str, str] = {
        "severity_bar": "Severidad" if is_es else "Severity",
        "asset_heatmap": "Mapa de calor" if is_es else "Heatmap",
        "cvss_epss_scatter": "CVSS vs EPSS",
        "triage_funnel": "Embudo de triage" if is_es else "Triage funnel",
        "cwe_pareto": "Pareto CWE" if is_es else "CWE Pareto",
    }
    dl_label = "Descargar SVG" if is_es else "Download SVG"
    theme_label = "Cambiar tema" if is_es else "Toggle theme"
    all_label = "Vista general" if is_es else "Overview"
    tabs = [
        f'<button type="button" class="loto-tab active" data-tab="all" aria-pressed="true">{_esc(all_label)}</button>'
    ]
    panels: list[str] = []
    for key, svg in charts.items():
        lbl = labels.get(key, key)
        tabs.append(
            f'<button type="button" class="loto-tab" data-tab="{_esc(key)}" aria-pressed="false">{_esc(lbl)}</button>'
        )
        panels.append(
            f'<figure class="loto-chart-card" data-chart-key="{_esc(key)}">'
            f'<figcaption class="loto-chart-head"><span>{_esc(lbl)}</span>'
            f'<button type="button" class="loto-dl-btn" data-dl-svg="{_esc(key)}">{_esc(dl_label)}</button>'
            f"</figcaption>{svg}</figure>"
        )
    return (
        f'<section class="loto-interactive-charts" data-theme="light" aria-label="{"Panel interactivo de gráficos" if is_es else "Interactive charts panel"}">'
        "<style>"
        ".loto-interactive-charts{--bg:#f8fafc;--card:#fff;--ink:#0f172a;--muted:#475467;--border:#cbd5e1;--bar-track:#eaecf0;--plot-empty:#f2f4f7;font-family:system-ui,sans-serif;background:var(--bg);color:var(--ink);padding:12px;border-radius:10px;border:1px solid var(--border)}"
        ".loto-interactive-charts[data-theme=dark]{--bg:#0f172a;--card:#1e293b;--ink:#f8fafc;--muted:#cbd5e1;--border:#334155;--bar-track:#334155;--plot-empty:#1e293b}"
        ".loto-chart-bar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:10px}"
        ".loto-tab,.loto-theme-btn,.loto-dl-btn{cursor:pointer;border:1px solid var(--border);background:var(--card);color:var(--ink);border-radius:6px;padding:4px 10px;font-size:12px}"
        ".loto-tab.active{background:#175cd3;color:#fff;border-color:#175cd3}"
        ".loto-chart-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:10px}"
        ".loto-chart-card{margin:0;background:var(--card);border:1px solid var(--border);border-radius:8px;padding:8px;overflow:auto}"
        ".loto-chart-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-size:12px;font-weight:600}"
        ".loto-svg-tooltip{position:fixed;pointer-events:none;background:#0f172a;color:#fff;padding:4px 8px;border-radius:4px;font-size:11px;display:none;z-index:9999}"
        "</style>"
        f'<div class="loto-chart-bar" role="tablist">{"".join(tabs)}'
        f'<button type="button" class="loto-theme-btn" data-theme-toggle>{_esc(theme_label)}</button></div>'
        f'<div class="loto-chart-grid">{"".join(panels)}</div>'
        '<div class="loto-svg-tooltip" role="tooltip"></div>'
        "<script>(function(){"
        "const root=document.currentScript.parentElement;"
        "const tip=root.querySelector('.loto-svg-tooltip');"
        "root.querySelectorAll('.loto-tab').forEach(b=>b.addEventListener('click',()=>{"
        "const t=b.dataset.tab;"
        "root.querySelectorAll('.loto-tab').forEach(x=>{const a=x===b;x.classList.toggle('active',a);x.setAttribute('aria-pressed',String(a));});"
        "root.querySelectorAll('.loto-chart-card').forEach(c=>{c.style.display=(t==='all'||c.dataset.chartKey===t)?'':'none';});"
        "}));"
        "const tb=root.querySelector('[data-theme-toggle]');"
        "if(tb)tb.addEventListener('click',()=>{root.dataset.theme=root.dataset.theme==='dark'?'light':'dark';});"
        "root.querySelectorAll('[data-dl-svg]').forEach(b=>b.addEventListener('click',()=>{"
        "const svg=root.querySelector('.loto-chart-card[data-chart-key=\"'+b.dataset.dlSvg+'\"] svg');"
        "if(!svg)return;"
        "const blob=new Blob([svg.outerHTML],{type:'image/svg+xml;charset=utf-8'});"
        "const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=b.dataset.dlSvg+'.svg';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);"
        "}));"
        "root.addEventListener('mousemove',e=>{"
        "const el=e.target.closest('svg rect, svg circle, svg path, svg polygon');"
        "const t=el&&el.querySelector('title');"
        "if(t&&t.textContent){tip.textContent=t.textContent;tip.style.display='block';tip.style.left=(e.clientX+12)+'px';tip.style.top=(e.clientY+12)+'px';}"
        "else{tip.style.display='none';}"
        "});"
        "root.addEventListener('mouseleave',()=>{tip.style.display='none';});"
        "})();</script></section>"
    )
