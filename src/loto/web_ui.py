"""Panel web local de solo lectura en 127.0.0.1 (stdlib http.server, sin CDN)."""
from __future__ import annotations

import html
import http.server
import json
import pathlib
from typing import Any


def render_ui_html(doc: dict[str, Any], *, title: str = "Agente Ciberseguridad Loto") -> str:
    """Genera un HTML offline interactivo para visualizar un assessment sin dependencias externas."""
    findings = [f for f in doc.get("findings", []) if isinstance(f, dict)]
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    rows: list[str] = []
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        if sev in counts:
            counts[sev] += 1
        fid = html.escape(str(f.get("finding_id") or ""))
        ftitle = html.escape(str(f.get("title") or ""))
        ssvc = html.escape(str(f.get("ssvc_decision") or (f.get("ssvc", {}).get("decision") if isinstance(f.get("ssvc"), dict) else "") or "Track"))
        vex = html.escape(str(f.get("vex_status") or "active"))
        rows.append(
            f"<tr data-sev='{html.escape(sev)}'><td>{fid}</td><td><span class='badge {html.escape(sev)}'>{html.escape(sev.upper())}</span></td>"
            f"<td>{ftitle}</td><td>{ssvc}</td><td>{vex}</td></tr>"
        )

    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0b1220; color: #e2e8f0; }}
  header {{ padding: 20px 28px; background: #111a2e; border-bottom: 1px solid #24324d; display: flex; justify-content: space-between; align-items: center; }}
  main {{ padding: 24px 28px; max-width: 1200px; margin: 0 auto; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: #111a2e; border: 1px solid #24324d; border-radius: 10px; padding: 14px 16px; }}
  .card strong {{ display: block; font-size: 1.6rem; margin-top: 4px; }}
  .controls {{ display: flex; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; }}
  input, select {{ background: #0f172a; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 8px 10px; }}
  table {{ width: 100%; border-collapse: collapse; background: #111a2e; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1f2b44; text-align: left; font-size: 0.92rem; }}
  th {{ background: #16223a; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }}
  .critical {{ background: #7f1d1d; color: #fecaca; }}
  .high {{ background: #7c2d12; color: #fed7aa; }}
  .medium {{ background: #713f12; color: #fef08a; }}
  .low {{ background: #1e3a8a; color: #bfdbfe; }}
  .info {{ background: #334155; color: #e2e8f0; }}
</style>
</head>
<body>
<header><h1>{html.escape(title)}</h1><span>Solo lectura · Local 127.0.0.1</span></header>
<main>
  <section class="kpis">
    <div class="card">Total<strong>{len(findings)}</strong></div>
    <div class="card">Críticos<strong>{counts['critical']}</strong></div>
    <div class="card">Altos<strong>{counts['high']}</strong></div>
    <div class="card">Medios<strong>{counts['medium']}</strong></div>
    <div class="card">Bajos<strong>{counts['low']}</strong></div>
  </section>
  <div class="controls">
    <input id="q" placeholder="Filtrar por ID o título..." aria-label="Filtrar hallazgos">
    <select id="sev" aria-label="Filtrar por severidad">
      <option value="">Todas las severidades</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
      <option value="info">Info</option>
    </select>
  </div>
  <table>
    <thead><tr><th>ID</th><th>Severidad</th><th>Título</th><th>SSVC</th><th>VEX</th></tr></thead>
    <tbody id="rows">{''.join(rows)}</tbody>
  </table>
</main>
<script>
const q = document.getElementById('q'), sev = document.getElementById('sev');
function apply() {{
  const term = q.value.toLowerCase(), s = sev.value;
  for (const tr of document.querySelectorAll('#rows tr')) {{
    const okQ = !term || tr.textContent.toLowerCase().includes(term);
    const okS = !s || tr.dataset.sev === s;
    tr.style.display = (okQ && okS) ? '' : 'none';
  }}
}}
q.addEventListener('input', apply); sev.addEventListener('change', apply);
</script>
</body></html>"""


def serve_ui(
    assessment_path: pathlib.Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
) -> None:
    """Inicia un servidor HTTP local de solo lectura en 127.0.0.1."""
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("Por seguridad, `serve --ui` solo permite enlace en 127.0.0.1 o localhost.")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                body = json.dumps({"status": "ok", "service": "loto-ui"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
            elif self.path == "/api/assessment":
                raw = assessment_path.read_bytes() if assessment_path.is_file() else b"{}"
                body = raw
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
            else:
                doc: dict[str, Any] = {}
                if assessment_path.is_file():
                    try:
                        parsed = json.loads(assessment_path.read_text(encoding="utf-8-sig"))
                        if isinstance(parsed, dict):
                            doc = parsed
                    except json.JSONDecodeError:
                        doc = {}
                body = render_ui_html(doc).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; img-src 'self' data:")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer((host, port), _Handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()
