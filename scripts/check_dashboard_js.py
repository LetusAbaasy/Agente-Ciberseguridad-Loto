"""Valida la sintaxis del JavaScript embebido en `dashboard.html` usando `node --check` si está disponible."""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.exports import dashboard_dual  # noqa: E402

_SCRIPT_RE = re.compile(r"<script(?:\s+[^>]*)?>(.*?)</script>", re.DOTALL | re.IGNORECASE)


def main() -> int:
    node = shutil.which("node")
    if not node:
        print("SKIP: node not found in PATH")
        return 0
    doc = {
        "schema_version": "1.1",
        "assessment_id": "LOTO-JS-CHECK",
        "title": "Dashboard JS Syntax Check",
        "findings": [
            {
                "finding_id": "F-001",
                "title": "Sample",
                "severity": "high",
                "status": "open",
                "asset": "app.local",
                "compliance_frameworks": ["ISO 27001"],
            }
        ],
    }
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "dashboard.html"
        dashboard_dual(doc, out, lang="es", artifact_links=[{"path": "report.pdf", "label": "PDF", "category": "report", "ext": "pdf"}])
        html_text = out.read_text(encoding="utf-8")
        scripts = _SCRIPT_RE.findall(html_text)
        if not scripts:
            print("ERROR: no <script> blocks found")
            return 1
        for idx, code in enumerate(scripts, 1):
            js_file = pathlib.Path(tmp) / f"block_{idx}.js"
            js_file.write_text(code, encoding="utf-8")
            proc = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True, check=False)  # noqa: S603
            if proc.returncode != 0:
                print(f"JS syntax error in block {idx}:\n{proc.stderr}")
                return proc.returncode
        print(f"OK: validated {len(scripts)} embedded <script> block(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
