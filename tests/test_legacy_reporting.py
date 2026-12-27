from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from datetime import datetime

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.legacy_reporting import (  # noqa: E402
    add_chat_history,
    create_manifest,
    generate_assessment,
    validate_assessment,
    verify_manifest,
)


class LegacyReportingTests(unittest.TestCase):
    def test_generate_replaces_new_script_without_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "input.json"
            source.write_text(
                json.dumps(
                    {"findings": [{"title": "Local result", "severity": "high"}]}
                ),
                encoding="utf-8",
            )
            output = root / ".loto-local" / "case"
            result = generate_assessment(source, output, root=root)
            self.assertEqual(result["status"], "generated")
            self.assertTrue((output / "assessment.json").is_file())
            self.assertTrue((output / "report.md").is_file())
            report_text = (output / "report.md").read_text(encoding="utf-8")
            self.assertIn("Hallazgos", report_text)
            self.assertIn("report-charts/severity_bar.svg", report_text)
            self.assertTrue((output / "report.pdf").read_bytes().startswith(b"%PDF"))
            self.assertEqual(result["dashboard"], str(output / "dashboard.html"))
            self.assertTrue((output / "dashboard.html").is_file())
            dashboard = (output / "dashboard.html").read_text(encoding="utf-8")
            self.assertIn('lang="es"', dashboard)
            self.assertIn("artifacts-panel", dashboard)
            self.assertIn("assessment.json", dashboard)
            self.assertEqual(
                validate_assessment(output / "assessment.json")["status"], "validated"
            )
            self.assertEqual(verify_manifest(output)["status"], "verified")

    def test_manifest_normalizes_text_and_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "note.txt").write_bytes(b"one\r\ntwo\r\n")
            create_manifest(root)
            self.assertEqual(verify_manifest(root)["status"], "verified")
            (root / "note.txt").write_text("changed\n", encoding="utf-8")
            self.assertEqual(verify_manifest(root)["status"], "failed")

    def test_chat_history_uses_workspace_language_and_updates_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "workspace.json").write_text(
                json.dumps({"workspace": str(root), "language": "es"}), encoding="utf-8"
            )
            result = add_chat_history(
                root,
                "CASE/001",
                "Resumen local",
                timestamp=datetime(2026, 12, 26, 21, 2, 40),
            )
            history = root / "historial-chats"
            self.assertEqual(result["status"], "created")
            self.assertTrue((history / "20261226-210240-CASE-001.md").is_file())
            self.assertTrue((history / "MANIFEST.sha256.json").is_file())
            self.assertIn(
                "CASE-001", (history / "INDEX.md").read_text(encoding="utf-8")
            )


if __name__ == "__main__":
    unittest.main()
