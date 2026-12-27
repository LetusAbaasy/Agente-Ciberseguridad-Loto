"""Tests para src/loto/sanitize.py, las nuevas herramientas MCP (loto_ssvc_evaluate, loto_sanitize_preview) y action.yml."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.exporters import export_sarif, render_assessment_charts  # noqa: E402
from loto.mcp_server import TOOLS, handle_message  # noqa: E402
from loto.sanitize import sanitize_assessment, sanitize_text  # noqa: E402


class SanitizeAndNewMcpTests(unittest.TestCase):
    def test_sanitize_text_and_assessment(self) -> None:
        raw = (
            "Host 10.20.30.40 reported by alice@example.com "
            "with api_key=SUPERSECRET1234 and token AKIAIOSFODNN7EXAMPLE"
        )
        clean, counts = sanitize_text(raw)
        self.assertNotIn("10.20.30.40", clean)
        self.assertNotIn("alice@example.com", clean)
        self.assertNotIn("SUPERSECRET1234", clean)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", clean)
        self.assertGreaterEqual(counts["secrets"], 2)
        self.assertEqual(counts["emails"], 1)
        self.assertEqual(counts["private_ips"], 1)

        doc = {
            "assessment_id": "SAN-1",
            "findings": [
                {
                    "finding_id": "F-1",
                    "title": "Fuga en 192.168.1.50",
                    "notes": "contact bob@corp.local password=mysecretpw",
                }
            ],
        }
        san_doc, tot = sanitize_assessment(doc)
        self.assertIn("192.168.1.50", doc["findings"][0]["title"])
        self.assertNotIn("192.168.1.50", san_doc["findings"][0]["title"])
        self.assertNotIn("bob@corp.local", san_doc["findings"][0]["notes"])
        self.assertNotIn("mysecretpw", san_doc["findings"][0]["notes"])
        self.assertEqual(tot["private_ips"], 1)
        self.assertEqual(tot["emails"], 1)
        self.assertGreaterEqual(tot["secrets"], 1)

    def test_exporters_subpackage_facade(self) -> None:
        self.assertTrue(callable(export_sarif))
        self.assertTrue(callable(render_assessment_charts))

    def test_action_yml_exists_and_wires_pipeline(self) -> None:
        action_path = ROOT / "action.yml"
        self.assertTrue(action_path.is_file())
        content = action_path.read_text(encoding="utf-8")
        for token in (
            "using: \"composite\"",
            "loto.cli import",
            "loto.cli intel enrich",
            "loto.cli ssvc",
            "--format sarif",
            "upload-sarif",
        ):
            self.assertIn(token, content)

    def test_mcp_ssvc_evaluate_and_sanitize_preview(self) -> None:
        names = {t["name"] for t in TOOLS}
        self.assertIn("loto_ssvc_evaluate", names)
        self.assertIn("loto_sanitize_preview", names)

        doc = {
            "schema_version": "1.1",
            "assessment_id": "MCP-SSVC-1",
            "title": "Test SSVC",
            "classification": "Confidencial",
            "profile": "fast-triage",
            "findings": [
                {
                    "finding_id": "F-001",
                    "title": "RCE en 10.0.0.5",
                    "severity": "critical",
                    "status": "confirmed",
                    "confidence": "high",
                    "risk_adjustment": {"kev_status": "listed"},
                    "reporting": {"risk_adjustment": {"kev_status": "listed"}},
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "a.json").write_text(json.dumps(doc), encoding="utf-8")

            ssvc_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "loto_ssvc_evaluate", "arguments": {"path": "a.json"}},
                },
                root=root,
            )
            self.assertIsNotNone(ssvc_resp)
            ssvc_data = json.loads(ssvc_resp["result"]["content"][0]["text"])
            self.assertEqual(ssvc_data["status"], "evaluated-in-memory")
            self.assertTrue(ssvc_data["read_only"])

            san_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "loto_sanitize_preview",
                        "arguments": {"path": "a.json"},
                    },
                },
                root=root,
            )
            self.assertIsNotNone(san_resp)
            san_data = json.loads(san_resp["result"]["content"][0]["text"])
            self.assertEqual(san_data["redactions"]["private_ips"], 1)
            self.assertNotIn("10.0.0.5", json.dumps(san_data["sanitized_assessment"]))


if __name__ == "__main__":
    unittest.main()
