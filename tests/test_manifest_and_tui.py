"""Pruebas unitarias para `loto.manifest`, `loto.tui` (helpers) y extensiones de esquema 1.2/2.0."""
from __future__ import annotations

import pathlib
import tempfile
import unittest
from typing import Any

from loto.manifest import create_manifest, verify_manifest
from loto.schema import load_schema, validate
from loto.tui import _format_finding_detail, apply_finding_override


class TestManifestTuiAndSchema(unittest.TestCase):
    def test_manifest_create_verify_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sample = root / "sample.txt"
            sample.write_bytes(b"hello\r\nworld\r\n")

            created = create_manifest(root, classification="Confidencial")
            self.assertEqual(created["status"], "created")
            self.assertEqual(created["file_count"], 1)

            verified = verify_manifest(root)
            self.assertEqual(verified["status"], "verified")
            self.assertEqual(verified["errors"], [])

            # CRLF -> LF equivalence should remain verified
            sample.write_bytes(b"hello\nworld\n")
            verified_lf = verify_manifest(root)
            self.assertEqual(verified_lf["status"], "verified")

            # Content tamper must fail verification
            sample.write_bytes(b"tampered\n")
            failed = verify_manifest(root)
            self.assertEqual(failed["status"], "failed")
            self.assertIn("sha256:sample.txt", failed["errors"])

    def test_tui_apply_finding_override_and_detail(self) -> None:
        doc: dict[str, Any] = {
            "findings": [
                {
                    "finding_id": "F-001",
                    "title": "Demo finding",
                    "severity": "high",
                    "status": "confirmed",
                    "sources": ["osv-scanner", "grype"],
                    "reporting": {"ssvc": {"status": "not_determined", "decision": None}},
                }
            ]
        }
        updated = apply_finding_override(
            doc,
            "F-001",
            ssvc_decision="Act",
            vex_status="not_affected",
            vex_justification="Component not reachable in production build.",
        )
        self.assertEqual(updated["ssvc_decision"], "Act")
        self.assertEqual(updated["reporting"]["ssvc"]["decision"], "Act")
        self.assertEqual(updated["vex_status"], "not_affected")
        self.assertEqual(updated["vex_justification"], "Component not reachable in production build.")

        detail = _format_finding_detail(updated)
        self.assertIn("F-001", detail)
        self.assertIn("osv-scanner, grype", detail)

        with self.assertRaises(ValueError):
            apply_finding_override(doc, "F-001", ssvc_decision="Invalid")
        with self.assertRaises(KeyError):
            apply_finding_override(doc, "F-999", vex_status="fixed")

    def test_schema_accepts_triage_fields_and_modern_origins(self) -> None:
        schema = load_schema()
        self.assertIn("1.2", schema["properties"]["schema_version"]["enum"])
        self.assertIn("2.0", schema["properties"]["schema_version"]["enum"])
        origins = schema["properties"]["sources"]["items"]["properties"]["origin"]["enum"]
        for expected in ("osv-scanner", "terraform-plan", "k8s-audit", "cloudtrail", "garak", "pyrit"):
            self.assertIn(expected, origins)
        finding_props = schema["properties"]["findings"]["items"]["properties"]
        for field in ("ssvc_decision", "vex_status", "vex_justification", "sla_due_date", "sources"):
            self.assertIn(field, finding_props)
        # Ensure validator accepts schema version enum field safely
        self.assertIsInstance(validate({}, schema), list)


if __name__ == "__main__":
    unittest.main()
