"""Unit tests for remediation metrics, retest report, executive deck, dedupe, and Ed25519 signing."""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.dedupe import dedupe_findings  # noqa: E402
from loto.exporters.suite import (  # noqa: E402
    compute_remediation_metrics,
    export_executive_deck,
    export_retest_report,
)


class SuiteDedupeSigningTests(unittest.TestCase):
    def test_remediation_metrics_and_retest_report(self) -> None:
        base = {
            "assessment_id": "BASE-01",
            "created_at": "2026-12-01",
            "findings": [
                {"finding_id": "F-1", "title": "SQLi", "severity": "critical", "status": "open"},
                {"finding_id": "F-2", "title": "XSS", "severity": "high", "status": "open"},
                {"finding_id": "F-3", "title": "TLS", "severity": "medium", "status": "remediated"},
            ],
        }
        curr = {
            "assessment_id": "CURR-01",
            "created_at": "2026-12-15",
            "findings": [
                {"finding_id": "F-1", "title": "SQLi", "severity": "critical", "status": "remediated"},
                {"finding_id": "F-2", "title": "XSS", "severity": "high", "status": "open"},
                {"finding_id": "F-3", "title": "TLS", "severity": "medium", "status": "open"},
                {"finding_id": "F-4", "title": "IDOR", "severity": "high", "status": "open"},
            ],
        }
        m = compute_remediation_metrics(base, curr)
        self.assertEqual(m["remediated"], ["F-1"])
        self.assertEqual(m["persistent"], ["F-2"])
        self.assertEqual(m["reopened"], ["F-3"])
        self.assertEqual(m["new"], ["F-4"])
        self.assertEqual(m["elapsed_days"], 14)

        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "retest.html"
            res = export_retest_report(base, curr, out, lang="es")
            self.assertEqual(res["status"], "exported")
            text = out.read_text(encoding="utf-8")
            self.assertIn("Informe de Retest y Cierre", text)
            self.assertIn("F-1", text)
            self.assertIn("Aprobación y cierre humano", text)

    def test_executive_deck_export(self) -> None:
        doc = {
            "assessment_id": "DECK-01",
            "title": "Comité Directivo",
            "findings": [
                {"finding_id": "F-1", "title": "RCE", "severity": "critical", "kev_status": "listed", "cwe_ids": ["CWE-78"]},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "deck.html"
            res = export_executive_deck(doc, out, lang="es")
            self.assertEqual(res["status"], "exported")
            self.assertEqual(res["slides"], 6)
            text = out.read_text(encoding="utf-8")
            self.assertIn("ArrowRight", text)
            self.assertIn("Comité Directivo", text)

    def test_dedupe_findings_merges_and_flags_conflicts(self) -> None:
        doc = {
            "findings": [
                {"finding_id": "N-1", "title": "OpenSSL CVE", "asset": "api.local", "cve_ids": ["CVE-2026-1111"], "severity": "medium", "origin": "trivy"},
                {"finding_id": "N-2", "title": "OpenSSL CVE", "asset": "api.local", "cve_ids": ["cve-2026-1111"], "severity": "critical", "origin": "nuclei"},
                {"finding_id": "N-3", "title": "Headers", "asset": "web.local", "severity": "low", "origin": "zap"},
            ]
        }
        res = dedupe_findings(doc)
        self.assertEqual(res["input_count"], 3)
        self.assertEqual(res["output_count"], 2)
        self.assertEqual(res["merged_count"], 1)
        self.assertEqual(res["severity_conflicts"], 1)
        merged = [f for f in res["document"]["findings"] if f["asset"] == "api.local"][0]
        self.assertEqual(merged["severity"], "critical")
        self.assertTrue(merged["severity_conflict"])
        self.assertEqual(merged["sources"], ["nuclei", "trivy"])

    def test_ed25519_signing_roundtrip(self) -> None:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("optional cryptography extra not installed")
        from loto.signing import generate_ed25519_keypair, sign_file_ed25519, verify_file_ed25519

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            priv = root / "ed25519_priv.pem"
            pub = root / "ed25519_pub.pem"
            target = root / "MANIFEST.sha256.json"
            target.write_text('{"ok": true}\n', encoding="utf-8")
            generate_ed25519_keypair(priv, pub)
            signed = sign_file_ed25519(target, priv)
            sig = pathlib.Path(signed["signature"])
            ok = verify_file_ed25519(target, pub, sig)
            self.assertTrue(ok["valid"])
            target.write_text('{"ok": false}\n', encoding="utf-8")
            bad = verify_file_ed25519(target, pub, sig)
            self.assertFalse(bad["valid"])


if __name__ == "__main__":
    unittest.main()
