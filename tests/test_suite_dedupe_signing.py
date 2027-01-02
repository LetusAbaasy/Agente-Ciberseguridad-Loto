"""Unit tests for remediation metrics, retest report, executive deck, dedupe, and Ed25519 signing."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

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

    def test_scoped_approval_signature_roundtrip_and_tamper_detection(self) -> None:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("optional cryptography extra not installed")
        from loto.signing import generate_ed25519_keypair, sign_approval, verify_approval

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            private_key = root / "approval-private.pem"
            public_key = root / "approval-public.pem"
            generate_ed25519_keypair(private_key, public_key)
            approval = {
                "identity": "analyst@example.test",
                "case": "CASE-1",
                "destination": "api.virustotal.com",
                "scope": {"connector": "virustotal", "indicator": "CVE-2026-1234"},
                "expires_at": "2027-01-03T00:00:00Z",
            }
            signed = sign_approval(approval, private_key)
            self.assertTrue(verify_approval(signed, public_key)["valid"])
            tampered = dict(signed, case="CASE-2")
            self.assertFalse(verify_approval(tampered, public_key)["valid"])

            from loto.privacy import request_external

            result = request_external(
                "CVE-2026-1234",
                "api.virustotal.com",
                "vulnerability lookup",
                "Pública",
                secure_channel=True,
                approval=signed,
                identity="analyst@example.test",
                case="CASE-1",
                scope={"connector": "virustotal", "indicator": "CVE-2026-1234"},
                signature_public_key=public_key,
                require_signature=True,
                profile="lab",
                now=datetime(2027, 1, 2, tzinfo=timezone.utc),
            )
            self.assertEqual(result["status"], "ready-not-executed")
            self.assertTrue(result["policy_decision"]["allowed"])
            self.assertTrue(verify_approval(signed, public_key)["valid"])

            tampered_result = request_external(
                "CVE-2026-1234",
                "api.virustotal.com",
                "vulnerability lookup",
                "Pública",
                secure_channel=True,
                approval=tampered,
                identity="analyst@example.test",
                case="CASE-1",
                scope={"connector": "virustotal", "indicator": "CVE-2026-1234"},
                signature_public_key=public_key,
                require_signature=True,
                now=datetime(2027, 1, 2, tzinfo=timezone.utc),
            )
            self.assertEqual(tampered_result["status"], "approval-required")
            self.assertIn(
                "signature-invalid-signature",
                tampered_result["approval"]["validation"]["errors"],
            )

    def test_signed_approval_cli_gates_external_request_without_network(self) -> None:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("optional cryptography extra not installed")
        from loto.cli import main as cli_main
        from loto.signing import generate_ed25519_keypair

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            private_key = root / "approval-private.pem"
            public_key = root / "approval-public.pem"
            approval_input = root / "approval.json"
            signed_approval = root / "approval.signed.json"
            generate_ed25519_keypair(private_key, public_key)
            approval_input.write_text(
                json.dumps(
                    {
                        "identity": "analyst@example.test",
                        "case": "CASE-1",
                        "destination": "api.virustotal.com",
                        "scope": {"connector": "virustotal", "indicator": "CVE-2026-1234"},
                        "expires_at": "2035-01-03T00:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "approval",
                            "sign",
                            str(approval_input),
                            "--private-key",
                            str(private_key),
                            "--output",
                            str(signed_approval),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "approval",
                            "verify",
                            str(signed_approval),
                            "--public-key",
                            str(public_key),
                        ]
                    ),
                    0,
                )
                request_args = [
                    "mcp",
                    "request",
                    "virustotal",
                    "--indicator",
                    "CVE-2026-1234",
                    "--approval-file",
                    str(signed_approval),
                    "--approval-public-key",
                    str(public_key),
                    "--require-signed-approval",
                    "--identity",
                    "analyst@example.test",
                    "--case-id",
                    "CASE-1",
                    "--scope-json",
                    '{"connector":"virustotal","indicator":"CVE-2026-1234"}',
                    "--profile",
                    "lab",
                    "--secure-channel",
                    "--no-cache",
                ]
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(cli_main(request_args), 0)
                self.assertEqual(json.loads(output.getvalue())["status"], "ready-not-executed")

                tampered = json.loads(signed_approval.read_text(encoding="utf-8"))
                tampered["case"] = "CASE-2"
                signed_approval.write_text(json.dumps(tampered), encoding="utf-8")
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(cli_main(request_args), 0)
                rejected = json.loads(output.getvalue())
                self.assertEqual(rejected["status"], "approval-required")
                self.assertFalse(rejected["network_used"])

    def test_signed_approval_gates_mocked_transport(self) -> None:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("optional cryptography extra not installed")
        from loto.integrations import TransportPolicy, TransportResponse, execute_request
        from loto.signing import generate_ed25519_keypair, sign_approval

        class FakeTransport:
            def __init__(self) -> None:
                self.calls = 0

            def send(
                self,
                url: str,
                *,
                method: str = "GET",
                headers: Mapping[str, str] | None = None,
                body: bytes | None = None,
                timeout: float = 10.0,
            ) -> TransportResponse:
                self.calls += 1
                return TransportResponse(200, {"ok": True})

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            private_key = root / "approval-private.pem"
            public_key = root / "approval-public.pem"
            generate_ed25519_keypair(private_key, public_key)
            approval = sign_approval(
                {
                    "identity": "analyst@example.test",
                    "case": "CASE-1",
                    "destination": "api.virustotal.com",
                    "scope": {"connector": "virustotal", "indicator": "CVE-2026-1234"},
                    "expires_at": "2035-01-03T00:00:00Z",
                },
                private_key,
            )
            transport = FakeTransport()

            def run(record: dict[str, Any]) -> dict[str, Any]:
                return execute_request(
                    "virustotal",
                    "CVE-2026-1234",
                    "Pública",
                    secure_channel=True,
                    policy=TransportPolicy(
                        enabled=True,
                        allowed_destinations=("api.virustotal.com",),
                    ),
                    transport=transport,
                    approval=record,
                    identity="analyst@example.test",
                    case="CASE-1",
                    scope={"connector": "virustotal", "indicator": "CVE-2026-1234"},
                    signature_public_key=public_key,
                    require_signed_approval=True,
                )

            response = run(approval)
            self.assertEqual(response["status"], "executed")
            self.assertEqual(transport.calls, 1)

            tampered = dict(approval, case="CASE-2")
            denied = run(tampered)
            self.assertEqual(denied["status"], "approval-required")
            self.assertFalse(denied["network_used"])
            self.assertEqual(transport.calls, 1)


if __name__ == "__main__":
    unittest.main()
