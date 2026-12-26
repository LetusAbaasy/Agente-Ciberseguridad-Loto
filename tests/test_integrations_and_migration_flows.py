"""Pruebas de integración con mocks locales para migración 1.0→1.1 y flujos de integrations.py."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from loto import __version__
from loto.assessment import schema_errors
from loto.integrations import IndicatorCache, connector, request
from loto.migration import MigrationError, migrate_document, migrate_path
from loto.security import generate_sbom


def _legacy_assessment_v1() -> dict:
    return {
        "schema_version": "1.0",
        "assessment_id": "LOTO-LEGACY-001",
        "title": "Evaluación heredada de laboratorio",
        "classification": "Confidencial",
        "created_at": "2026-01-15T10:00:00+00:00",
        "objective": "Validar hallazgos históricos antes de migrar",
        "residual_risk": "Bajo en entorno aislado",
        "limitations": ["Exportado desde esquema 1.0"],
        "human_review": {"pending_decisions": ["Confirmar cierre de hallazgo F-001"]},
        "scope": {"targets": ["legacy-host"]},
        "asset_context": {"environment": "lab"},
        "sources": [{"id": "SRC-LEGACY"}],
        "detections": [{"id": "DET-LEGACY"}],
        "control_validations": [{"id": "CV-LEGACY"}],
        "legacy_extra_field": {"note": "Debe reportarse como omitido"},
        "findings": [
            {
                "id": "F-001",
                "title": "Servicio expuesto sin TLS",
                "severity": "high",
                "evidence": "Puerto 8080 accesible en red de pruebas",
            }
        ],
    }


class SchemaMigrationIntegrationTests(unittest.TestCase):
    def test_migrate_1_0_to_1_1_preserves_metadata_and_reports_omitted(self) -> None:
        doc = _legacy_assessment_v1()
        result = migrate_document(doc, "a" * 64, profile="production")
        migrated = result.document
        report = result.report

        self.assertEqual(migrated["schema_version"], "1.1")
        self.assertEqual(migrated["assessment_id"], "LOTO-LEGACY-001")
        self.assertEqual(migrated["title"], "Evaluación heredada de laboratorio")
        self.assertEqual(migrated["objective"], "Validar hallazgos históricos antes de migrar")
        self.assertEqual(migrated["profile"], "production")
        self.assertEqual(migrated["policy"]["active_scans"], "approval-required")
        self.assertEqual(migrated["policy"]["external_queries"], "approval-required")
        self.assertIn("Exportado desde esquema 1.0", migrated["limitations"])
        self.assertIn(
            "Confirmar cierre de hallazgo F-001",
            migrated["human_review"]["pending_decisions"],
        )
        self.assertEqual(schema_errors(migrated), [])

        self.assertEqual(report["status"], "migrated")
        self.assertEqual(report["source_version"], "1.0")
        self.assertEqual(report["target_version"], "1.1")
        self.assertEqual(report["finding_count_before"], 1)
        self.assertEqual(report["finding_count_after"], 1)
        self.assertFalse(report["silent_loss"])
        self.assertTrue(report["human_review_required"])
        self.assertIn("legacy_extra_field", report["omitted_fields"])
        self.assertIn(
            "scope (reconstruido para evitar referencias inconsistentes)",
            report["omitted_fields"],
        )

    def test_migrate_profiles_set_expected_policies(self) -> None:
        doc = _legacy_assessment_v1()
        expected = {
            "lab": ("allowed-within-authorized-lab", "allowed-within-authorized-lab"),
            "fast-triage": ("approval-required", "blocked"),
            "production": ("approval-required", "approval-required"),
        }
        for profile, (ext_policy, scan_policy) in expected.items():
            with self.subTest(profile=profile):
                migrated = migrate_document(doc, "b" * 64, profile=profile).document
                self.assertEqual(migrated["policy"]["external_queries"], ext_policy)
                self.assertEqual(migrated["policy"]["active_scans"], scan_policy)

    def test_migrate_1_1_document_is_unchanged(self) -> None:
        migrated_v11 = migrate_document(_legacy_assessment_v1(), "c" * 64).document
        second_pass = migrate_document(migrated_v11, "d" * 64)
        self.assertEqual(second_pass.report["status"], "unchanged")
        self.assertEqual(second_pass.report["transformed_fields"], [])
        self.assertEqual(second_pass.report["omitted_fields"], [])
        self.assertEqual(second_pass.document, migrated_v11)

    def test_migrate_rejects_unsupported_version_and_invalid_findings(self) -> None:
        with self.assertRaises(MigrationError) as ctx_ver:
            migrate_document({"schema_version": "0.9", "findings": []}, "0" * 64)
        self.assertEqual(ctx_ver.exception.issue["code"], "unsupported_schema_version")

        with self.assertRaises(MigrationError) as ctx_find:
            migrate_document({"schema_version": "1.0", "findings": "not-a-list"}, "0" * 64)
        self.assertEqual(ctx_find.exception.issue["code"], "invalid_legacy_findings")

    def test_migrate_with_mock_adapter_delegates_conversion(self) -> None:
        base_doc = migrate_document(_legacy_assessment_v1(), "e" * 64).document
        adapter = mock.Mock()
        adapter.records_from_findings.return_value = [{"id": "REC-1"}]
        adapter.build_assessment.return_value = base_doc

        res = migrate_document(
            _legacy_assessment_v1(),
            "f" * 64,
            profile="lab",
            adapter=adapter,
        )
        adapter.records_from_findings.assert_called_once()
        adapter.build_assessment.assert_called_once_with(
            [{"id": "REC-1"}],
            "assessment-1.0",
            "f" * 64,
            "Confidencial",
            "advisory",
        )
        self.assertEqual(res.document["profile"], "lab")
        self.assertEqual(res.report["status"], "migrated")

    def test_migrate_path_refuses_to_overwrite_existing_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "legacy.json"
            output = root / "migrated.json"
            report = root / "report.json"
            source.write_text(json.dumps(_legacy_assessment_v1()), encoding="utf-8")

            summary = migrate_path(source, output, report, profile="fast-triage")
            self.assertEqual(summary["status"], "migrated")
            self.assertTrue(output.is_file())
            self.assertTrue(report.is_file())

            with self.assertRaises(MigrationError) as ctx:
                migrate_path(source, output, report, profile="fast-triage")
            self.assertEqual(ctx.exception.issue["code"], "output_exists")


class IntegrationsApprovalFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.valid_expiry = (self.now + timedelta(hours=2)).isoformat()
        self.expired_expiry = (self.now - timedelta(minutes=5)).isoformat()

    def _bound_approval(self, **overrides: object) -> dict[str, object]:
        record: dict[str, object] = {
            "identity": "analyst@example.org",
            "case": "CASE-100",
            "destination": "api.virustotal.com",
            "scope": {"connector": "virustotal", "indicator": "*"},
            "expires_at": self.valid_expiry,
        }
        record.update(overrides)
        return record

    def test_rejects_unallowlisted_destination(self) -> None:
        res = request(
            "virustotal",
            "203.0.113.10",
            "Pública",
            destination="evil.attacker.invalid",
            approved=True,
            secure_channel=True,
            now=self.now,
        )
        self.assertEqual(res["status"], "destination-not-allowlisted")
        self.assertEqual(res["result"], "not-executed")
        self.assertFalse(res["network_used"])

    def test_rejects_invalid_approval_bindings(self) -> None:
        cases = [
            ("expired", {"expires_at": self.expired_expiry}, "expired"),
            ("identity-mismatch", {"identity": "other@example.org"}, "identity-mismatch"),
            ("case-mismatch", {"case": "CASE-999"}, "case-mismatch"),
            ("destination-mismatch", {"destination": "api.shodan.io"}, "destination-mismatch"),
            ("scope-mismatch", {"scope": {"connector": "shodan", "indicator": "*"}}, "scope-mismatch"),
            ("missing-expiry", {"expires_at": None}, "missing-expiry"),
        ]
        for label, override, expected_err in cases:
            with self.subTest(case=label):
                res = request(
                    "virustotal",
                    "203.0.113.10",
                    "Pública",
                    secure_channel=True,
                    approval=self._bound_approval(**override),
                    identity="analyst@example.org",
                    case="CASE-100",
                    scope={"connector": "virustotal", "indicator": "203.0.113.10"},
                    now=self.now,
                )
                self.assertEqual(res["status"], "approval-required")
                self.assertEqual(res["reason"], "approval-binding-invalid")
                self.assertIn(expected_err, res["approval"]["validation"]["errors"])

    def test_rejects_bound_context_without_approval_record(self) -> None:
        res = request(
            "shodan",
            "203.0.113.10",
            "Pública",
            approved=True,
            secure_channel=True,
            identity="analyst@example.org",
            case="CASE-100",
            scope={"connector": "shodan", "indicator": "203.0.113.10"},
            now=self.now,
        )
        self.assertEqual(res["status"], "approval-required")
        self.assertEqual(res["reason"], "bound-approval-required")

    def test_rejects_restricted_classification_and_insecure_channel(self) -> None:
        blocked = request(
            "otx",
            "203.0.113.10",
            "Confidencial",
            approved=True,
            secure_channel=True,
            now=self.now,
        )
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(blocked["reason"], "restricted-classification")

        insecure = request(
            "otx",
            "203.0.113.10",
            "Pública",
            approved=True,
            secure_channel=False,
            now=self.now,
        )
        self.assertEqual(insecure["status"], "secure-channel-required")

    def test_valid_reusable_approval_writes_audit_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = pathlib.Path(tmp) / "audit.jsonl"
            res = request(
                "virustotal",
                "203.0.113.10",
                "Pública",
                secure_channel=True,
                audit_output=str(audit_path),
                approval=self._bound_approval(),
                identity="analyst@example.org",
                case="CASE-100",
                scope={"connector": "virustotal", "indicator": "203.0.113.10"},
                now=self.now,
            )
            self.assertEqual(res["status"], "ready-not-executed")
            self.assertTrue(res["approval_reuse"]["enabled"])
            self.assertFalse(res["network_used"])
            self.assertTrue(audit_path.is_file())
            lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            event = json.loads(lines[0])
            self.assertEqual(event["event"], "external.request")
            self.assertEqual(event["status"], "ready-not-executed")

    def test_request_with_mocked_gateway_caches_only_ready_responses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = pathlib.Path(tmp) / "cache.json"
            with mock.patch("loto.integrations.request_external") as mock_gw:
                mock_gw.return_value = {
                    "status": "approval-required",
                    "network_used": False,
                    "result": "not-executed",
                }
                rejected = request(
                    "abuseipdb",
                    "203.0.113.20",
                    "Pública",
                    cache_path=cache_path,
                    now=self.now,
                )
                self.assertFalse(rejected["cache_hit"])
                self.assertEqual(IndicatorCache(cache_path).stats(now=self.now)["total_entries"], 0)

                mock_gw.return_value = {
                    "status": "ready-not-executed",
                    "network_used": False,
                    "result": "not-executed",
                }
                first = request(
                    "abuseipdb",
                    "203.0.113.20",
                    "Pública",
                    approved=True,
                    secure_channel=True,
                    cache_path=cache_path,
                    now=self.now,
                )
                self.assertFalse(first["cache_hit"])
                self.assertEqual(mock_gw.call_count, 2)

                second = request(
                    "abuseipdb",
                    "203.0.113.20",
                    "Pública",
                    approved=True,
                    secure_channel=True,
                    cache_path=cache_path,
                    now=self.now + timedelta(seconds=30),
                )
                self.assertTrue(second["cache_hit"])
                self.assertEqual(mock_gw.call_count, 2)

    def test_invalid_connector_and_empty_indicator_raise(self) -> None:
        with self.assertRaises(ValueError):
            connector("unknown-connector")
        with self.assertRaises(ValueError):
            request("virustotal", "   ", "Pública")


class PackageVersionConsistencyTests(unittest.TestCase):
    def test_sbom_uses_package_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = pathlib.Path(tmp) / "README.md"
            sample.write_text("loto", encoding="utf-8")
            sbom = generate_sbom(pathlib.Path(tmp))
            self.assertEqual(sbom["metadata"]["component"]["version"], __version__)
            self.assertEqual(__version__, "1.0.0")


if __name__ == "__main__":
    unittest.main()
