import datetime
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.application import AssessmentService
from loto.compatibility import compatibility
from loto.observability import append_event, verify_audit


class ModernizationDeliveryTests(unittest.TestCase):
    def test_workspace_profiles_define_friction_by_environment(self):
        from loto.profiles import policy
        lab = policy("lab")
        self.assertEqual(lab["external_queries"], "allowed-within-authorized-lab")
        self.assertEqual(lab["active_scans"], "allowed-within-authorized-lab")
        self.assertEqual(lab["mutations"], "allowed-within-authorized-lab")
        self.assertEqual(lab["deletions"], "allowed-within-authorized-lab")
        self.assertEqual(policy("fast-triage")["active_scans"], "blocked")
        self.assertEqual(policy("production")["active_scans"], "approval-required")

    def test_operation_policy_fails_closed_by_profile(self):
        from loto.profiles import evaluate_operation_policy

        self.assertFalse(evaluate_operation_policy("fast-triage", "external_queries")["allowed"])
        self.assertFalse(evaluate_operation_policy("fast-triage", "active_scans", approved=True)["allowed"])
        self.assertTrue(evaluate_operation_policy("production", "external_queries", approved=True)["allowed"])
        self.assertFalse(evaluate_operation_policy("lab", "external_queries", approved=True)["allowed"])
        self.assertTrue(evaluate_operation_policy("lab", "external_queries", authorized_lab=True)["allowed"])
        with self.assertRaises(ValueError):
            evaluate_operation_policy("unknown", "external_queries")

    def test_structured_validation_reports_paths(self):
        service = AssessmentService()
        result = service.validate({"schema_version": "1.1", "findings": []})
        self.assertEqual(result.status, "invalid")
        self.assertTrue(result.errors)
        self.assertTrue(all(issue.path for issue in result.errors))
        self.assertTrue(all(issue.code for issue in result.errors))

    def test_empty_assessment_is_valid_without_claiming_safety(self):
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / "assessment.json"
            from loto.cli import main
            self.assertEqual(main(["init", "--output", str(target)]), 0)
            doc = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(doc["findings"], [])
            self.assertIn("revisión", " ".join(doc["human_review"]["pending_decisions"]).lower())
            self.assertEqual(main(["validate", str(target)]), 0)

    def test_migrate_legacy_document_preserves_count_and_reports_loss(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            source = root_path / "legacy.json"
            output = root_path / "migrated.json"
            report = root_path / "migration.json"
            source.write_text(json.dumps({
                "schema_version": "1.0",
                "assessment_id": "LEGACY-001",
                "title": "Legacy assessment",
                "classification": "Confidencial",
                "findings": [{"id": "F-1", "title": "Observed port", "severity": "not_determined"}],
                "legacy_extension": {"internal": True},
            }), encoding="utf-8")
            from loto.cli import main
            self.assertEqual(main(["migrate", str(source), "--output", str(output), "--report", str(report)]), 0)
            migrated = json.loads(output.read_text(encoding="utf-8"))
            result = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(migrated["schema_version"], "1.1")
            self.assertEqual(len(migrated["findings"]), 1)
            self.assertFalse(result["silent_loss"])
            self.assertTrue(result["omitted_fields"])
            self.assertEqual(main(["validate", str(output)]), 0)

    def test_migration_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            source = root_path / "legacy.json"
            output = root_path / "migrated.json"
            source.write_text(json.dumps({"schema_version": "2.0", "findings": []}), encoding="utf-8")
            output.write_text("existing", encoding="utf-8")
            from loto.cli import main
            self.assertEqual(main(["migrate", str(source), "--output", str(output)]), 1)
            self.assertEqual(output.read_text(encoding="utf-8"), "existing")

    def test_structured_logs_redact_sensitive_fields(self):
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root) / "events.jsonl"
            append_event(path, "external.request", token="secret-value", destination="public.example")
            event = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(event["token"], "[REDACTED]")
            self.assertEqual(event["destination"], "public.example")

    def test_case_manifest_detects_tampering(self):
        from loto.cases import create_manifest, init_case, verify_case
        with tempfile.TemporaryDirectory() as root:
            case = pathlib.Path(root) / "case-001"
            init_case(case, "case-001")
            (case / "evidence" / "sample.txt").write_text("synthetic", encoding="utf-8")
            create_manifest(case)
            self.assertEqual(verify_case(case)["status"], "verified")
            (case / "evidence" / "sample.txt").write_text("changed", encoding="utf-8")
            self.assertEqual(verify_case(case)["status"], "failed")

    def test_privacy_gateway_fails_closed_and_minimizes(self):
        from loto.privacy import request_external
        unsafe = "https://" + "public.example/path?secret=1"
        safe = "https://" + "public.example/path"
        blocked = request_external(unsafe, "api.example", "test", "unknown")
        self.assertEqual(blocked["status"], "blocked")
        result = request_external(safe, "api.example", "test", "unknown")
        self.assertEqual(result["status"], "approval-required")
        self.assertEqual(result["indicator"], safe)
        self.assertFalse(result["network_used"])
        self.assertIn("shell", result["not_intercepted"])

    def test_lab_external_query_requires_signed_bound_approval(self):
        from loto.privacy import request_external

        result = request_external(
            "CVE-2026-1234",
            "api.example",
            "vulnerability lookup",
            "Pública",
            approved=True,
            secure_channel=True,
            profile="lab",
        )
        self.assertEqual(result["status"], "approval-required")
        self.assertEqual(result["reason"], "signed-lab-approval-required")
        self.assertFalse(result["network_used"])

    def test_bound_approval_requires_identity_case_scope_destination_and_expiry(self):
        from loto.privacy import request_external
        now = datetime.datetime(2026, 12, 23, tzinfo=datetime.timezone.utc)
        approval = {
            "identity": "analyst@example.test", "case": "CASE-1",
            "scope": {"indicator": "CVE-1"}, "destination": "api.example",
            "expires_at": "2026-12-24T00:00:00Z",
        }
        result = request_external("CVE-1", "api.example", "test", "Pública", secure_channel=True,
                                 approval=approval, identity="analyst@example.test", case="CASE-1",
                                 scope={"indicator": "CVE-1"}, now=now)
        self.assertEqual(result["status"], "ready-not-executed")
        expired = dict(approval, expires_at="2026-12-22T00:00:00Z")
        result = request_external("CVE-1", "api.example", "test", "Pública", secure_channel=True,
                                 approval=expired, identity="analyst@example.test", case="CASE-1",
                                 scope={"indicator": "CVE-1"}, now=now)
        self.assertEqual(result["status"], "approval-required")
        self.assertIn("expired", result["approval"]["validation"]["errors"])

    def test_bounded_approval_can_be_reused_for_minimized_indicators(self):
        from loto.privacy import request_external
        now = datetime.datetime(2026, 12, 23, tzinfo=datetime.timezone.utc)
        approval = {
            "identity": "analyst@example.test", "case": "CASE-1",
            "scope": {"indicator": "*", "purpose": "vulnerability lookup"},
            "destination": "api.example", "expires_at": "2026-12-24T00:00:00Z",
        }
        result = request_external(
            "CVE-2026-2", "api.example", "vulnerability lookup", "Pública",
            secure_channel=True, approval=approval, identity="analyst@example.test",
            case="CASE-1", scope={"indicator": "CVE-2026-2", "purpose": "vulnerability lookup"}, now=now,
        )
        self.assertEqual(result["status"], "ready-not-executed")
        self.assertTrue(result["approval_reuse"]["enabled"])
        self.assertEqual(result["approval_reuse"]["bound_to"], ["identity", "case", "scope", "destination", "expiry"])

    def test_connector_rejects_destination_outside_allowlist(self):
        from loto.integrations import request
        result = request("virustotal", "CVE-1", "Pública", destination="evil.example", approved=True, secure_channel=True)
        self.assertEqual(result["status"], "destination-not-allowlisted")
        self.assertFalse(result["network_used"])

    def test_parser_registry_declares_safe_limits(self):
        from loto.parser_plugins import registry
        plugins = registry()
        self.assertTrue(plugins)
        self.assertTrue(all(item["network"] is False and item["executes_input"] is False for item in plugins))

    def test_exports_and_rules_require_review(self):
        from loto.exports import (
            dashboard_dual,
            export_docx,
            export_markdown,
            export_pdf,
            validate_docx,
        )
        from loto.rules import candidate, validate
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root)
            document = {"classification": "Confidencial", "profile": "fast-triage", "findings": []}
            dashboard_dual(document, target / "dashboard.html", "es")
            export_markdown(document, target / "report.md", "es")
            export_pdf(document, target / "report.pdf", lang="es")
            export_docx(document, target / "report.docx", "es")
            self.assertIn("offline", (target / "dashboard.html").read_text(encoding="utf-8").lower())
            self.assertEqual(validate_docx(target / "report.docx")["status"], "valid")
            self.assertEqual(validate("sigma", candidate("sigma", "Candidate", "t1059"))["status"], "failed")

    def test_connectors_are_disabled_by_default(self):
        from loto.integrations import CONNECTORS
        self.assertTrue(CONNECTORS)
        self.assertTrue(all(item["enabled"] is False for item in CONNECTORS.values()))

    def test_audit_is_tamper_evident_and_retained(self):
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root) / "audit.jsonl"
            append_event(path, "one", value="safe")
            append_event(path, "two", token="secret")
            self.assertEqual(verify_audit(path)["status"], "verified")
            self.assertEqual(json.loads(path.read_text(encoding="utf-8").splitlines()[1])["token"], "[REDACTED]")
            path.write_text(path.read_text(encoding="utf-8").replace('"event":"one"', '"event":"changed"'), encoding="utf-8")
            self.assertEqual(verify_audit(path)["status"], "failed")

    def test_schema_compatibility_is_explicit(self):
        self.assertEqual(compatibility("1.1")["status"], "current")
        self.assertTrue(compatibility("1.0")["migration_required"])
        self.assertEqual(compatibility("9.0")["status"], "unsupported")


if __name__ == "__main__":
    unittest.main()
