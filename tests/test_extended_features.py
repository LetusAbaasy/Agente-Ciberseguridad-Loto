from __future__ import annotations

import datetime as dt
import json
import pathlib
import tempfile
import unittest

from loto.compliance import evaluate_compliance, list_builtin_frameworks
from loto.cti_export import build_misp_event, build_stix_bundle, export_cti
from loto.gate import evaluate_gate
from loto.navigator import build_navigator_layer, export_navigator_layer
from loto.rule_runner import run_rule_regression_tests
from loto.sla_metrics import check_sla_and_vex, compute_snapshot_metrics
from loto.timeline import build_timeline, export_timeline
from loto.watcher import scan_incoming_once
from loto.web_ui import render_ui_html

SAMPLE_DOC = {
    "assessment_id": "TEST-001",
    "findings": [
        {
            "finding_id": "F-001",
            "title": "SQL Injection in login endpoint",
            "severity": "critical",
            "cwe": "CWE-89",
            "cve": "CVE-2026-1234",
            "kev": True,
            "cvss_score": 9.8,
            "ssvc_decision": "Act",
            "mitre_attack": ["T1190"],
            "sla_due_date": "2026-01-01",
            "indicators": ["198.51.100.10"],
            "timestamp": "2026-12-20T10:00:00Z",
        },
        {
            "finding_id": "F-002",
            "title": "Hardcoded API secret in config",
            "severity": "high",
            "cwe": "CWE-798",
            "cvss_score": 7.5,
            "ssvc_decision": "Attend",
            "sla_due_date": "2027-01-10",
            "vex_status": "not_affected",
            "vex_expires_at": "2026-12-28",
            "timestamp": "2026-12-21T12:00:00Z",
        },
    ],
}


class ExtendedFeaturesTests(unittest.TestCase):
    def test_compliance_frameworks(self) -> None:
        fws = list_builtin_frameworks()
        ids = {f["id"] for f in fws}
        self.assertIn("nist-csf-2.0", ids)
        self.assertIn("iso-27001-2022", ids)
        self.assertIn("ley-1581-co", ids)

        res = evaluate_compliance(SAMPLE_DOC, "nist-csf-2.0")
        self.assertGreater(res["controls_with_gaps"], 0)
        self.assertEqual(res["total_controls"], len(res["controls"]))

    def test_navigator_layer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules_dir = pathlib.Path(tmp) / "rules"
            rules_dir.mkdir()
            (rules_dir / "sqli.yml").write_text("title: SQLi\ntags:\n  - attack.t1190\n  - attack.t1059\n", encoding="utf-8")
            layer = build_navigator_layer(SAMPLE_DOC, rules_dir=rules_dir)
            tech_map = {t["techniqueID"]: t for t in layer["techniques"]}
            self.assertEqual(tech_map["T1190"]["color"], "#f59e0b")  # exposed + covered
            self.assertEqual(tech_map["T1059"]["color"], "#3b82f6")  # covered only
            out = pathlib.Path(tmp) / "layer.json"
            summary = export_navigator_layer(SAMPLE_DOC, out, rules_dir=rules_dir)
            self.assertTrue(out.is_file())
            self.assertEqual(summary["technique_count"], 2)

    def test_gate_thresholds_and_baseline(self) -> None:
        fail = evaluate_gate(SAMPLE_DOC, max_critical=0, fail_on_kev=True)
        self.assertFalse(fail["passed"])
        self.assertEqual(fail["exit_code"], 1)

        passed = evaluate_gate(SAMPLE_DOC, baseline=SAMPLE_DOC, max_critical=0)
        self.assertTrue(passed["passed"])
        self.assertEqual(passed["evaluated_findings"], 0)

    def test_cti_export_stix_and_misp(self) -> None:
        bundle = build_stix_bundle(SAMPLE_DOC)
        self.assertEqual(bundle["type"], "bundle")
        types = {o["type"] for o in bundle["objects"]}
        self.assertIn("vulnerability", types)
        self.assertIn("indicator", types)
        self.assertIn("relationship", types)

        misp = build_misp_event(SAMPLE_DOC)
        self.assertIn("Event", misp)
        self.assertGreaterEqual(len(misp["Event"]["Attribute"]), 1)

        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "stix.json"
            res = export_cti(SAMPLE_DOC, out, fmt="stix")
            self.assertTrue(out.is_file())
            self.assertGreater(res["item_count"], 0)

    def test_sla_and_snapshot_metrics(self) -> None:
        sla = check_sla_and_vex(SAMPLE_DOC, as_of=dt.date(2026, 12, 27), due_soon_days=7)
        self.assertEqual(sla["overdue_count"], 1)
        self.assertEqual(sla["expiring_vex_count"], 1)

        after = {"findings": [SAMPLE_DOC["findings"][1]]}
        metrics = compute_snapshot_metrics(SAMPLE_DOC, after)
        self.assertEqual(metrics["resolved_count"], 1)
        self.assertEqual(metrics["risk_debt_delta"], -10)

    def test_rule_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rule = pathlib.Path(tmp) / "mimikatz.yml"
            rule.write_text('title: Mimikatz\ndetection:\n  selection:\n    CommandLine:\n      - "sekurlsa::logonpasswords"\n', encoding="utf-8")
            fixtures = pathlib.Path(tmp) / "fixtures.json"
            fixtures.write_text(json.dumps([
                {"cmd": "mimikatz.exe sekurlsa::logonpasswords", "expected": "positive"},
                {"cmd": "dir C:\\Users", "expected": "benign"},
            ]), encoding="utf-8")
            res = run_rule_regression_tests(rule, fixtures)
            self.assertTrue(res["passed"])
            self.assertEqual(res["tp"], 1)
            self.assertEqual(res["tn"], 1)

    def test_timeline_and_web_ui_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = pathlib.Path(tmp) / "assessment.json"
            src.write_text(json.dumps(SAMPLE_DOC), encoding="utf-8")
            tl = build_timeline([src])
            self.assertEqual(tl["total_events"], 2)
            out_html = pathlib.Path(tmp) / "timeline.html"
            export_timeline(tl, out_html, fmt="html")
            self.assertTrue(out_html.is_file())
            tl["events"][0]["summary"] = "  =HYPERLINK(\"https://example.invalid\")"
            out_csv = pathlib.Path(tmp) / "timeline.csv"
            export_timeline(tl, out_csv, fmt="csv")
            csv_text = out_csv.read_text(encoding="utf-8")
            self.assertIn("'  =HYPERLINK", csv_text)

        ui_html = render_ui_html(SAMPLE_DOC)
        self.assertIn("SQL Injection", ui_html)
        self.assertIn("Solo lectura", ui_html)

    def test_watcher_scan_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            incoming = pathlib.Path(tmp) / "incoming"
            incoming.mkdir()
            assessment = pathlib.Path(tmp) / "assessment.json"
            (incoming / "findings.json").write_text(json.dumps({"findings": [SAMPLE_DOC["findings"][0]]}), encoding="utf-8")
            res1 = scan_incoming_once(incoming, assessment)
            self.assertEqual(res1["imported_files"], ["findings.json"])
            self.assertEqual(res1["total_findings"], 1)
            res2 = scan_incoming_once(incoming, assessment)
            self.assertEqual(res2["imported_files"], [])


if __name__ == "__main__":
    unittest.main()
