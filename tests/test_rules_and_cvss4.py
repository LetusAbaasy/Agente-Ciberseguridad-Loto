"""Pruebas para generación de reglas desde findings, validación estructural, fixtures y CVSS v4.0."""
from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

from loto.cli import main
from loto.cvss4 import cvss_v40_evaluate, cvss_v40_score
from loto.import_parsers import _Collector
from loto.rules import (
    candidate_from_finding,
    extract_finding_context,
    parse_sigma_yaml,
    run_rule_fixtures,
    validate,
)


def _sample_finding() -> dict:
    return {
        "finding_id": "LOTO-100",
        "title": "Suspicious PowerShell beacon",
        "severity": "high",
        "facts": [
            "Process powershell.exe contacted beacon.example.org at 198.51.100.42.",
            "Observed DNS query for beacon.example.org and SHA-256 "
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
        ],
        "reporting": {
            "technical_analysis": {
                "description": "PowerShell initiated periodic DNS beacons to external infrastructure."
            },
            "attack_mapping": {
                "status": "mapped",
                "mappings": [{"technique_id": "T1059.001", "name": "PowerShell"}],
            },
        },
        "vulnerability_metadata": {
            "cve": {"status": "identified", "ids": ["CVE-2024-12345"]},
        },
    }


class RulesAndCvss4Tests(unittest.TestCase):
    def test_extract_finding_context_maps_indicators_logsource_and_attack(self):
        ctx = extract_finding_context(_sample_finding())
        self.assertEqual(ctx["finding_id"], "LOTO-100")
        self.assertIn("198.51.100.42", ctx["indicators"]["ips"])
        self.assertIn("beacon.example.org", ctx["indicators"]["domains"])
        self.assertIn("powershell.exe", ctx["indicators"]["executables"])
        self.assertIn("T1059.001", ctx["attack_techniques"])
        self.assertIn("CVE-2024-12345", ctx["indicators"]["cves"])
        self.assertEqual(ctx["logsource"]["category"], "dns")
        self.assertGreaterEqual(ctx["indicator_count"], 3)

    def test_generate_from_finding_all_formats_validate_without_placeholders(self):
        finding = _sample_finding()
        for fmt in ("sigma", "yara", "suricata"):
            rule_text = candidate_from_finding(fmt, finding)
            self.assertNotIn("RULE_VALUE", rule_text)
            result = validate(fmt, rule_text)
            self.assertEqual(result["status"], "partially_validated", f"{fmt}: {result}")
        sigma_text = candidate_from_finding("sigma", finding)
        parsed = parse_sigma_yaml(sigma_text)
        self.assertIn("attack.t1059.001", parsed["tags"])
        self.assertEqual(parsed["logsource"]["category"], "dns")
        self.assertEqual(parsed["level"], "high")

    def test_cli_generate_from_assessment_and_validate_with_fixtures(self):
        finding = _sample_finding()
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            assessment = root_path / "assessment.json"
            assessment.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
            out_sigma = root_path / "loto_100.yml"
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([
                    "rule", "generate", "sigma",
                    "--assessment", str(assessment),
                    "--finding", "LOTO-100",
                    "--output", str(out_sigma),
                ])
            self.assertEqual(code, 0)
            gen_report = json.loads(buf.getvalue())
            self.assertEqual(gen_report["finding_id"], "LOTO-100")
            self.assertGreaterEqual(gen_report["indicators_mapped"], 3)

            fixtures = root_path / "fixtures.json"
            fixtures.write_text(json.dumps({
                "positive": [
                    {"QueryName": "beacon.example.org", "Image": "C:\\Windows\\powershell.exe"},
                    {"DestinationIp": "198.51.100.42"},
                ],
                "negative": [
                    {"QueryName": "intranet.corp", "Image": "C:\\Windows\\explorer.exe"},
                ],
            }), encoding="utf-8")
            val_buf = io.StringIO()
            with redirect_stdout(val_buf):
                vcode = main([
                    "rule", "validate", "sigma", str(out_sigma),
                    "--fixtures", str(fixtures),
                ])
            self.assertEqual(vcode, 0)
            val_report = json.loads(val_buf.getvalue())
            self.assertEqual(val_report["status"], "validated_with_fixtures")
            self.assertEqual(val_report["fixtures"]["true_positives"], 2)
            self.assertEqual(val_report["fixtures"]["true_negatives"], 1)

    def test_sigma_validation_catches_undefined_condition_and_bad_enum(self):
        bad_rule = (
            "title: Broken rule\n"
            "status: bogus\n"
            "level: extreme\n"
            "detection:\n"
            "  selection:\n"
            "    Image: cmd.exe\n"
            "  condition: selection and missing_filter\n"
        )
        res = validate("sigma", bad_rule)
        self.assertEqual(res["status"], "failed")
        names = {c["name"]: c["passed"] for c in res["checks"]}
        self.assertFalse(names["sigma_detection_integrity"])
        self.assertFalse(names["sigma_enum_values"])

    def test_yara_validation_and_fixtures(self):
        bad_yara = (
            'rule bad {\n'
            '    strings:\n'
            '        $a = "hello" ascii\n'
            '    condition:\n'
            '        $a and $missing\n'
            '}\n'
        )
        self.assertEqual(validate("yara", bad_yara)["status"], "failed")

        good_yara = candidate_from_finding("yara", _sample_finding())
        res = run_rule_fixtures("yara", good_yara, {
            "positive": ["DNS query beacon.example.org observed"],
            "benign": ["DNS query intranet.corp observed"],
        })
        self.assertTrue(res["all_passed"])

    def test_suricata_validation_and_fixtures(self):
        bad_suri = 'alert tcp $HOME_NET any => $EXTERNAL_NET 99999 (msg:"Bad"; sid:abc;)'
        self.assertEqual(validate("suricata", bad_suri)["status"], "failed")

        good_suri = candidate_from_finding("suricata", _sample_finding(), sid=2000010)
        res = validate("suricata", good_suri, {
            "positive": [{"proto": "dns", "query": "beacon.example.org"}],
            "benign": [{"proto": "dns", "query": "intranet.corp"}],
        })
        self.assertEqual(res["status"], "validated_with_fixtures")

    def test_cvss_v40_local_calculation_matches_reference_vectors(self):
        log4shell = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        self.assertEqual(cvss_v40_score(log4shell), 9.3)
        evaluated = cvss_v40_evaluate(log4shell)
        self.assertIsNotNone(evaluated)
        self.assertEqual(evaluated["severity"], "critical")
        self.assertEqual(evaluated["nomenclature"], "CVSS-B")

        cisco = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        self.assertEqual(cvss_v40_score(cisco), 7.7)

        zero_impact = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        self.assertEqual(cvss_v40_score(zero_impact), 0.0)

        self.assertIsNone(cvss_v40_score("CVSS:4.0/AV:N/AC:L"))
        self.assertIsNone(cvss_v40_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))

    def test_import_collector_calculates_cvss_v40_and_detects_mismatch(self):
        collector = _Collector(10)
        vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        collector.add(title="Log4Shell v4", asset="web-01", cvss_vector=vec)
        self.assertEqual(collector.records[0]["cvss_score"], 9.3)
        self.assertTrue(collector.records[0]["cvss_calculated"])
        self.assertEqual(collector.records[0]["cvss_version"], "4.0")

        collector.add(title="Mismatch v4", asset="web-02", cvss_vector=vec, cvss_score=5.0)
        self.assertIsNone(collector.records[1]["cvss_score"])
        self.assertFalse(collector.records[1]["cvss_calculated"])
        self.assertIn("no coincide", collector.records[1]["cvss_error"])


if __name__ == "__main__":
    unittest.main()
