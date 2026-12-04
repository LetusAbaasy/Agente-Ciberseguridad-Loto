import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from loto_assessment_import import build_assessment
from loto_assessment_schema import validate


ROOT = pathlib.Path(__file__).absolute().parent.parent


def record(**updates):
    result = {
        "title": "Synthetic finding", "asset": "example.test", "severity": "high",
        "description": "Synthetic evidence", "recommendation": "", "cve_ids": [],
        "cwe_ids": [], "cvss_score": None, "cvss_version": "", "cvss_vector": "",
        "cvss_calculated": False, "cvss_error": "", "epss_score": None,
        "epss_percentile": None, "epss_date": "", "kev_status": "",
        "kev_date_added": "", "kev_due_date": "", "kev_checked_at": "",
        "kev_ransomware": None, "source_record": "", "record_type": "vulnerability",
        "observed_at": "",
    }
    result.update(updates)
    return result


class ImportedAssessmentTests(unittest.TestCase):
    def test_imported_results_retain_uncertainty_and_evidence(self):
        digest = "A" * 64
        document = build_assessment(
            [record(cve_ids=["CVE-2026-1234"], source_record="rule-1"),
             record(asset="EXAMPLE.test", severity="informational")],
            "sarif", digest, "Confidencial", "lab",
        )
        self.assertEqual(len(document["asset_context"]), 1)
        first = document["findings"][0]
        self.assertEqual(first["vulnerability_metadata"]["cve"]["ids"], ["CVE-2026-1234"])
        self.assertEqual(first["vulnerability_metadata"]["cvss"]["status"], "not_determined")
        self.assertEqual(first["reporting"]["exploit_intelligence"]["active_campaign"], "not_checked")
        self.assertEqual(first["aliases"], ["rule-1"])
        self.assertEqual(document["sources"][0]["sha256"], digest)
        self.assertTrue(document["human_review"]["required"])
        schema = json.loads((ROOT / ".github" / "skills" / "defensive-validation" / "schemas" / "assessment.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(validate(document, schema), [])

    def test_imported_scoring_requires_complete_evidence(self):
        finding = build_assessment(
            [record(cvss_score=9.8, cvss_version="3.1",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    cvss_calculated=True, epss_score=0.1, epss_percentile=0.8,
                    epss_date="2026-01-02", kev_status="listed", kev_date_added="2026-01-01",
                    kev_checked_at="2026-01-02T00:00:00Z")],
            "csv", "B" * 64, "Confidencial", "advisory",
        )["findings"][0]
        metadata = finding["vulnerability_metadata"]
        self.assertEqual(metadata["cvss"]["severity"], "critical")
        self.assertEqual(metadata["epss"]["status"], "scored")
        self.assertEqual(metadata["kev"]["status"], "listed")
        self.assertEqual(metadata["kev"]["due_date_status"], "not_provided")

    def test_incomplete_cvss4_vector_is_rejected(self):
        with self.assertRaises(ValueError):
            build_assessment(
                [record(cvss_score=8.5, cvss_version="4.0", cvss_vector="CVSS:4.0/AV:N")],
                "csv", "B" * 64, "Confidencial", "advisory",
            )

    def test_cli_imports_nmap_without_running_a_scanner(self):
        xml = ('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host>'
               '<address addr="192.0.2.10" addrtype="ipv4"/>'
               '<hostnames><hostname name="lab.example"/></hostnames><ports>'
               '<port protocol="tcp" portid="443"><state state="open"/>'
               '<service name="https" product="TestServer" version="1.0"/></port></ports></host></nmaprun>')
        with tempfile.TemporaryDirectory() as root:
            source = pathlib.Path(root) / "scan.xml"
            target = pathlib.Path(root) / "assessment.json"
            source.write_text(xml, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "loto_assessment_core.py"),
                 "import", str(source), "--output", str(target), "--environment", "lab"],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            status = json.loads(result.stdout)
            self.assertFalse(status["external_queries_performed"])
            document = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(document["findings"][0]["severity"], "informational")
            self.assertEqual(document["asset_context"][0]["hostname"], "lab.example")
            self.assertEqual(document["asset_context"][0]["environment"], "lab")

    def test_cli_rejects_xml_entities_without_writing_output(self):
        xml = ('<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///nonexistent">]>'
               '<nmaprun><host><address addr="&xxe;" addrtype="ipv4"/>'
               '</host></nmaprun>')
        with tempfile.TemporaryDirectory() as root:
            source = pathlib.Path(root) / "unsafe.xml"
            target = pathlib.Path(root) / "assessment.json"
            source.write_text(xml, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "loto_assessment_core.py"),
                 "import", str(source), "--output", str(target)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
