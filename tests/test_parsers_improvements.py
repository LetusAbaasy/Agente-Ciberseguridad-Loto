import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto import import_parsers
from loto.parser_plugins import import_local, registry
from loto.parsers import SUPPORTED_FORMATS, detect, load_records, redact_with_summary


class ParserImprovementsTests(unittest.TestCase):
    def test_xml_detection_uses_root_tag_safely(self):
        self.assertEqual(detect(pathlib.Path("scan.xml"), "<nmaprun></nmaprun>"), "nmap")
        self.assertEqual(detect(pathlib.Path("scan.xml"), "<NessusClientData_v2></NessusClientData_v2>"), "nessus")
        self.assertEqual(detect(pathlib.Path("scan.xml"), "<issues></issues>"), "burp")
        self.assertEqual(detect(pathlib.Path("scan.xml"), "<report></report>"), "openvas")
        with self.assertRaises(ValueError):
            detect(pathlib.Path("scan.xml"), "<unknown_root></unknown_root>")
        with self.assertRaises(ValueError):
            detect(
                pathlib.Path("xxe.xml"),
                "<!DOCTYPE foo [ <!ENTITY xxe SYSTEM 'file:///etc/passwd'> ]><nmaprun>&xxe;</nmaprun>",
            )

    def test_no_legacy_adapters_remain_in_registry(self):
        plugins = registry()
        names = {item["name"] for item in plugins}
        self.assertEqual(names, SUPPORTED_FORMATS - {"auto"})
        self.assertTrue(all(item["version"] != "legacy-adapter" for item in plugins))
        self.assertTrue(all(item["engine"] == "native-python" for item in plugins))
        self.assertTrue(all(item["legacy"] is False for item in plugins))
        self.assertTrue(all(item["network"] is False and item["executes_input"] is False for item in plugins))

    def test_value_redaction_detects_embedded_secrets_and_counts(self):
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        payload = {
            "password": "my-secret-password",
            "note": (
                f"Header Authorization: Bearer supersecretvalue123; "
                f"jwt={fake_jwt}; aws={fake_aws}; gh={fake_gh}; contact=user@example.test"
            ),
        }
        redacted, summary = redact_with_summary(payload)
        self.assertEqual(redacted["password"], "[REDACTED]")
        self.assertNotIn("supersecretvalue123", redacted["note"])
        self.assertNotIn(fake_jwt, redacted["note"])
        self.assertNotIn(fake_aws, redacted["note"])
        self.assertNotIn(fake_gh, redacted["note"])
        self.assertNotIn("user@example.test", redacted["note"])
        self.assertGreaterEqual(summary["total"], 5)
        self.assertEqual(summary["by_category"]["secret_key"], 1)
        self.assertEqual(summary["by_category"]["bearer"], 1)
        self.assertEqual(summary["by_category"]["jwt"], 1)
        self.assertEqual(summary["by_category"]["aws_access_key"], 1)
        self.assertEqual(summary["by_category"]["github_token"], 1)
        self.assertEqual(summary["by_category"]["email"], 1)

    def test_nmap_without_open_ports_returns_conservative_empty_coverage(self):
        xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host>
            <status state="up"/>
            <address addr="192.0.2.10" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="80">
                <state state="filtered"/>
              </port>
            </ports>
          </host>
        </nmaprun>"""
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / "empty.xml"
            target.write_text(xml, encoding="utf-8")
            detected, records, _digest = import_parsers.parse_input(target, "auto")
            self.assertEqual(detected, "nmap")
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["record_type"], "empty-coverage")
            self.assertEqual(records[0]["severity"], "not_determined")
            self.assertIn("no demuestra seguridad", records[0]["description"].lower())

            result = import_local(target, "auto")
            self.assertEqual(result["format"], "nmap")
            self.assertEqual(result["records"][0]["record_type"], "empty-coverage")
            self.assertIn("redaction_summary", result)

    def test_native_gitleaks_and_checkov_parsers(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            gitleaks_file = root_path / "gitleaks-report.json"
            gitleaks_file.write_text(
                json.dumps([
                    {
                        "RuleID": "github-pat",
                        "Description": "Detected ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4 in code",
                        "File": "app.py",
                        "StartLine": 12,
                        "Secret": "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4",
                    }
                ]),
                encoding="utf-8",
            )
            detected, records = load_records(gitleaks_file, "auto")
            self.assertEqual(detected, "gitleaks")
            self.assertEqual(len(records), 1)
            self.assertNotIn("ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4", records[0]["description"])

            checkov_file = root_path / "checkov-report.json"
            checkov_file.write_text(
                json.dumps({
                    "results": {
                        "failed_checks": [
                            {
                                "check_id": "CKV_AWS_20",
                                "check_name": "S3 bucket ACL public read",
                                "resource": "aws_s3_bucket.example",
                                "file_path": "/main.tf",
                            }
                        ]
                    }
                }),
                encoding="utf-8",
            )
            detected_c, records_c = load_records(checkov_file, "auto")
            self.assertEqual(detected_c, "checkov")
            self.assertEqual(len(records_c), 1)
            self.assertEqual(records_c[0]["record_type"], "iac-misconfiguration")


if __name__ == "__main__":
    unittest.main()
