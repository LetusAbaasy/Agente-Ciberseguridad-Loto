import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import loto_import_parsers as parsers  # noqa: E402

NMAP_HOST = ('<host><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="lab.example"/>'
             '</hostnames><ports><port protocol="tcp" portid="443"><state state="open"/>'
             '<service name="https" product="TestServer" version="1.0"/></port></ports></host>')
WAZUH = ('{"timestamp":"2026-12-01T10:00:00Z","rule":{"id":"80705","level":3,"description":"Synthetic"},'
         '"agent":{"id":"001","name":"host.example"}}\n'
         '{"timestamp":"2026-12-01T10:01:00Z","rule":{"id":"80706","level":12,"description":"Alert"},'
         '"agent":{"id":"001","name":"host.example"}}')


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def write(self, name, content):
        path = os.path.join(self.temp.name, name)
        with open(path, "wb") as handle:
            handle.write(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def test_ioc_autodetect_and_uppercase_hash(self):
        data = b"Contacto 192.0.2.7 y evil.example.\n"
        fmt, records, digest = parsers.parse_input(self.write("n.txt", data))
        self.assertEqual(fmt, "ioc")
        self.assertEqual(digest, hashlib.sha256(data).hexdigest().upper())
        self.assertEqual([r["asset"] for r in records], ["192.0.2.7", "evil.example"])
        self.assertEqual(set(records[0]), set(parsers_keys()))

    def test_nuclei_sanitizes_url_and_limits_records(self):
        text = ('{"template-id":"t1","info":{"name":"N","severity":"high","classification":'
                '{"cve-id":["cve-2026-1234"],"cwe-id":["CWE-79"]}},"matched-at":"https://test.example/path?token=secret"}\n'
                '{"template-id":"t2","info":{"name":"U"},"host":"test.example"}')
        path = self.write("a.jsonl", text)
        fmt, records, _ = parsers.parse_input(path)
        self.assertEqual(fmt, "nuclei")
        self.assertEqual(records[0]["asset"], "https://test.example/path")
        self.assertEqual(records[0]["cve_ids"], ["CVE-2026-1234"])
        self.assertEqual(records[1]["severity"], "not_determined")
        with self.assertRaisesRegex(parsers.ImportParserError, "límite de 1 registros"):
            parsers.parse_input(path, "nuclei", 1)

    def test_wazuh_autodetect_and_invalid_level(self):
        fmt, records, _ = parsers.parse_input(self.write("w.json", WAZUH))
        self.assertEqual((fmt, len(records)), ("wazuh", 2))
        self.assertEqual(records[0]["severity"], "not_determined")
        self.assertEqual(records[0]["observed_at"], "2026-12-01T10:00:00Z")
        bad = WAZUH + '\n{"timestamp":"x","rule":{"id":"1","level":99,"description":"B"},"agent":{"id":"1"}}'
        with self.assertRaisesRegex(parsers.ImportParserError, "Alerta Wazuh inválida"):
            parsers.parse_input(self.write("bad.json", bad), "wazuh")

    def test_csv_cvss_calculated_and_mismatch(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        path = self.write("f.csv", f"title,asset,cvss_vector,cvss_score\nA,h1,{vector},9.8\nB,h2,{vector},5.0\n")
        _, records, _ = parsers.parse_input(path)
        self.assertEqual((records[0]["cvss_score"], records[0]["cvss_calculated"]), (9.8, True))
        self.assertEqual(records[0]["severity"], "critical")
        self.assertIsNone(records[1]["cvss_score"])
        self.assertIn("no coincide", records[1]["cvss_error"])

    def test_sarif_security_severity(self):
        doc = {"runs": [{"tool": {"driver": {"rules": [{"id": "R1", "name": "Unsafe",
               "properties": {"security-severity": "8.5"}}]}},
               "results": [{"ruleId": "R1", "level": "warning", "message": {"text": "m"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.cs"}}}]}]}]}
        fmt, records, _ = parsers.parse_input(self.write("s.json", json.dumps(doc)))
        self.assertEqual((fmt, records[0]["severity"], records[0]["asset"]), ("sarif", "high", "src/a.cs"))

    def test_assessment_returned_unchanged(self):
        doc = {"schema_version": "1.1", "findings": [], "x": {"y": 1}}
        fmt, records, _ = parsers.parse_input(self.write("as.json", json.dumps(doc)))
        self.assertEqual((fmt, records), ("assessment", doc))
        with self.assertRaisesRegex(parsers.ImportParserError, "schema_version 1.1"):
            parsers.parse_input(self.write("old.json", '{"schema_version":"1.0","findings":[]}'))

    def test_xml_depth_and_entities(self):
        ok = f"<nmaprun>{'<extra>' * 128}{'</extra>' * 128}{NMAP_HOST}</nmaprun>"
        _, records, _ = parsers.parse_input(self.write("ok.xml", ok), "nmap")
        self.assertEqual(records[0]["title"], "Servicio detectado: lab.example:443/tcp")
        deep = f"<nmaprun>{'<extra>' * 129}{'</extra>' * 129}{NMAP_HOST}</nmaprun>"
        with self.assertRaisesRegex(parsers.ImportParserError, "profundidad máxima de 128"):
            parsers.parse_input(self.write("deep.xml", deep), "nmap")
        entity = '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///nonexistent">]><nmaprun><host><address addr="&xxe;"/></host></nmaprun>'
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("ent.xml", entity), "nmap")
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("n.nessus", '<!DOCTYPE a><NessusClientData_v2/>'), "nessus")

    def test_nmap_optional_fields_and_table_guess(self):
        xml = ('<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
               '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table"/></port>'
               '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Example"/></port>'
               '<port protocol="tcp" portid="443"><state state="open"/></port>'
               '<port protocol="tcp" portid="25"><state state="closed"/></port></ports></host>'
               '<host><address addr="192.0.2.2" addrtype="ipv4"/><hostnames/></host></nmaprun>')
        _, records, _ = parsers.parse_input(self.write("minimal.xml", xml), "nmap")
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["asset"], "192.0.2.1")
        self.assertIn("servicio estimado por tabla de puertos: ssh", records[0]["description"])
        self.assertIn("producto: no determinado; versión: no determinada", records[0]["description"])
        self.assertIn("producto: Example; versión: no determinada", records[1]["description"])
        self.assertIn("servicio reportado: no determinado", records[2]["description"])

    def test_nmap_rejects_open_port_without_target_or_protocol(self):
        for xml in (
            '<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>',
            '<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports><port portid="22"><state state="open"/></port></ports></host></nmaprun>',
        ):
            with self.subTest(xml=xml), self.assertRaises(parsers.ImportParserError):
                parsers.parse_input(self.write("invalid.xml", xml), "nmap")

    def test_csv_accepts_large_field_within_input_limit(self):
        content = "title,asset,description\nExample,lab.example," + ("x" * 140000)
        _, records, _ = parsers.parse_input(self.write("large.csv", content))
        self.assertEqual(len(records[0]["description"]), 140000)

    def test_nessus_and_burp(self):
        nessus = ('<NessusClientData_v2><Report name="r"><ReportHost name="h1"><ReportItem pluginID="1" '
                  'pluginName="P" severity="3" port="443" protocol="tcp"><description>d</description>'
                  '<cve>CVE-2026-0001</cve></ReportItem></ReportHost></Report></NessusClientData_v2>')
        fmt, records, _ = parsers.parse_input(self.write("x.nessus", nessus))
        self.assertEqual((fmt, records[0]["severity"], records[0]["source_record"]), ("nessus", "high", "nessus:1:443/tcp"))
        burp = ('<issues><issue><type>1</type><name>XSS</name><host>https://a.example/</host><path>/p</path>'
                '<severity>High</severity></issue></issues>')
        _, records, _ = parsers.parse_input(self.write("b.xml", burp))
        self.assertEqual((records[0]["asset"], records[0]["record_type"]), ("https://a.example/p", "web-observation"))

    def test_legion_invalid_port_and_trivy_extended(self):
        legion = '{"hosts":[{"ip":"192.0.2.10","ports":[{"portId":"70000","protocol":"tcp","state":"open"}],"cves":[]}],"screenshots":{}}'
        with self.assertRaisesRegex(parsers.ImportParserError, "puerto abierto o protocolo inválido"):
            parsers.parse_input(self.write("l.json", legion), "legion")
        trivy = json.dumps({
            "ArtifactName": "app:latest",
            "Results": [{
                "Target": "Dockerfile",
                "Misconfigurations": [{
                    "ID": "DS002",
                    "Title": "Image user should not be root",
                    "Severity": "HIGH",
                    "Description": "Running as root increases blast radius.",
                    "Resolution": "Add USER nonroot.",
                }],
                "Secrets": [{
                    "RuleID": "aws-access-key-id",
                    "Category": "AWS",
                    "Title": "AWS Access Key ID",
                    "Severity": "CRITICAL",
                    "StartLine": 4,
                    "EndLine": 4,
                    "Match": "AKIAIOSFODNN7EXAMPLE",
                }],
                "Licenses": [{
                    "Name": "GPL-3.0",
                    "PkgName": "example-pkg",
                    "Category": "restricted",
                    "Severity": "MEDIUM",
                }],
            }],
        })
        fmt, records, _ = parsers.parse_input(self.write("t.json", trivy))
        self.assertEqual(fmt, "trivy")
        self.assertEqual(len(records), 3)
        types = {r["record_type"] for r in records}
        self.assertEqual(types, {"iac-misconfiguration", "secret-exposure", "license-finding"})
        secret_rec = next(r for r in records if r["record_type"] == "secret-exposure")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", secret_rec["description"])
        self.assertIn("[REDACTED]", secret_rec["description"])

    def test_protect_text(self):
        text = "Authorization: Bearer abc; password=hunter2 mail a@b.example https://u:p@h.example:443/x?q=1#f"
        clean = parsers.protect_text(text)
        for secret in ("Bearer", "hunter2", "a@b.example", "u:p@", "q=1"):
            self.assertNotIn(secret, clean)
        self.assertIn("https://h.example/x", clean)
        self.assertEqual(parsers.protect_text("http://h/%41/../x"), "[URL_REDACTED]")

    def test_invalid_inputs_fail_explicitly(self):
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("bad.json", "{nope"))
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("nan.json", '{"findings":[{"cvss_score":NaN}]}'))
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("u.json", '{"other":1}'))
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("e.csv", ""))
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("z.txt", "x"), "yaml")
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(os.path.join(self.temp.name, "missing.txt"))
        with self.assertRaises(parsers.ImportParserError):
            parsers.parse_input(self.write("m.txt", "x"), "ioc", 0)

    def test_input_size_limit(self):
        path = os.path.join(self.temp.name, "large.txt")
        with open(path, "wb") as handle:
            handle.truncate(parsers.MAX_INPUT_BYTES + 1)
        with self.assertRaisesRegex(parsers.ImportParserError, "64 MiB"):
            parsers.parse_input(path, "ioc")


def parsers_keys():
    return ("title asset severity description recommendation cve_ids cwe_ids cvss_score cvss_version "
            "cvss_vector cvss_calculated cvss_error epss_score epss_percentile epss_date kev_status "
            "kev_date_added kev_due_date kev_checked_at kev_ransomware source_record record_type "
            "observed_at").split()


if __name__ == "__main__":
    unittest.main()
