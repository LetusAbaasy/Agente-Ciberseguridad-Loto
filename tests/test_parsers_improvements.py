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

    def test_trivy_misconfigs_secrets_and_licenses(self):
        payload = {
            "ArtifactName": "repo",
            "Results": [{
                "Target": "infra/main.tf",
                "Misconfigurations": [{
                    "ID": "AVD-AWS-0086",
                    "Title": "S3 bucket encryption disabled",
                    "Severity": "HIGH",
                    "Message": "Enable SSE-S3 or KMS.",
                    "Resolution": "Configure server_side_encryption_configuration.",
                }],
                "Secrets": [{
                    "RuleID": "github-pat",
                    "Category": "GitHub",
                    "Title": "GitHub PAT",
                    "Severity": "CRITICAL",
                    "StartLine": 10,
                    "Match": "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4",
                }],
                "Licenses": [{
                    "Name": "AGPL-3.0",
                    "PkgName": "libfoo",
                    "Category": "restricted",
                    "Severity": "HIGH",
                }],
            }],
        }
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root) / "trivy-full.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            detected, records = load_records(path, "auto")
            self.assertEqual(detected, "trivy")
            self.assertEqual({r["record_type"] for r in records}, {"iac-misconfiguration", "secret-exposure", "license-finding"})
            secret = next(r for r in records if r["record_type"] == "secret-exposure")
            self.assertNotIn("ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4", secret["description"])

    def test_dfir_mime_pcap_docx_pdf_images_memory_and_proprietary(self):
        import hashlib
        import io
        import struct
        import zipfile
        import zlib

        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)

            # 1. Full MIME EML with attachment & HTML body
            eml = (
                "From: sender@example.test\r\n"
                "To: victim@corp.test\r\n"
                "Subject: =?UTF-8?B?QWxlcnRh?=\r\n"
                "Authentication-Results: mx.corp.test; spf=pass\r\n"
                "MIME-Version: 1.0\r\n"
                "Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n"
                "--B1\r\n"
                "Content-Type: text/html; charset=utf-8\r\n\r\n"
                "<html><body>Visita 192.0.2.55 y evil.example</body></html>\r\n"
                "--B1\r\n"
                "Content-Type: application/octet-stream; name=\"note.txt\"\r\n"
                "Content-Disposition: attachment; filename=\"note.txt\"\r\n"
                "Content-Transfer-Encoding: base64\r\n\r\n"
                "SGVsbG8=\r\n"
                "--B1--\r\n"
            )
            eml_path = root_path / "msg.eml"
            eml_path.write_bytes(eml.encode("utf-8"))
            fmt, recs, _ = import_parsers.parse_input(eml_path, "auto")
            self.assertEqual(fmt, "email")
            self.assertTrue(any(r["record_type"] == "email-attachment" for r in recs))
            att = next(r for r in recs if r["record_type"] == "email-attachment")
            self.assertEqual(att["asset"], hashlib.sha256(b"Hello").hexdigest().upper())
            self.assertTrue(any(r["asset"] == "192.0.2.55" for r in recs))

            # 2. Classic PCAP (Ethernet + IPv4 + TCP port 443)
            eth = b"\x00" * 12 + b"\x08\x00"
            ip = bytes([0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0]) + bytes([192, 0, 2, 10]) + bytes([198, 51, 100, 5])
            tcp = struct.pack("!HH", 50000, 443) + b"\x00" * 16
            frame = eth + ip + tcp
            pcap_data = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
            pcap_data += struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame
            pcap_path = root_path / "cap.pcap"
            pcap_path.write_bytes(pcap_data)
            fmt, recs, _ = import_parsers.parse_input(pcap_path, "auto")
            self.assertEqual(fmt, "pcap")
            self.assertTrue(any(r["record_type"] == "network-capture" for r in recs))
            self.assertTrue(any(r["record_type"] == "network-flow" and r["asset"] == "198.51.100.5" for r in recs))

            # 3. DOCX
            docx_buf = io.BytesIO()
            with zipfile.ZipFile(docx_buf, "w") as zf:
                zf.writestr(
                    "docProps/core.xml",
                    '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                    'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Informe</dc:title><dc:creator>Analista</dc:creator></cp:coreProperties>',
                )
                zf.writestr(
                    "word/document.xml",
                    '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    '<w:body><w:p><w:r><w:t>Host detectado 203.0.113.9</w:t></w:r></w:p></w:body></w:document>',
                )
            docx_path = root_path / "sample.docx"
            docx_path.write_bytes(docx_buf.getvalue())
            fmt, recs, _ = import_parsers.parse_input(docx_path, "auto")
            self.assertEqual(fmt, "docx")
            self.assertTrue(any(r["record_type"] == "document-inspection" for r in recs))
            self.assertTrue(any(r["asset"] == "203.0.113.9" for r in recs))

            # 4. PDF with FlateDecode stream & /JavaScript token
            compressed = zlib.compress(b"BT (Contact 198.51.100.77) Tj ET")
            pdf_data = (
                b"%PDF-1.7\n"
                b"1 0 obj << /Type /Catalog /OpenAction << /JS (app.alert(1)) >> >> endobj\n"
                b"2 0 obj << /Type /Page >> endobj\n"
                b"3 0 obj << /Title (Reporte) /Author (Equipo) >> endobj\n"
                b"4 0 obj << /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj\n%%EOF"
            )
            pdf_path = root_path / "sample.pdf"
            pdf_path.write_bytes(pdf_data)
            fmt, recs, _ = import_parsers.parse_input(pdf_path, "auto")
            self.assertEqual(fmt, "pdf")
            self.assertTrue(any("/OpenAction" in r["description"] for r in recs))
            self.assertTrue(any(r["asset"] == "198.51.100.77" for r in recs))

            # 5. RAW MBR + NTFS forensic image
            raw = bytearray(1024)
            raw[510:512] = b"\x55\xaa"
            raw[446 + 4] = 0x07
            struct.pack_into("<II", raw, 446 + 8, 1, 2048)
            raw[512 + 3:512 + 11] = b"NTFS    "
            raw_path = root_path / "disk.raw"
            raw_path.write_bytes(bytes(raw))
            fmt, recs, _ = import_parsers.parse_input(raw_path, "auto")
            self.assertEqual(fmt, "forensic_image")
            self.assertIn("NTFS", recs[0]["description"])

            # 6. E01 EWF container header
            e01 = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01\x01\x00\x00\x00")
            meta_z = zlib.compress("case_number 42 examiner Lab".encode("latin-1"))
            sec_hdr = b"header".ljust(16, b"\x00") + struct.pack("<QQ", 13 + 76 + len(meta_z), 76 + len(meta_z)) + b"\x00" * 44
            done_hdr = b"done".ljust(16, b"\x00") + struct.pack("<QQ", 0, 76) + b"\x00" * 44
            e01.extend(sec_hdr + meta_z + done_hdr)
            e01_path = root_path / "ev.e01"
            e01_path.write_bytes(bytes(e01))
            fmt, recs, _ = import_parsers.parse_input(e01_path, "auto")
            self.assertEqual(fmt, "forensic_image")
            self.assertIn("E01/EWF", recs[0]["title"])

            # 7. Windows Memory Dump header
            mem = b"PAGEDU64" + struct.pack("<II", 15, 22621) + b" connect 192.0.2.88 "
            mem_path = root_path / "ram.dmp"
            mem_path.write_bytes(mem)
            fmt, recs, _ = import_parsers.parse_input(mem_path, "auto")
            self.assertEqual(fmt, "memory_dump")
            self.assertIn("Windows Crash Dump (64-bit)", recs[0]["description"])
            self.assertTrue(any(r["asset"] == "192.0.2.88" for r in recs))

            # 8. Proprietary AD1 container
            ad1_path = root_path / "img.ad1"
            ad1_path.write_bytes(b"ADSEGMENTEDFILE\x00\x01\x02")
            fmt, recs, _ = import_parsers.parse_input(ad1_path, "auto")
            self.assertEqual(fmt, "proprietary")
            self.assertIn("AD1", recs[0]["title"])


if __name__ == "__main__":
    unittest.main()
