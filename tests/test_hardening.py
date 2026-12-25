import importlib.util
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))
spec = importlib.util.spec_from_file_location("loto_import_parsers", ROOT / "scripts" / "loto_import_parsers.py")
PARSERS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PARSERS)
ImportParserError = PARSERS.ImportParserError


class HardeningTests(unittest.TestCase):
    def test_xxe_is_rejected_without_network(self):
        with tempfile.TemporaryDirectory() as root:
            source = pathlib.Path(root) / "input.xml"
            source.write_text("<!DOCTYPE foo [ <!ENTITY xxe SYSTEM 'file:///etc/passwd'> ]><nmaprun>&xxe;</nmaprun>", encoding="utf-8")
            with self.assertRaises(ImportParserError):
                PARSERS.parse_input(source, "nmap")

    def test_large_input_is_rejected_before_parsing(self):
        with tempfile.TemporaryDirectory() as root:
            source = pathlib.Path(root) / "input.json"
            source.write_bytes(b"{" + b"a" * (64 * 1024 * 1024) + b"}")
            with self.assertRaises(ImportParserError):
                PARSERS.parse_input(source, "json")

    def test_external_connector_is_gated_without_secure_channel(self):
        request = __import__("importlib").import_module("loto.integrations").request
        result = request("virustotal", "CVE-2026-1234", "Pública", approved=True)
        self.assertEqual(result["status"], "secure-channel-required")
        self.assertFalse(result["network_used"])
        self.assertEqual(result["result"], "not-executed")


if __name__ == "__main__":
    unittest.main()
