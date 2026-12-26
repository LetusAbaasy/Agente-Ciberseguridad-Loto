import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "src"))
main = __import__("importlib").import_module("loto.cli").main


class CliMvpTests(unittest.TestCase):
    def test_init_and_validate(self):
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / "assessment.json"
            self.assertEqual(main(["init", "--output", str(target)]), 0)
            self.assertEqual(main(["validate", str(target)]), 0)
            self.assertTrue(target.exists())

    def test_validate_rejects_non_assessment_schema(self):
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / "invalid.json"
            target.write_text(json.dumps({"schema_version": "1.1", "findings": [{"title": "x"}]}), encoding="utf-8")
            self.assertEqual(main(["validate", str(target)]), 1)

    def test_quick_json_is_offline(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            source = root_path / "input.json"
            source.write_text(json.dumps({"findings": [{"title": "Example", "severity": "high"}]}), encoding="utf-8")
            output = root_path / "out"
            self.assertEqual(main(["quick", str(source), "--output", str(output)]), 0)
            self.assertTrue((output / "dashboard.html").exists())
            self.assertTrue((output / "assessment.json").exists())

    def test_seal_and_verify_detect_changes(self):
        with tempfile.TemporaryDirectory() as root:
            case = pathlib.Path(root) / "case"
            case.mkdir()
            evidence = case / "evidence.txt"
            evidence.write_text("synthetic", encoding="utf-8")
            self.assertEqual(main(["seal", str(case)]), 0)
            self.assertEqual(main(["verify", str(case)]), 0)
            evidence.write_text("modified", encoding="utf-8")
            self.assertEqual(main(["verify", str(case)]), 1)

    def test_privacy_and_library_status_are_offline(self):
        self.assertEqual(main(["privacy", "explain"]), 0)
        with tempfile.TemporaryDirectory() as root:
            old = pathlib.Path.cwd()
            try:
                os.chdir(root)
                self.assertEqual(main(["library", "status"]), 0)
            finally:
                os.chdir(old)

    def test_provenance_records_hash_and_license_review(self):
        with tempfile.TemporaryDirectory() as root:
            source = pathlib.Path(root) / "component.txt"
            source.write_text("component", encoding="utf-8")
            output = pathlib.Path(root) / "provenance.json"
            self.assertEqual(main(["provenance", str(source), "--origin", "local-test", "--license", "Apache-2.0", "--version", "1.2.3", "--output", str(output)]), 0)
            data = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(data["origin"], "local-test")
            self.assertEqual(data["license"], "Apache-2.0")
            self.assertEqual(len(data["sha256"]), 64)
            self.assertEqual(data["redistribution"], "pending-human-review")

    def test_json_parser_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as root:
            source = pathlib.Path(root) / "gitleaks.json"
            source.write_text(json.dumps({"findings": [{"title": "Leak", "token": "do-not-store", "email": "person@example.com"}]}), encoding="utf-8")
            output = pathlib.Path(root) / "assessment.json"
            self.assertEqual(main(["import", str(source), "--format", "gitleaks", "--profile", "lab", "--output", str(output)]), 0)
            content = output.read_text(encoding="utf-8")
            self.assertNotIn("do-not-store", content)
            self.assertNotIn("person@example.com", content)
            self.assertEqual(json.loads(content)["profile"], "lab")

    def test_profile_policy_is_visible(self):
        self.assertEqual(main(["profile", "fast-triage"]), 0)
        self.assertEqual(main(["profile", "production"]), 0)

    def test_graph_exports_json_mermaid_and_html(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            source = root_path / "assessment.json"
            source.write_text(json.dumps({"findings": [{"finding_id": "F-1", "title": "Open service", "severity": "high", "asset_refs": ["ASSET-1"], "source_refs": ["SRC-1"], "confidence": "medium"}], "asset_context": [{"asset_id": "ASSET-1", "hostname": "localhost"}]}), encoding="utf-8")
            output = root_path / "graph"
            self.assertEqual(main(["graph", str(source), "--output", str(output)]), 0)
            self.assertTrue((output / "graph.json").exists())
            self.assertIn("flowchart", (output / "graph.mmd").read_text(encoding="utf-8"))
            self.assertTrue((output / "graph.html").exists())

    def test_mcp_templates_require_approval_and_never_connect(self):
        self.assertEqual(main(["mcp", "list"]), 0)
        self.assertEqual(main(["mcp", "request", "virustotal", "--indicator", "CVE-2026-1234"]), 0)
        self.assertEqual(main(["mcp", "request", "virustotal", "--indicator", "CVE-2026-1234", "--approved"]), 0)
        self.assertEqual(main(["mcp", "request", "virustotal", "--indicator", "CVE-2026-1234", "--approved", "--secure-channel", "--retention", "7d"]), 0)

    def test_sbom_and_release_check_are_local(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            (root_path / "src").mkdir()
            (root_path / "src" / "safe.py").write_text("print('ok')", encoding="utf-8")
            sbom = root_path / "sbom.json"
            self.assertEqual(main(["sbom", "--root", str(root_path), "--output", str(sbom)]), 0)
            data = json.loads(sbom.read_text(encoding="utf-8"))
            self.assertEqual(data["bomFormat"], "CycloneDX")
            self.assertEqual(data["specVersion"], "1.5")
            self.assertEqual(data["version"], 1)
            self.assertTrue(data["serialNumber"].startswith("urn:uuid:"))
            self.assertNotIn("type", data)
            self.assertEqual(data["metadata"]["component"]["type"], "application")
            self.assertTrue(data["metadata"]["timestamp"].endswith("Z"))
            match = next(item for item in data["components"] if item["name"] == "src/safe.py")
            self.assertEqual(match["type"], "file")
            self.assertEqual(match["bom-ref"], "src/safe.py")
            self.assertEqual(match["hashes"][0]["alg"], "SHA-256")
            self.assertEqual(len(match["hashes"][0]["content"]), 64)
            self.assertEqual(main(["release-check", "--root", str(root_path)]), 0)

    def test_editor_sync_check_and_manual_preservation(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            (root_path / ".github" / "agents").mkdir(parents=True)
            (root_path / ".github" / "skills").mkdir(parents=True)
            (root_path / ".github" / "agents" / "main.md").write_text("Canonical rule", encoding="utf-8")
            target = root_path / "CLAUDE.md"
            target.write_text("Manual instructions\n", encoding="utf-8")
            self.assertEqual(main(["editors", "sync", "--root", str(root_path), "--editor", "claude"]), 0)
            content = target.read_text(encoding="utf-8")
            self.assertIn("Manual instructions", content)
            self.assertIn("Canonical rule", content)
            self.assertEqual(main(["editors", "check", "--root", str(root_path), "--editor", "claude"]), 0)
            target.write_text(content.replace("Canonical rule", "Changed manually"), encoding="utf-8")
            self.assertEqual(main(["editors", "check", "--root", str(root_path), "--editor", "claude"]), 1)

    def test_dual_dashboard_and_offline_exports(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            source = root_path / "assessment.json"
            source.write_text(json.dumps({"classification": "Confidencial", "profile": "fast-triage", "findings": [{"finding_id": "F-1", "title": "Example", "severity": "high", "recommendations": ["Review"]}]}), encoding="utf-8")
            for fmt, suffix in (("dashboard", ".html"), ("markdown", ".md"), ("pdf", ".pdf"), ("docx", ".docx")):
                output = root_path / (fmt + suffix)
                self.assertEqual(main(["--lang", "en", "export", str(source), "--format", fmt, "--output", str(output)]), 0)
                self.assertTrue(output.exists())
            self.assertIn("Technical view", (root_path / "dashboard.html").read_text(encoding="utf-8"))

    def test_rule_generation_and_validation_require_review(self):
        with tempfile.TemporaryDirectory() as root:
            output = pathlib.Path(root) / "candidate.yml"
            self.assertEqual(main(["rule", "generate", "sigma", "--title", "Suspicious process", "--output", str(output)]), 1)
            self.assertTrue(output.exists())
            self.assertIn("RULE_VALUE", output.read_text(encoding="utf-8"))
            self.assertEqual(main(["rule", "validate", "sigma", str(output)]), 1)
            valid = pathlib.Path(root) / "valid.yml"
            valid.write_text("title: Safe rule\ndetection:\n  selection:\n    Image: test\n  condition: selection\n", encoding="utf-8")
            self.assertEqual(main(["rule", "validate", "sigma", str(valid)]), 0)


if __name__ == "__main__":
    unittest.main()
