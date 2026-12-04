import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import loto_assessment_diff as diff
import loto_case_seal as seal
from loto_assessment_import import build_assessment
from test_loto_assessment_import import record


ROOT = pathlib.Path(__file__).absolute().parent.parent
CLI = ROOT / "scripts" / "loto_assessment_core.py"


def assessment(aliases):
    rows = [record(asset=host, source_record=alias, title=alias) for host, alias in aliases]
    return build_assessment(rows, "nessus", "A" * 64, "Confidencial", "lab")


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


class HistoricalComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.old = self.root / "old.json"
        self.new = self.root / "new.json"
        self.previous = assessment([("host.test", "100"), ("host.test", "200"),
                                    ("host.test", "300"), ("host.test", "300")])
        self.current = assessment([("host.test", "100"), ("host.test", "300"),
                                   ("host.test", "400"), ("new.test", "500")])
        self.previous["created_at"] = "2026-01-01T00:00:00Z"
        self.current["created_at"] = "2026-01-02T00:00:00Z"
        self.current["findings"][0]["reporting"]["governance"]["tracking_status"] = "closed"
        self.current["classification"] = "Pública"
        save(self.old, self.previous)
        save(self.new, self.current)

    def test_comparison_and_cli_dashboard(self):
        result = diff.compare(self.old, self.new)
        self.assertEqual(len(result["persistent_candidates"]), 1)
        self.assertEqual(len(result["not_observed"]), 1)
        self.assertEqual(len(result["new_observations"]), 2)
        self.assertEqual(len(result["ambiguous"]), 1)
        self.assertEqual(len(result["possible_new_assets"]), 1)
        self.assertEqual(len(result["declared_closures"]), 1)
        self.assertEqual(result["classification"], "Confidencial")
        self.assertTrue(result["scope_identifiers_changed"])
        target = self.root / "diff-dashboard.html"
        run = subprocess.run([sys.executable, str(CLI), "diff", str(self.old), str(self.new),
                              "--output", str(target)], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(run.returncode, 0, run.stderr)
        page = target.read_text(encoding="utf-8")
        self.assertIn("cierre no demostrado", page)
        self.assertIn("Cierres declarados — revisión pendiente", page)
        self.assertIn("<progress", page)
        self.assertNotIn("<script", page)
        self.assertEqual(json.loads(run.stdout)["classification"], "Confidencial")
        self.assertNotEqual(subprocess.run([sys.executable, str(CLI), "diff", str(self.old), str(self.new),
                                            "--output", str(target)], capture_output=True).returncode, 0)

    def test_ambiguity_missing_references_and_dates(self):
        self.current["findings"][2]["aliases"] = []
        save(self.new, self.current)
        self.assertEqual(len(diff.compare(self.old, self.new)["current_pending"]), 1)
        self.current["findings"][2]["asset_refs"] = ["missing"]
        save(self.new, self.current)
        with self.assertRaisesRegex(ValueError, "activo desconocida"):
            diff.compare(self.old, self.new)
        save(self.new, self.previous)
        save(self.old, self.current)
        self.current["findings"][2]["asset_refs"] = [self.current["scope"]["assets"][0]]
        save(self.old, self.current)
        with self.assertRaisesRegex(ValueError, "fecha posterior"):
            diff.compare(self.old, self.new)

    def test_dashboard_escapes_hostile_values(self):
        result = diff.compare(self.old, self.new)
        result["persistent_candidates"][0]["previous_id"] = "</code><script>alert(1)</script>"
        target = self.root / "safe.html"
        diff.write_dashboard(result, target, self.old, self.new)
        content = target.read_text(encoding="utf-8")
        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;", content)
        with self.assertRaises(ValueError):
            diff.write_dashboard(result, self.old, self.old, self.new)

    @unittest.skipUnless(sys.platform == "win32" and shutil.which("powershell"), "PowerShell no disponible")
    def test_synthetic_parity_with_powershell_comparer(self):
        previous_dir = self.root / "previous"
        current_dir = self.root / "current"
        previous_dir.mkdir()
        current_dir.mkdir()
        old = previous_dir / "assessment.json"
        new = current_dir / "assessment.json"
        save(old, self.previous)
        save(new, self.current)
        out = self.root / "comparison"
        process = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(ROOT / "scripts" / "Compare-SecurityAssessments.ps1"),
             "-PreviousPath", str(old), "-CurrentPath", str(new), "-OutputDirectory", str(out)],
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(process.returncode, 0, process.stderr)
        powershell_result = json.loads((out / "comparison.json").read_text(encoding="utf-8-sig"))
        python_result = diff.compare(old, new)
        for key in ("persistent_candidates", "new_observations", "not_observed", "ambiguous",
                    "previous_pending", "current_pending", "possible_new_assets",
                    "scope_environment_changed", "scope_identifiers_changed",
                    "scope_identifiers_complete", "detection_methods_changed"):
            self.assertEqual(powershell_result[key], python_result[key], key)


class CaseSealTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name) / "case"
        self.root.mkdir()
        self.report = self.root / "report.md"
        self.report.write_text("# Synthetic report\nNo findings.\n", encoding="utf-8")

    def test_inspection_blocks_secrets_paths_and_unsupported_files(self):
        for value in ("password: hunter123", "source C:" + r"\Users\operator\case",
                      "source " + chr(92) * 2 + r"server\share", "source /home/user/case"):
            with self.subTest(value=value):
                self.report.write_text(value, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "Posible secreto o ruta"):
                    seal._inspect_case(self.root)
        self.report.write_text("clean", encoding="utf-8")
        (self.root / "report.pdf").write_bytes(b"%PDF-1.4")
        with self.assertRaisesRegex(ValueError, "no inspeccionable"):
            seal._inspect_case(self.root)

    def test_inspection_blocks_links(self):
        link = self.root / "linked.md"
        try:
            link.symlink_to(self.report)
        except OSError:
            self.skipTest("No se permite crear enlaces simbólicos en este host.")
        with self.assertRaises(seal.manifest.SyncError):
            seal._inspect_case(self.root)

    def test_seal_creates_verified_manifest_and_invokes_backup(self):
        save(self.root / "assessment.json", {"schema_version": "1.1", "classification": "Confidencial"})
        target = self.root.parent / "case.age"

        def fake_backup(args, check, stdout):
            self.assertIn("-AgePath", args)
            self.assertIn("-Destination", args)
            self.assertIs(stdout, seal.sys.stderr)
            target.write_bytes(b"synthetic encrypted archive")
            return subprocess.CompletedProcess(args, 0)

        with mock.patch.object(seal.sys, "platform", "win32"), \
             mock.patch.object(seal.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(seal.sys.stderr, "isatty", return_value=True), \
             mock.patch.object(seal.shutil, "which", side_effect=lambda name: name), \
             mock.patch.object(seal.subprocess, "run", side_effect=fake_backup):
            result = seal.seal_case(self.root, classification="Pública")
        self.assertEqual(result["classification"], "Confidencial")
        self.assertEqual(seal.manifest.verify_manifest(self.root)["status"], "verified")
        self.assertTrue(result["human_review_required_before_distribution"])
        self.assertEqual(result["backup"], str(target))

    def test_missing_dependency_and_backup_failure_are_not_success(self):
        with mock.patch.object(seal.sys, "platform", "win32"), \
             mock.patch.object(seal.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(seal.sys.stderr, "isatty", return_value=True), \
             mock.patch.object(seal.shutil, "which", return_value=None):
            with self.assertRaisesRegex(ValueError, "PowerShell y age"):
                seal.seal_case(self.root, classification="Confidencial")
        self.assertFalse((self.root / "MANIFEST.sha256.json").exists())
        with mock.patch.object(seal.sys, "platform", "win32"), \
             mock.patch.object(seal.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(seal.sys.stderr, "isatty", return_value=True), \
             mock.patch.object(seal.shutil, "which", side_effect=lambda name: name), \
             mock.patch.object(seal.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaisesRegex(ValueError, "respaldo falló"):
                seal.seal_case(self.root, classification="Confidencial")
        self.assertTrue((self.root / "MANIFEST.sha256.json").exists())

    def test_mutation_during_backup_is_detected(self):
        def fake_backup(args, check, stdout):
            self.report.write_text("modified", encoding="utf-8")
            return subprocess.CompletedProcess(args, 0)

        with mock.patch.object(seal.sys, "platform", "win32"), \
             mock.patch.object(seal.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(seal.sys.stderr, "isatty", return_value=True), \
             mock.patch.object(seal.shutil, "which", side_effect=lambda name: name), \
             mock.patch.object(seal.subprocess, "run", side_effect=fake_backup):
            with self.assertRaisesRegex(ValueError, "cambió durante el respaldo"):
                seal.seal_case(self.root, classification="Confidencial")


if __name__ == "__main__":
    unittest.main()
