import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import loto_cline_sync as sync


class LotoClineSyncTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.root = Path(self.temporary.name)
        (self.root / ".github/agents").mkdir(parents=True)
        (self.root / ".github/skills/sample").mkdir(parents=True)
        (self.root / ".github/agents/blue.agent.md").write_text("canonical agent", encoding="utf-8")
        (self.root / ".github/skills/sample/SKILL.md").write_text("canonical skill", encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def test_sync_is_idempotent_prunes_stale_and_preserves_unrelated_files(self):
        self.assertEqual(sync.sync_rules(self.root)["copied_files"], 2)
        (self.root / ".clinerules/agents/stale.md").write_text("stale", encoding="utf-8")
        (self.root / ".clinerules/workflows").mkdir(parents=True)
        (self.root / ".clinerules/workflows/validate.yml").write_text("duplicate", encoding="utf-8")
        (self.root / ".clinerules/custom.md").write_text("keep", encoding="utf-8")

        result = sync.sync_rules(self.root)

        self.assertEqual(result["status"], "synchronized")
        self.assertEqual(result["copied_files"], 0)
        self.assertEqual(result["removed_stale_files"], 2)
        self.assertFalse((self.root / ".clinerules/agents/stale.md").exists())
        self.assertFalse((self.root / ".clinerules/workflows").exists())
        self.assertEqual((self.root / ".clinerules/custom.md").read_text(encoding="utf-8"), "keep")
        self.assertEqual(sync.sync_rules(self.root)["copied_files"], 0)

    def test_plan_and_parity_do_not_change_files(self):
        result = sync.sync_rules(self.root, plan_only=True)
        self.assertEqual(result["status"], "planned")
        self.assertFalse((self.root / ".clinerules").exists())
        sync.sync_rules(self.root)
        self.assertEqual(sync.check_parity(self.root)["status"], "validated")
        (self.root / ".clinerules/skills/sample/SKILL.md").write_text("synthetic skill", encoding="utf-8")
        self.assertIn("hash_mismatch:.clinerules/skills:sample/SKILL.md", sync.check_parity(self.root)["errors"])

    def test_sync_rejects_symlink_before_mutating(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "secret.md").write_text("outside", encoding="utf-8")
        link = self.root / ".github/agents/external"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")
        with self.assertRaisesRegex(sync.SyncError, "symlink_not_allowed"):
            sync.sync_rules(self.root)
        self.assertFalse((self.root / ".clinerules").exists())

    def test_parity_reports_missing_but_preserves_unsafe_path_details(self):
        self.assertIn("missing_target:.clinerules/agents", sync.check_parity(self.root)["errors"])
        sync.sync_rules(self.root)
        outside = self.root / "outside"
        outside.mkdir()
        link = self.root / ".clinerules/agents/external"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")
        with self.assertRaises(sync.SyncError) as caught:
            sync.check_parity(self.root)
        self.assertIn(f"symlink_not_allowed:{link}", str(caught.exception))

    def test_sync_keeps_nonempty_directories_and_propagates_rmdir_errors(self):
        sync.sync_rules(self.root)
        workflow = self.root / ".clinerules/workflows"
        workflow.mkdir()
        (workflow / "validate.yml").write_text("duplicate", encoding="utf-8")
        (workflow / "custom.yml").write_text("keep", encoding="utf-8")
        sync.sync_rules(self.root)
        self.assertTrue((workflow / "custom.yml").exists())
        self.assertTrue((self.root / ".clinerules/skills/sample/SKILL.md").exists())

        with mock.patch.object(Path, "rmdir", side_effect=PermissionError("access denied")):
            with self.assertRaisesRegex(PermissionError, "access denied"):
                sync.sync_rules(self.root)

    def test_sync_propagates_workflow_directory_removal_errors(self):
        sync.sync_rules(self.root)
        workflow = self.root / ".clinerules/workflows"
        workflow.mkdir()
        (workflow / "validate.yml").write_text("duplicate", encoding="utf-8")
        original_rmdir = Path.rmdir

        def fail_workflow(path):
            if path == workflow:
                raise PermissionError("workflow access denied")
            return original_rmdir(path)

        with mock.patch.object(Path, "rmdir", fail_workflow):
            with self.assertRaisesRegex(PermissionError, "workflow access denied"):
                sync.sync_rules(self.root)

    def test_manifest_create_verify_and_detect_tampering(self):
        (self.root / "scripts").mkdir()
        (self.root / "scripts/New-SecurityAssessment.ps1").write_text("synthetic", encoding="utf-8")
        (self.root / ".github/agents/agent.md").write_text("agent", encoding="utf-8")
        (self.root / ".loto-local").mkdir()
        (self.root / ".loto-local/private.txt").write_text("excluded", encoding="utf-8")
        (self.root / ".git").mkdir()
        (self.root / ".git/object").write_text("excluded", encoding="utf-8")

        created = sync.create_manifest(self.root, classification="Interna")
        self.assertEqual(created["status"], "created")
        payload = json.loads((self.root / "MANIFEST.sha256.json").read_text(encoding="utf-8"))
        included_paths = {entry["path"] for entry in payload["files"]}
        self.assertNotIn(".loto-local/private.txt", included_paths)
        self.assertNotIn(".git/object", included_paths)
        self.assertNotIn("MANIFEST.sha256.json", included_paths)
        self.assertEqual(payload["classification"], "Interna")
        self.assertEqual(sync.verify_manifest(self.root)["status"], "verified")

        (self.root / "unexpected.txt").write_text("tampered", encoding="utf-8")
        result = sync.verify_manifest(self.root)
        self.assertEqual(result["status"], "failed")
        self.assertIn("unexpected:unexpected.txt", result["errors"])

    def test_manifest_rejects_unsafe_entry_paths(self):
        (self.root / "file.txt").write_text("contents", encoding="utf-8")
        sync.create_manifest(self.root)
        manifest_path = self.root / "MANIFEST.sha256.json"
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        payload["files"][0]["path"] = "../outside"
        manifest_path.write_text(json.dumps(payload), encoding="utf-8")
        result = sync.verify_manifest(self.root)
        self.assertEqual(result["status"], "failed")
        self.assertIn("unsafe_path:../outside", result["errors"])

    def test_hook_is_posix_executable_and_does_not_stage(self):
        hook = Path(__file__).resolve().parents[1] / ".githooks/pre-commit"
        raw = hook.read_bytes()
        self.assertTrue(raw.startswith(b"#!/bin/sh\n"))
        self.assertNotIn(b"\r\n", raw)
        content = raw.decode("utf-8")
        self.assertNotIn("git add", content)
        if os.name != "nt":
            self.assertTrue(hook.stat().st_mode & 0o111)

    def test_hook_runs_from_another_directory_and_fails_on_stale_manifest(self):
        if os.name == "nt" or not shutil.which("sh") or not shutil.which("python3"):
            self.skipTest("POSIX shell and python3 are required")
        scripts = self.root / "scripts"
        hooks = self.root / ".githooks"
        scripts.mkdir()
        hooks.mkdir()
        shutil.copyfile(sync.__file__, scripts / "loto_cline_sync.py")
        hook = Path(__file__).resolve().parents[1] / ".githooks/pre-commit"
        test_hook = hooks / "pre-commit"
        shutil.copyfile(hook, test_hook)
        test_hook.chmod(0o755)
        sync.sync_rules(self.root)
        sync.create_manifest(self.root)

        result = subprocess.run(
            ["sh", str(test_hook)], cwd=self.root / ".clinerules",
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("staged index is not checked", result.stdout)

        manifest_path = self.root / "MANIFEST.sha256.json"
        original = manifest_path.read_text(encoding="utf-8")
        manifest_path.write_text("{}\n", encoding="utf-8")
        result = subprocess.run(
            ["sh", str(test_hook)], cwd=self.root / ".clinerules",
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest verification failed", result.stderr)
        self.assertIn("python3 scripts/loto_cline_sync.py manifest --mode Create --root .", result.stderr)
        self.assertEqual(manifest_path.read_text(encoding="utf-8"), "{}\n")
        self.assertNotEqual(original, "{}\n")


if __name__ == "__main__":
    unittest.main()
