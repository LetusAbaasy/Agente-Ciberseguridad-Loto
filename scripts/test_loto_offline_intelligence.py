import datetime
import gzip
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import xml.sax.saxutils

sys.dont_write_bytecode = True
SCRIPT = pathlib.Path(__file__).with_name("loto_offline_intelligence.py")
SPEC = importlib.util.spec_from_file_location("offline_intelligence", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
UPDATE_SPEC = importlib.util.spec_from_file_location("feed_update", SCRIPT.with_name("loto_feed_update.py"))
UPDATER = importlib.util.module_from_spec(UPDATE_SPEC)
UPDATE_SPEC.loader.exec_module(UPDATER)


class OfflineIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.today = datetime.datetime.now(datetime.timezone.utc).date()
        self.assessment = json.dumps({
            "schema_version": "1.1", "classification": "Confidencial", "assessment_id": "TEST",
            "findings": [{"finding_id": "F1", "vulnerability_metadata": {"cve": {"ids": ["CVE-2026-1234", "CVE-2026-9999"]}}}],
        }).encode()

    def kev(self, date, count=1):
        return json.dumps({
            "catalogVersion": "1", "dateReleased": date.isoformat() + "T00:00:00Z", "count": count,
            "vulnerabilities": [{"cveID": "CVE-2026-1234", "dateAdded": (date - datetime.timedelta(days=30)).isoformat(), "dueDate": (date - datetime.timedelta(days=1)).isoformat()}],
        }).encode()

    def epss(self, date, rows="CVE-2026-1234,0.2,0.8\n"):
        text = f"#model_version:v5,score_date:{date.isoformat()}T00:00:00Z\ncve,epss,percentile\n{rows}"
        return gzip.compress(text.encode())

    def nvd(self, date, total=2):
        return json.dumps({
            "format": "NVD_CVE", "version": "2.0", "timestamp": date.isoformat() + "T10:00:00",
            "startIndex": 0, "totalResults": total, "resultsPerPage": 1,
            "vulnerabilities": [{"cve": {"id": "CVE-2026-1234", "vulnStatus": "Analyzed"}}],
        }).encode()

    def test_present_and_absent_are_not_overstated(self):
        result = MODULE.build_result(self.assessment, self.kev(self.today), self.epss(self.today), nvd_content=self.nvd(self.today))
        first, second = result["findings"][0]["entries"]
        self.assertEqual(first["kev"]["status"], "present_in_local_snapshot")
        self.assertEqual(first["epss"]["score"], 0.2)
        self.assertEqual(second["kev"]["status"], "not_checked")
        self.assertEqual(second["epss"]["status"], "not_determined")
        self.assertEqual(first["nvd"]["status"], "present_in_local_snapshot")
        self.assertEqual(second["nvd"]["status"], "not_determined")
        self.assertFalse(result["sources"]["nvd"]["complete"])
        self.assertEqual(result["classification"], "Confidencial")

    def test_stale_and_future_data_are_not_current(self):
        for date in (self.today - datetime.timedelta(days=8), self.today + datetime.timedelta(days=1)):
            result = MODULE.build_result(self.assessment, self.kev(date), self.epss(date))
            entry = result["findings"][0]["entries"][0]
            self.assertEqual(entry["kev"]["status"], "not_checked")
            self.assertEqual(entry["epss"]["status"], "not_determined")

    def test_malformed_and_duplicate_data_fail(self):
        with self.assertRaises(ValueError):
            MODULE.build_result(self.assessment, self.kev(self.today, count=2))
        with self.assertRaises(ValueError):
            MODULE.build_result(self.assessment, epss_content=self.epss(self.today, "CVE-2026-1234,0.2,0.8\nCVE-2026-1234,0.3,0.9\n"))
        with self.assertRaises(ValueError):
            MODULE.build_result(self.assessment, epss_content=self.epss(self.today, "CVE-2026-1234,nan,0.8\n"))
        with self.assertRaises(ValueError):
            MODULE.build_result(self.assessment, nvd_content=self.nvd(self.today, total=0))

    def test_cli_writes_new_file_without_modifying_input(self):
        with tempfile.TemporaryDirectory() as root:
            root = pathlib.Path(root)
            source = root / "source"
            target = root / "target"
            source.mkdir()
            target.mkdir()
            assessment = source / "assessment.json"
            kev = source / "kev.json"
            assessment.write_bytes(self.assessment)
            kev.write_bytes(self.kev(self.today))
            output = target / "enrichment.json"
            command = [sys.executable, str(SCRIPT), "--assessment", str(assessment), "--kev", str(kev), "--output", str(output)]
            first = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(assessment.read_bytes(), self.assessment)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["findings"][0]["entries"][0]["kev"]["status"], "present_in_local_snapshot")
            second = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(second.returncode, 0)

    def test_update_validates_pages_and_preserves_last_good_snapshot(self):
        source_urls = UPDATER.sources()
        def fake_fetch(url, redirects):
            if url == source_urls["kev"]:
                return self.kev(self.today), url
            if url == source_urls["epss"]:
                return self.epss(self.today), url
            if url.startswith(source_urls["nvd"]):
                index = int(url.split("startIndex=")[1].split("&")[0])
                page = json.loads(self.nvd(self.today))
                page["startIndex"] = index
                page["vulnerabilities"][0]["cve"]["id"] = f"CVE-2026-{1234 + index}"
                return json.dumps(page).encode(), url
            raise AssertionError("Unexpected network destination")

        with tempfile.TemporaryDirectory() as root:
            original_size = UPDATER.PAGE_SIZE
            UPDATER.PAGE_SIZE = 1
            try:
                snapshot = UPDATER.update(root, ["kev", "epss", "nvd"], [], fetch=fake_fetch, pause=lambda _: None)
                metadata = json.loads((snapshot / "snapshot.json").read_text(encoding="utf-8"))
                self.assertEqual(len(metadata["sources"]["nvd"]["pages"]), 2)
                self.assertTrue((snapshot / "nvd.sqlite").is_file())
                result = MODULE.build_result(self.assessment, nvd_content=(snapshot / "nvd.sqlite").read_bytes())
                self.assertTrue(result["sources"]["nvd"]["complete"])
                self.assertEqual(result["findings"][0]["entries"][0]["nvd"]["status"], "present_in_local_snapshot")
                def bad_fetch(url, redirects):
                    return self.kev(self.today, count=2), url
                with self.assertRaises(ValueError):
                    UPDATER.update(root, ["kev"], [], fetch=bad_fetch, pause=lambda _: None)
                def empty_nvd(url, redirects):
                    page = json.loads(self.nvd(self.today))
                    page["totalResults"] = 0
                    page["vulnerabilities"] = []
                    return json.dumps(page).encode(), url
                with self.assertRaises(ValueError):
                    UPDATER.update(root, ["nvd"], [], fetch=empty_nvd, pause=lambda _: None)
                self.assertEqual([path.name for path in pathlib.Path(root).iterdir()], [snapshot.name])
            finally:
                UPDATER.PAGE_SIZE = original_size

    def test_download_requires_explicit_approval(self):
        with tempfile.TemporaryDirectory() as root:
            command = [sys.executable, str(SCRIPT.with_name("loto_feed_update.py")), "update",
                       "--output", root, "--sources", "kev"]
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(list(pathlib.Path(root).iterdir()))

    def test_schedule_does_not_overwrite_and_checks_action(self):
        with tempfile.TemporaryDirectory() as root:
            args = [str(UPDATER.HERE / "loto_feed_update.py"), "update", "--output", str(pathlib.Path(root)),
                    "--sources", "kev", "--approve-download"]
            command = xml.sax.saxutils.escape(sys.executable)
            arguments = xml.sax.saxutils.escape(subprocess.list2cmdline(args))
            xml_payload = ('<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
                           '<Triggers><CalendarTrigger><StartBoundary>2026-01-01T07:00:00</StartBoundary>'
                           '<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>'
                           '<Settings><Enabled>true</Enabled></Settings><Actions><Exec>'
                           f'<Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions></Task>').encode()
            responses = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0),
                         subprocess.CompletedProcess([], 0, stdout=xml_payload)]
            with mock.patch.object(UPDATER.subprocess, "run", side_effect=responses) as runner:
                self.assertEqual(UPDATER.create_windows_schedule(root, ["kev"], [], "Loto-test", "07:00"), "Loto-test")
                self.assertEqual(runner.call_count, 3)
            with mock.patch.object(UPDATER.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as runner:
                with self.assertRaises(ValueError):
                    UPDATER.create_windows_schedule(root, ["kev"], [], "Loto-test", "07:00")
                self.assertEqual(runner.call_count, 1)
            for name, start in (("bad", "07:00"), ("Loto-test", "25:00")):
                with self.assertRaises(ValueError):
                    UPDATER.create_windows_schedule(root, ["kev"], [], name, start)
            responses = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0),
                         subprocess.CompletedProcess([], 0, stdout=b"bad"), subprocess.CompletedProcess([], 0)]
            with mock.patch.object(UPDATER.subprocess, "run", side_effect=responses) as runner:
                with self.assertRaisesRegex(ValueError, "deshabilitar"):
                    UPDATER.create_windows_schedule(root, ["kev"], [], "Loto-test", "07:00")
                self.assertIn("/DISABLE", runner.call_args.args[0])
            responses = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 1)]
            with mock.patch.object(UPDATER.subprocess, "run", side_effect=responses):
                with self.assertRaisesRegex(ValueError, "crear"):
                    UPDATER.create_windows_schedule(root, ["kev"], [], "Loto-test", "07:00")

    def test_schedule_and_disable_require_approval(self):
        with tempfile.TemporaryDirectory() as root:
            with mock.patch.object(UPDATER.sys, "platform", "win32"), mock.patch.object(UPDATER.subprocess, "run") as runner:
                with self.assertRaisesRegex(ValueError, "aprobación"):
                    UPDATER.main(["schedule", "--output", root, "--sources", "kev",
                                  "--task-name", "Loto-test", "--start-time", "07:00"])
                with self.assertRaisesRegex(ValueError, "aprobación"):
                    UPDATER.main(["disable", "--task-name", "Loto-test"])
                runner.assert_not_called()

    def test_disable_rejects_unrelated_loto_task(self):
        unrelated = {"command": sys.executable, "arguments": "other-script.py", "enabled": True}
        with mock.patch.object(UPDATER.sys, "platform", "win32"), \
             mock.patch.object(UPDATER, "task_status", return_value=unrelated), \
             mock.patch.object(UPDATER.subprocess, "run") as runner:
            with self.assertRaisesRegex(ValueError, "no coincide"):
                UPDATER.main(["disable", "--task-name", "Loto-test", "--approve-disable"])
            runner.assert_not_called()

    def test_disable_verifies_state_after_change(self):
        task = {"command": sys.executable,
                "arguments": subprocess.list2cmdline([str(UPDATER.HERE / "loto_feed_update.py")]) + " update --sources kev",
                "enabled": True}
        disabled = dict(task, enabled=False)
        with mock.patch.object(UPDATER.sys, "platform", "win32"), \
             mock.patch.object(UPDATER, "task_status", side_effect=[task, disabled]), \
             mock.patch.object(UPDATER.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as runner, \
             mock.patch("builtins.print") as output:
            UPDATER.main(["disable", "--task-name", "Loto-test", "--approve-disable"])
            self.assertIn("/DISABLE", runner.call_args.args[0])
            self.assertEqual(json.loads(output.call_args.args[0])["status"], "disabled")
        with mock.patch.object(UPDATER.sys, "platform", "win32"), \
             mock.patch.object(UPDATER, "task_status", side_effect=[task, task]), \
             mock.patch.object(UPDATER.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(ValueError, "verificar"):
                UPDATER.main(["disable", "--task-name", "Loto-test", "--approve-disable"])


if __name__ == "__main__":
    unittest.main()
