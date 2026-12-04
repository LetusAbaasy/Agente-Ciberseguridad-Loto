import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).with_name("loto_assessment_core.py")
spec = importlib.util.spec_from_file_location("assessment_core", HERE)
CORE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CORE)


class AssessmentCoreTests(unittest.TestCase):
    def assessment(self):
        return {"schema_version": "1.1", "findings": [{"finding_id": "F-1", "title": "Example", "severity": "high"}]}

    def test_dashboard_accepts_inline_json(self):
        with tempfile.TemporaryDirectory() as root:
            output = pathlib.Path(root) / "dashboard.html"
            CORE.main(["dashboard", json.dumps(self.assessment()), "--output", str(output)])
            self.assertIn("F-1", output.read_text(encoding="utf-8"))

    def test_new_commands_are_plan_only(self):
        with tempfile.TemporaryDirectory() as root:
            source = pathlib.Path(root) / "assessment.json"
            source.write_text(json.dumps(self.assessment()), encoding="utf-8")
            remediation = pathlib.Path(root) / "remediation"
            CORE.main(["remediate", str(source), "--output", str(remediation)])
            result = json.loads((remediation / "remediation.json").read_text(encoding="utf-8"))
            self.assertFalse(result["execution_allowed"])
            self.assertTrue((remediation / "F-1.retest.txt").exists())
            deliverable = pathlib.Path(root) / "deliverable"
            CORE.main(["build-deliverable", str(source), "--output", str(deliverable), "--root", str(root)])
            self.assertTrue((deliverable / "executive-report.md").exists())
            self.assertTrue((deliverable / "executive-report.pdf").exists())

    def test_doctor_and_capabilities_emit_json_without_execution(self):
        for command in ("doctor", "env-capabilities"):
            output = io.StringIO()
            with mock.patch("sys.stdout", output):
                CORE.main([command])
            result = json.loads(output.getvalue())
            self.assertFalse(result.get("execution_allowed", result["checks"]["execution_allowed"] if "checks" in result else True))

    def test_powershell_fallback_is_declared_without_running_it(self):
        with mock.patch.object(CORE.shutil, "which", return_value=None), mock.patch.object(CORE, "save"):
            result = CORE.orchestration_plan("remediate", "out")
        self.assertEqual(result["mode"], "python-fallback")
        self.assertTrue(result["fallback_used"])
        self.assertFalse(result["executed"])


if __name__ == "__main__":
    unittest.main()
