import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("wsl_bridge", pathlib.Path(__file__).with_name("loto_wsl_bridge.py"))
BRIDGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BRIDGE)
ADAPTER_SPEC = importlib.util.spec_from_file_location("nmap_adapter", pathlib.Path(__file__).with_name("loto_nmap_adapter.py"))
ADAPTER = importlib.util.module_from_spec(ADAPTER_SPEC)
ADAPTER_SPEC.loader.exec_module(ADAPTER)


class BridgeTests(unittest.TestCase):
    def request(self, root):
        now = datetime.datetime.now(datetime.timezone.utc)
        return {
            "classification": "Interna", "distribution": "test", "program": "/usr/bin/example",
            "arguments": ["--", "192.0.2.1"], "target": "192.0.2.1", "action": "prueba ficticia",
            "origin": "laboratorio", "limits": "sin red", "stop_conditions": "error",
            "approval_reference": "test", "approver": "test",
            "approved_at": (now - datetime.timedelta(minutes=1)).isoformat(), "revoked": False,
            "valid_from": (now - datetime.timedelta(minutes=1)).isoformat(),
            "valid_until": (now + datetime.timedelta(hours=1)).isoformat(), "timeout_seconds": 2,
            "max_output_bytes": 4096, "output_directory": str(pathlib.Path(root) / "output"), "stdout_format": "xml",
            "tool_provider": "not_determined", "tool_version": "not_determined", "version_evidence": "not_determined",
            "authorization_sha256": "a" * 64,
        }

    def test_request_rejects_revocation_bad_window_and_unstructured_args(self):
        with tempfile.TemporaryDirectory() as root:
            now = datetime.datetime.now(datetime.timezone.utc)
            request = self.request(root)
            BRIDGE.validate_request(request, now)
            draft = dict(request, approver="", approval_reference="", approved_at="")
            BRIDGE.validate_request(draft, now, require_approval=False)
            with self.assertRaises(ValueError):
                BRIDGE.validate_request(draft, now)
            for change in ({"revoked": True}, {"arguments": "not a list"},
                           {"valid_until": (now - datetime.timedelta(seconds=1)).isoformat()},
                           {"distribution": "test\nother"}, {"output_directory": "relative"}, {"unexpected": True}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    BRIDGE.validate_request(dict(request, **change), now)

    def test_template_is_incomplete_and_cannot_execute(self):
        template = BRIDGE.HERE.parent / "governance" / "wsl-execution-request.template.json"
        request = json.loads(template.read_text(encoding="utf-8"))
        self.assertEqual(set(request), BRIDGE.FIELDS)
        with self.assertRaises(ValueError):
            BRIDGE.validate_request(request, datetime.datetime.now(datetime.timezone.utc))

    def test_nmap_adapter_builds_only_explicit_connect_scan(self):
        with tempfile.TemporaryDirectory() as root:
            draft = self.request(root)
            draft.update(program="/usr/bin/nmap", arguments=[], approver="", approved_at="",
                         approval_reference="", authorization_sha256="", timeout_seconds=60,
                         limits="Solo puertos explícitos y activos autorizados")
            result = ADAPTER.build_request(draft, [22, 443], 2, 1, 30, datetime.datetime.now(datetime.timezone.utc))
            self.assertEqual(result["arguments"], ["-sT", "-Pn", "-n", "-p", "22,443", "--max-rate", "2",
                                                    "--max-retries", "1", "--max-parallelism", "1",
                                                    "--host-timeout", "30s", "--no-stylesheet", "-oX", "-", "192.0.2.1"])
            self.assertEqual(result["stdout_format"], "xml")
            self.assertEqual(draft["arguments"], [])
            self.assertEqual(result["approved_at"], "")
            ipv6 = ADAPTER.build_request(dict(draft, target="2001:db8::1"), [443], 1, 0, 30,
                                         datetime.datetime.now(datetime.timezone.utc))
            self.assertEqual(ipv6["arguments"][0], "-6")
            self.assertEqual(ipv6["arguments"][-1], "2001:db8::1")

    def test_nmap_adapter_creates_only_new_request_without_executing(self):
        with tempfile.TemporaryDirectory() as root:
            draft = self.request(root)
            draft.update(program="/usr/bin/nmap", arguments=[], approver="", approved_at="",
                         approval_reference="", authorization_sha256="", timeout_seconds=60)
            source, output = pathlib.Path(root) / "draft.json", pathlib.Path(root) / "request.json"
            source.write_text(json.dumps(draft), encoding="utf-8")
            args = ["--draft", str(source), "--output", str(output), "--ports", "443",
                    "--max-rate", "1", "--max-retries", "0", "--host-timeout", "30"]
            with mock.patch.object(subprocess, "Popen") as process, mock.patch("builtins.print"):
                ADAPTER.main(args)
                process.assert_not_called()
                with self.assertRaises(FileExistsError):
                    ADAPTER.main(args)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["target"], "192.0.2.1")

    def test_nmap_adapter_rejects_ambiguous_or_unbounded_scope(self):
        with tempfile.TemporaryDirectory() as root:
            draft = self.request(root)
            draft.update(program="/usr/bin/nmap", arguments=[], approver="", approved_at="",
                         approval_reference="", authorization_sha256="", timeout_seconds=60)
            now = datetime.datetime.now(datetime.timezone.utc)
            for change, ports, rate, retries, timeout in (
                    ({"target": "192.0.2.0/24"}, [443], 1, 0, 30),
                    ({}, [443, 443], 1, 0, 30), ({}, [0], 1, 0, 30),
                    ({}, [1, 2, 3], 1, 0, 2), ({}, [443], 1, 0, 60),
                    ({"approver": "someone"}, [443], 1, 0, 30),
                    ({"arguments": ["-sV"]}, [443], 1, 0, 30)):
                with self.subTest(change=change, ports=ports), self.assertRaises(ValueError):
                    ADAPTER.build_request(dict(draft, **change), ports, rate, retries, timeout, now)

    def test_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root) / "request.json"
            path.write_text('{"a":1,"a":2}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicadas"):
                BRIDGE.read_document(path)

    def test_execution_requires_exact_approval_without_creating_output(self):
        with tempfile.TemporaryDirectory() as root:
            request = self.request(root)
            request_path = pathlib.Path(root) / "request.json"
            record_path = pathlib.Path(root) / "record.json"
            request_path.write_text(json.dumps(request), encoding="utf-8")
            record_path.write_text(json.dumps({"valid_until": request["valid_until"]}), encoding="utf-8")
            with mock.patch.object(BRIDGE.sys, "platform", "win32"), \
                 mock.patch.object(BRIDGE, "validate_common_record"), \
                 mock.patch.object(BRIDGE, "run_process") as runner:
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    BRIDGE.main(["execute", "--request", str(request_path), "--record", str(record_path),
                                 "--approved-sha256", "incorrect"])
                with self.assertRaisesRegex(ValueError, "registro común no coincide"):
                    BRIDGE.main(["execute", "--request", str(request_path), "--record", str(record_path),
                                 "--approved-sha256", hashlib.sha256(request_path.read_bytes()).hexdigest()])
                runner.assert_not_called()
                self.assertFalse(pathlib.Path(request["output_directory"]).exists())

    def test_execution_passes_arguments_separately_and_records_hashes(self):
        with tempfile.TemporaryDirectory() as root:
            request = self.request(root)
            request["arguments"] = ["literal; not shell", "other"]
            request_path, record_path = pathlib.Path(root) / "request.json", pathlib.Path(root) / "record.json"
            record_path.write_text(json.dumps({"valid_until": request["valid_until"]}), encoding="utf-8")
            request["authorization_sha256"] = hashlib.sha256(record_path.read_bytes()).hexdigest()
            request_path.write_text(json.dumps(request), encoding="utf-8")
            approved = hashlib.sha256(request_path.read_bytes()).hexdigest()

            def fake_run(command, output, timeout, max_output, end, stdout_name):
                self.assertEqual(command[-3:], [request["program"], *request["arguments"]])
                (output / stdout_name).write_bytes(b"synthetic")
                (output / "stderr.bin").write_bytes(b"")
                return 0, None

            with mock.patch.object(BRIDGE.sys, "platform", "win32"), \
                 mock.patch.dict(os.environ, {"SystemRoot": root}), \
                 mock.patch.object(BRIDGE, "validate_common_record"), \
                 mock.patch.object(BRIDGE, "run_process", side_effect=fake_run), \
                 mock.patch("builtins.print"):
                BRIDGE.main(["execute", "--request", str(request_path), "--record", str(record_path),
                             "--approved-sha256", approved])
            report = json.loads((pathlib.Path(request["output_directory"]) / "execution.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "completed")
            self.assertEqual(report["request_sha256"], approved)
            self.assertEqual(report["stdout_name"], "stdout.xml")
            self.assertEqual(report["stdout"]["sha256"], hashlib.sha256(b"synthetic").hexdigest())

    def test_modified_record_prevents_execution(self):
        with tempfile.TemporaryDirectory() as root:
            request = self.request(root)
            request_path, record_path = pathlib.Path(root) / "request.json", pathlib.Path(root) / "record.json"
            record_path.write_text(json.dumps({"valid_until": request["valid_until"]}), encoding="utf-8")
            request["authorization_sha256"] = hashlib.sha256(record_path.read_bytes()).hexdigest()
            request_path.write_text(json.dumps(request), encoding="utf-8")
            approved = hashlib.sha256(request_path.read_bytes()).hexdigest()

            def change_record(path):
                path.write_text(json.dumps({"valid_until": request["valid_until"], "changed": True}), encoding="utf-8")

            with mock.patch.object(BRIDGE.sys, "platform", "win32"), \
                 mock.patch.object(BRIDGE, "validate_common_record", side_effect=change_record), \
                 mock.patch.object(BRIDGE, "run_process") as runner:
                with self.assertRaisesRegex(ValueError, "cambiaron"):
                    BRIDGE.main(["execute", "--request", str(request_path), "--record", str(record_path),
                                 "--approved-sha256", approved])
                runner.assert_not_called()
                self.assertFalse(pathlib.Path(request["output_directory"]).exists())

    @unittest.skipUnless(sys.platform == "win32", "El validador común requiere Windows PowerShell")
    def test_common_record_validator_in_windows(self):
        with tempfile.TemporaryDirectory() as root:
            request = self.request(root)
            path = pathlib.Path(root) / "record.json"
            path.write_text(json.dumps({"schema_version": "1.0", "enabled": True, "owner": "test",
                                        "approval_reference": "test", "valid_from": request["valid_from"],
                                        "valid_until": request["valid_until"], "channels": ["wsl"]}), encoding="utf-8")
            BRIDGE.validate_common_record(path)
            record = json.loads(path.read_text(encoding="utf-8"))
            record["enabled"] = False
            path.write_text(json.dumps(record), encoding="utf-8")
            with self.assertRaises(ValueError):
                BRIDGE.validate_common_record(path)

    @unittest.skipUnless(sys.platform == "win32" and os.environ.get("LOTO_TEST_WSL_DISTRO"),
                         "Prueba WSL sintética no solicitada")
    def test_real_wsl_synthetic_no_network(self):
        with tempfile.TemporaryDirectory() as root:
            request = self.request(root)
            request.update(distribution=os.environ["LOTO_TEST_WSL_DISTRO"], program="/usr/bin/printf",
                           arguments=["loto-synthetic"], target="ninguno, prueba sin red", stdout_format="binary",
                           timeout_seconds=30, approval_reference="prueba sintetica sin objetivo ni red")
            request_path, record_path = pathlib.Path(root) / "request.json", pathlib.Path(root) / "record.json"
            record_path.write_text(json.dumps({"schema_version": "1.0", "enabled": True, "owner": "test",
                                               "approval_reference": "prueba sintetica sin objetivo ni red",
                                               "valid_from": request["valid_from"], "valid_until": request["valid_until"],
                                               "channels": ["wsl"]}), encoding="utf-8")
            request["authorization_sha256"] = hashlib.sha256(record_path.read_bytes()).hexdigest()
            request_path.write_text(json.dumps(request), encoding="utf-8")
            approved = hashlib.sha256(request_path.read_bytes()).hexdigest()
            result = subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name("loto_wsl_bridge.py")),
                                     "execute", "--request", str(request_path), "--record", str(record_path),
                                     "--approved-sha256", approved], capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            output = pathlib.Path(request["output_directory"])
            self.assertEqual((output / "stdout.bin").read_bytes(), b"loto-synthetic")
            self.assertEqual(json.loads((output / "execution.json").read_text(encoding="utf-8"))["status"], "completed")

    def test_process_captures_success_and_timeout(self):
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=1)
        with tempfile.TemporaryDirectory() as root:
            output = pathlib.Path(root) / "one"
            output.mkdir()
            code, reason = BRIDGE.run_process([sys.executable, "-c", "print('synthetic')"], output, 5, 4096, end)
            self.assertEqual((code, reason), (0, None))
            self.assertIn(b"synthetic", (output / "stdout.bin").read_bytes())
            output = pathlib.Path(root) / "two"
            output.mkdir()
            code, reason = BRIDGE.run_process([sys.executable, "-c", "import time; time.sleep(5)"], output, 1, 4096, end)
            self.assertNotEqual(code, 0)
            self.assertEqual(reason, "timeout")

    def test_process_reports_output_limit(self):
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=1)
        with tempfile.TemporaryDirectory() as root:
            code, reason = BRIDGE.run_process(
                [sys.executable, "-c", "print('x' * 8192)"], pathlib.Path(root), 5, 128, end)
            self.assertEqual(reason, "output_limit")
            self.assertLessEqual((pathlib.Path(root) / "stdout.bin").stat().st_size +
                                 (pathlib.Path(root) / "stderr.bin").stat().st_size, 128)

    def test_output_limit_is_combined_across_streams(self):
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=1)
        with tempfile.TemporaryDirectory() as root:
            command = [sys.executable, "-c", "import sys; sys.stdout.write('a'*90); sys.stderr.write('b'*90)"]
            _, reason = BRIDGE.run_process(command, pathlib.Path(root), 5, 128, end)
            self.assertEqual(reason, "output_limit")
            self.assertEqual(sum((pathlib.Path(root) / name).stat().st_size for name in ("stdout.bin", "stderr.bin")), 128)


if __name__ == "__main__":
    unittest.main()
