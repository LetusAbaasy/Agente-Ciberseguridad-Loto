from __future__ import annotations

import io
import contextlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from typing import Any, cast
from unittest import mock

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.sandbox import run_in_docker  # noqa: E402
from loto.cli import main  # noqa: E402


class _FakeProcess:
    def __init__(
        self,
        argv: list[str],
        *,
        stdout: bytes = b"safe\n",
        stderr: bytes = b"",
        timeout_once: bool = False,
    ) -> None:
        self.argv = argv
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.returncode: int | None = None
        self.killed = False
        self.timeout_once = timeout_once
        cidfile_arg = next(item for item in argv if item.startswith("--cidfile="))
        pathlib.Path(cidfile_arg.split("=", 1)[1]).write_text("sandbox-container-id", encoding="ascii")

    def wait(self, timeout: float | None = None) -> int:
        if self.timeout_once:
            self.timeout_once = False
            raise subprocess.TimeoutExpired(self.argv, timeout or 0)
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


class SandboxTests(unittest.TestCase):
    def test_cli_preserves_sandbox_subcommand_and_passes_option_like_arguments(self) -> None:
        result = {"status": "completed"}
        output = io.StringIO()
        with mock.patch("loto.sandbox.run_in_docker", return_value=result) as runner:
            with contextlib.redirect_stdout(output):
                exit_code = main([
                    "sandbox",
                    "run",
                    "--image",
                    "loto:test",
                    "--command",
                    "python",
                    "--arg=-c",
                    "--arg=print('safe')",
                ])
        self.assertEqual(exit_code, 0)
        self.assertEqual(runner.call_args.args, ("loto:test", ["python", "-c", "print('safe')"]))
        self.assertEqual(json.loads(output.getvalue()), result)

    def _run_mocked(self, *, stdout: bytes = b"safe\n", timeout: bool = False) -> tuple[dict[str, Any], list[str], _FakeProcess]:
        processes: list[_FakeProcess] = []

        def create_process(argv: list[str], **_kwargs: Any) -> _FakeProcess:
            process = _FakeProcess(argv, stdout=stdout, timeout_once=timeout)
            processes.append(process)
            return process

        with (
            mock.patch("loto.sandbox.shutil.which", return_value="docker"),
            mock.patch("loto.sandbox.subprocess.Popen", side_effect=create_process),
            mock.patch(
                "loto.sandbox.subprocess.run",
                return_value=subprocess.CompletedProcess(["docker", "rm"], 0, "", ""),
            ) as cleanup,
        ):
            result = run_in_docker("loto:test", ["python", "-c", "print('safe')"], input_data=b"synthetic")
            cleanup_argv = cleanup.call_args.args[0]
        return result, cleanup_argv, processes[0]

    def test_docker_run_applies_offline_and_least_privilege_flags(self) -> None:
        result, cleanup_argv, process = self._run_mocked()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["stdout"], "safe\n")
        for expected in (
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            "--memory=256m",
            "--cpus=1",
            "--pids-limit=64",
            "--pull=never",
        ):
            self.assertIn(expected, process.argv)
        self.assertNotIn("--mount", process.argv)
        self.assertEqual(cleanup_argv[:3], ["docker", "rm", "--force"])
        self.assertEqual(result["isolation"]["network"], "none")
        self.assertFalse(result["network_used"])

    def test_timeout_and_output_limits_terminate_container(self) -> None:
        processes: list[_FakeProcess] = []

        def create_process(argv: list[str], **_kwargs: Any) -> _FakeProcess:
            process = _FakeProcess(argv, stdout=b"x" * 2048)
            processes.append(process)
            return process

        with mock.patch("loto.sandbox.shutil.which", return_value="docker"), mock.patch(
            "loto.sandbox.subprocess.Popen",
            side_effect=create_process,
        ), mock.patch(
            "loto.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess(["docker", "rm"], 0, "", ""),
        ):
            limited = run_in_docker(
                "loto:test",
                ["python", "-c", "print('x')"],
                max_output_bytes=1024,
            )
        process = processes[0]
        self.assertEqual(limited["status"], "output-limit-exceeded")
        self.assertTrue(process.killed)
        self.assertTrue(limited["stdout_truncated"])

        timed_out, _cleanup, timeout_process = self._run_mocked(timeout=True)
        self.assertEqual(timed_out["status"], "timeout")
        self.assertTrue(timeout_process.killed)

    def test_rejects_unbounded_or_shell_string_requests_before_starting_docker(self) -> None:
        with mock.patch("loto.sandbox.shutil.which") as which, mock.patch(
            "loto.sandbox.subprocess.Popen"
        ) as popen:
            with self.assertRaises(ValueError):
                run_in_docker("loto:test", cast(Any, "python -c print(1)"))
            with self.assertRaises(ValueError):
                run_in_docker("loto:test", ["python", "-c", "x"], input_data=b"x" * 9_000_000)
        which.assert_not_called()
        popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
