"""Ejecución efímera y offline en Docker con límites de recursos y salida acotada."""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Sequence
from typing import Any, IO

_IMAGE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
_DEFAULT_OUTPUT_LIMIT = 1_048_576
_DEFAULT_INPUT_LIMIT = 8_388_608


def _validate_request(
    image: str,
    command: Sequence[str],
    input_data: bytes,
    timeout_seconds: float,
    max_output_bytes: int,
    max_input_bytes: int,
    memory_mb: int,
    cpu_limit: float,
    pids_limit: int,
) -> None:
    if not _IMAGE_PATTERN.fullmatch(image):
        raise ValueError("La imagen debe ser una referencia Docker local válida.")
    if isinstance(command, (str, bytes)) or not command or len(command) > 128:
        raise ValueError("El comando debe contener entre 1 y 128 argumentos.")
    if any(not isinstance(argument, str) or "\x00" in argument for argument in command):
        raise ValueError("Los argumentos del comando deben ser cadenas sin bytes NUL.")
    if not command[0]:
        raise ValueError("El ejecutable del comando no puede estar vacío.")
    if sum(len(argument.encode("utf-8")) for argument in command) > 32_768:
        raise ValueError("El comando supera el límite de 32 KiB.")
    if len(input_data) > max_input_bytes or max_input_bytes < 0:
        raise ValueError("La entrada supera el límite configurado.")
    if not 0 < timeout_seconds <= 3600:
        raise ValueError("timeout_seconds debe estar entre 0 y 3600.")
    if not 1024 <= max_output_bytes <= 4_194_304:
        raise ValueError("max_output_bytes debe estar entre 1024 y 4194304.")
    if not 0 <= max_input_bytes <= _DEFAULT_INPUT_LIMIT:
        raise ValueError("max_input_bytes debe estar entre 0 y 8388608.")
    if not 64 <= memory_mb <= 2048:
        raise ValueError("memory_mb debe estar entre 64 y 2048.")
    if not 0.1 <= cpu_limit <= 4:
        raise ValueError("cpu_limit debe estar entre 0.1 y 4.")
    if not 16 <= pids_limit <= 256:
        raise ValueError("pids_limit debe estar entre 16 y 256.")


def _read_bounded(
    stream: IO[bytes],
    limit: int,
    overflow: threading.Event,
    process: subprocess.Popen[bytes],
) -> tuple[bytes, bool]:
    collected = bytearray()
    truncated = False
    while True:
        chunk = stream.read(65_536)
        if not chunk:
            break
        available = max(0, limit - len(collected))
        if available:
            collected.extend(chunk[:available])
        if len(chunk) > available:
            truncated = True
            overflow.set()
            try:
                process.kill()
            except ProcessLookupError:
                pass
    return bytes(collected), truncated


def run_in_docker(
    image: str,
    command: Sequence[str],
    *,
    input_data: bytes = b"",
    timeout_seconds: float = 30.0,
    max_output_bytes: int = _DEFAULT_OUTPUT_LIMIT,
    max_input_bytes: int = _DEFAULT_INPUT_LIMIT,
    memory_mb: int = 256,
    cpu_limit: float = 1.0,
    pids_limit: int = 64,
    docker_executable: str = "docker",
) -> dict[str, Any]:
    """Ejecuta argv en una imagen local sin red, mounts, env del host ni escritura persistente."""
    _validate_request(
        image,
        command,
        input_data,
        timeout_seconds,
        max_output_bytes,
        max_input_bytes,
        memory_mb,
        cpu_limit,
        pids_limit,
    )
    docker_path = shutil.which(docker_executable)
    if docker_path is None:
        raise FileNotFoundError(f"No se encontró el ejecutable Docker: {docker_executable}")

    container_name = f"loto-sandbox-{uuid.uuid4().hex}"
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="loto-sandbox-") as temp_dir:
        cidfile = pathlib.Path(temp_dir) / "container-id"
        argv = [
            docker_path,
            "run",
            "--pull=never",
            f"--name={container_name}",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            f"--memory={memory_mb}m",
            f"--cpus={cpu_limit:g}",
            f"--pids-limit={pids_limit}",
            "--ulimit=nofile=64:64",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
            f"--cidfile={cidfile}",
            "--entrypoint",
            command[0],
            image,
            *command[1:],
        ]
        process = subprocess.Popen(  # noqa: S603
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        cleanup_error: str | None = None
        try:
            if process.stdin is None or process.stdout is None or process.stderr is None:
                process.kill()
                process.wait()
                raise RuntimeError("Docker no proporcionó los canales requeridos para el sandbox.")
            stdin_pipe = process.stdin
            stdout_pipe = process.stdout
            stderr_pipe = process.stderr

            overflow = threading.Event()
            stdout_data: list[tuple[bytes, bool]] = []
            stderr_data: list[tuple[bytes, bool]] = []
            stdout_thread = threading.Thread(
                target=lambda: stdout_data.append(_read_bounded(stdout_pipe, max_output_bytes, overflow, process)),
                daemon=True,
            )
            stderr_thread = threading.Thread(
                target=lambda: stderr_data.append(_read_bounded(stderr_pipe, max_output_bytes, overflow, process)),
                daemon=True,
            )

            def write_input() -> None:
                try:
                    stdin_pipe.write(input_data)
                    stdin_pipe.flush()
                except BrokenPipeError:
                    pass
                finally:
                    stdin_pipe.close()

            input_thread = threading.Thread(target=write_input, daemon=True)
            stdout_thread.start()
            stderr_thread.start()
            input_thread.start()
            timed_out = False
            try:
                exit_code = process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                exit_code = process.wait()

            input_thread.join(timeout=5)
            stdout_thread.join(timeout=5)
            stderr_thread.join(timeout=5)
            if any(thread.is_alive() for thread in (input_thread, stdout_thread, stderr_thread)):
                process.kill()
                raise RuntimeError("No se pudieron cerrar los canales del sandbox después de terminar Docker.")
        finally:
            if cidfile.is_file():
                container_id = cidfile.read_text(encoding="ascii").strip()
                if container_id:
                    try:
                        cleanup = subprocess.run(  # noqa: S603
                            [docker_path, "rm", "--force", container_id],
                            capture_output=True,
                            text=True,
                            timeout=10,
                            check=False,
                        )
                        if cleanup.returncode != 0:
                            cleanup_error = cleanup.stderr.strip() or f"docker rm devolvió {cleanup.returncode}"
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        cleanup_error = str(exc)

    stdout, stdout_truncated = stdout_data[0] if stdout_data else (b"", False)
    stderr, stderr_truncated = stderr_data[0] if stderr_data else (b"", False)
    output_limited = overflow.is_set()
    status = "completed"
    if timed_out:
        status = "timeout"
    elif output_limited:
        status = "output-limit-exceeded"
    elif exit_code != 0:
        status = "failed"
    if cleanup_error:
        status = "cleanup-failed"

    return {
        "status": status,
        "sandbox": "docker",
        "image": image,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "output_limit_exceeded": output_limited,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "duration_seconds": round(time.monotonic() - started, 3),
        "isolation": {
            "network": "none",
            "root_filesystem_read_only": True,
            "capabilities_dropped": "ALL",
            "non_root_uid": 65534,
            "host_mounts": 0,
            "host_environment_forwarded": False,
            "tmpfs_noexec": True,
        },
        "limits": {
            "timeout_seconds": timeout_seconds,
            "memory_mb": memory_mb,
            "cpu_limit": cpu_limit,
            "pids": pids_limit,
            "max_input_bytes": max_input_bytes,
            "max_output_bytes_per_stream": max_output_bytes,
        },
        "network_used": False,
        "cleanup_error": cleanup_error,
    }
