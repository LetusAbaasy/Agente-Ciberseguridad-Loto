"""Prepare and run an explicitly approved structured WSL command."""

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).absolute().parent
SPEC = importlib.util.spec_from_file_location("offline_intelligence", HERE / "loto_offline_intelligence.py")
OFFLINE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OFFLINE)
FIELDS = {"classification", "distribution", "program", "arguments", "target", "action", "origin",
          "limits", "stop_conditions", "approval_reference", "valid_from", "valid_until",
          "approver", "approved_at", "revoked", "timeout_seconds", "max_output_bytes", "output_directory",
          "stdout_format", "tool_provider", "tool_version", "version_evidence", "authorization_sha256"}


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("El JSON contiene claves duplicadas.")
        result[key] = value
    return result


def read_document(path):
    path = OFFLINE.safe_path(path)
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("El documento excede 64 KiB.")
    value = json.loads(raw, object_pairs_hook=no_duplicates)
    if not isinstance(value, dict):
        raise ValueError("El documento debe ser un objeto JSON.")
    return path, raw, value


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("La fecha requiere zona horaria.")
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("La fecha requiere zona horaria.")
    return parsed.astimezone(datetime.timezone.utc)


def validate_request(request, now, require_approval=True):
    if set(request) != FIELDS:
        raise ValueError("La solicitud contiene campos ausentes o no reconocidos.")
    if request["classification"] not in ("Pública", "Interna", "Confidencial", "Restringida"):
        raise ValueError("Clasificación inválida.")
    for field in ("target", "action", "origin", "limits", "stop_conditions", "approval_reference", "approver",
                  "tool_provider", "tool_version", "version_evidence"):
        value = request[field]
        approval_draft = not require_approval and field in ("approval_reference", "approver")
        if not isinstance(value, str) or (not value.strip() and not approval_draft) or len(value) > 2048 or any(ord(char) < 32 for char in value):
            raise ValueError("Campo descriptivo inválido: " + field)
    if not isinstance(request["distribution"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request["distribution"]):
        raise ValueError("Distribución WSL inválida.")
    program = request["program"]
    if not isinstance(program, str) or not program.startswith("/") or "\x00" in program or "\n" in program or "\r" in program:
        raise ValueError("El programa debe ser una ruta absoluta en la distribución.")
    arguments = request["arguments"]
    if (not isinstance(arguments, list) or len(arguments) > 128
            or any(not isinstance(value, str) or len(value) > 4096 or "\x00" in value or "\r" in value or "\n" in value for value in arguments)):
        raise ValueError("Los argumentos deben ser una lista acotada de cadenas sin saltos de línea.")
    if type(request["timeout_seconds"]) is not int or not 1 <= request["timeout_seconds"] <= 3600:
        raise ValueError("El tiempo máximo debe estar entre 1 y 3600 segundos.")
    if type(request["max_output_bytes"]) is not int or not 1 <= request["max_output_bytes"] <= 16 * 1024 * 1024:
        raise ValueError("El límite combinado de salida debe estar entre 1 y 16777216 bytes.")
    if request["stdout_format"] not in ("xml", "json", "binary"):
        raise ValueError("El formato esperado de salida debe ser xml, json o binary.")
    start, end = timestamp(request["valid_from"]), timestamp(request["valid_until"])
    if end <= start or not start <= now < end:
        raise ValueError("La ventana específica no está vigente.")
    if request["revoked"] is not False:
        raise ValueError("La aprobación declarada está revocada o tiene fecha futura.")
    if not isinstance(request["approved_at"], str):
        raise ValueError("La fecha de aprobación debe ser texto.")
    if request["approved_at"] or require_approval:
        if timestamp(request["approved_at"]) > now:
            raise ValueError("La aprobación declarada tiene fecha futura.")
    if not isinstance(request["output_directory"], str) or not pathlib.Path(request["output_directory"]).is_absolute():
        raise ValueError("La carpeta de salida debe ser una ruta absoluta.")
    if not isinstance(request["authorization_sha256"], str) or (require_approval and
            not re.fullmatch(r"[a-f0-9]{64}", request["authorization_sha256"])):
        raise ValueError("La solicitud requiere el SHA-256 del registro común.")
    output = OFFLINE.safe_path(request["output_directory"], must_exist=False)
    if output.exists() or not output.parent.is_dir():
        raise ValueError("La carpeta de salida debe ser nueva y su carpeta padre debe existir.")
    package = HERE.parent
    if output.is_relative_to(package) and not output.is_relative_to(package / ".loto-local"):
        raise ValueError("La salida debe estar fuera del paquete o dentro de .loto-local.")
    return output, end


def validate_common_record(record_path):
    command = [str(pathlib.Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"),
               "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(HERE / "Test-ExecutionAuthorization.ps1"),
               "-Path", str(record_path), "-Channel", "wsl"]
    result = subprocess.run(command, capture_output=True, check=False)
    if result.returncode != 0:
        raise ValueError("El registro común WSL no es válido o no pudo verificarse.")
    try:
        text = result.stdout.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = result.stdout.decode("mbcs")
    output = json.loads(text)
    if output.get("status") != "record_valid":
        raise ValueError("El registro común WSL no fue validado.")


def run_process(command, directory, timeout, max_output, end, stdout_name="stdout.bin", launch=subprocess.Popen):
    start = time.monotonic()
    reason = None
    stdout_path, stderr_path = directory / stdout_name, directory / "stderr.bin"
    with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
        process = launch(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
        lock = threading.Lock()
        limit_hit, capture_failed, stop_capture = threading.Event(), threading.Event(), threading.Event()
        total = [0]

        def capture(pipe, output):
            try:
                while not stop_capture.is_set():
                    block = pipe.read1(65536)
                    if not block:
                        return
                    with lock:
                        if stop_capture.is_set():
                            return
                        permitted = min(len(block), max_output - total[0])
                        output.write(block[:permitted])
                        output.flush()
                        total[0] += permitted
                        if permitted != len(block):
                            limit_hit.set()
                            return
            except (OSError, ValueError):
                capture_failed.set()

        readers = [threading.Thread(target=capture, args=(process.stdout, stdout), daemon=True),
                   threading.Thread(target=capture, args=(process.stderr, stderr), daemon=True)]
        for reader in readers:
            reader.start()
        while process.poll() is None:
            if datetime.datetime.now(datetime.timezone.utc) >= end:
                reason = "authorization_expired"
            elif time.monotonic() - start >= timeout:
                reason = "timeout"
            elif limit_hit.is_set():
                reason = "output_limit"
            elif capture_failed.is_set():
                reason = "capture_failed"
            if reason:
                process.kill()
                break
            time.sleep(0.05)
        code = process.wait()
        for reader in readers:
            reader.join(1)
        if limit_hit.is_set():
            reason = reason or "output_limit"
        if capture_failed.is_set():
            reason = reason or "capture_failed"
        if any(reader.is_alive() for reader in readers):
            stop_capture.set()
            with lock:
                reason = reason or "capture_incomplete"
        for reader, pipe in zip(readers, (process.stdout, process.stderr)):
            if not reader.is_alive():
                pipe.close()
    return code, reason


def digest_file(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            block = stream.read(65536)
            if not block:
                break
            sha.update(block)
    return {"size_bytes": path.stat().st_size, "sha256": sha.hexdigest()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "execute"))
    parser.add_argument("--request", required=True)
    parser.add_argument("--record", required=True)
    parser.add_argument("--approved-sha256")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        raise ValueError("El adaptador WSL requiere Windows.")
    request_path, raw, request = read_document(args.request)
    record_path, record_raw, record = read_document(args.record)
    now = datetime.datetime.now(datetime.timezone.utc)
    output, request_end = validate_request(request, now, require_approval=args.mode == "execute")
    validate_common_record(record_path)
    record_end = timestamp(record["valid_until"])
    end = min(record_end, request_end)
    request_hash = hashlib.sha256(raw).hexdigest()
    record_hash = hashlib.sha256(record_raw).hexdigest()
    if args.mode == "prepare":
        print(json.dumps({"status": "requires_approval", "request_sha256": request_hash, "request": request,
                          "record_sha256": record_hash,
                          "limitations": ["El registro y la referencia declarados no autentican al aprobador ni prueban alcance.",
                                          "El puente no es sandbox y no controla acciones del programa."]}, ensure_ascii=False))
        return
    if args.approved_sha256 != request_hash:
        raise ValueError("Se requiere aprobación específica para el SHA-256 exacto de la solicitud.")
    if request["authorization_sha256"] != record_hash:
        raise ValueError("El registro común no coincide con el hash incluido en la solicitud aprobada.")
    if read_document(request_path)[1] != raw or read_document(record_path)[1] != record_raw:
        raise ValueError("La solicitud o el registro cambiaron durante la validación.")
    if datetime.datetime.now(datetime.timezone.utc) >= end:
        raise ValueError("La autorización venció antes de ejecutar.")
    if datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=request["timeout_seconds"]) > end:
        raise ValueError("El tiempo máximo excede la ventana declarada.")
    output.mkdir()
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    command = [str(pathlib.Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"), "-d",
               request["distribution"], "--exec", request["program"], *request["arguments"]]
    stdout_name = "stdout." + {"xml": "xml", "json": "json", "binary": "bin"}[request["stdout_format"]]
    code, reason = run_process(command, output, request["timeout_seconds"], request["max_output_bytes"], end, stdout_name)
    report = {"status": "completed" if code == 0 and not reason else "failed",
              "started_at": started, "finished_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "request_sha256": request_hash, "authorization_sha256": record_hash,
              "classification": request["classification"], "declared_target": request["target"],
              "declared_action": request["action"], "declared_origin": request["origin"],
              "declared_limits": request["limits"], "declared_stop_conditions": request["stop_conditions"],
              "declared_approver": request["approver"], "declared_approval_reference": request["approval_reference"],
              "declared_approved_at": request["approved_at"],
              "distribution": request["distribution"], "program": request["program"],
              "declared_tool_provider": request["tool_provider"], "declared_tool_version": request["tool_version"],
              "declared_version_evidence": request["version_evidence"],
              "exit_code": code, "stop_reason": reason, "stdout_name": stdout_name,
              "expected_stdout_format": request["stdout_format"], "stdout": digest_file(output / stdout_name),
              "stderr": digest_file(output / "stderr.bin"),
              "limitations": ["La autorización es declarada y no autentica identidad ni alcance.",
                              "El programa no está aislado; finalizar wsl.exe no garantiza detener procesos en WSL.",
                              "El formato de salida declarado no se valida; la salida puede estar truncada.",
                              "El proceso puede ejecutar otras operaciones fuera de la captura."]}
    with (output / "execution.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps({"status": report["status"], "report": str(output / "execution.json"),
                      "exit_code": code, "stop_reason": reason}, ensure_ascii=False))
    if report["status"] != "completed":
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
