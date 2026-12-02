"""Prepare a bounded Nmap TCP-connect request for the WSL bridge without executing it."""

import argparse
import datetime
import importlib.util
import ipaddress
import json
import pathlib
import sys

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).absolute().parent
SPEC = importlib.util.spec_from_file_location("wsl_bridge", HERE / "loto_wsl_bridge.py")
BRIDGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BRIDGE)


def build_request(draft, ports, rate, retries, host_timeout, now):
    BRIDGE.validate_request(draft, now, require_approval=False)
    if any(draft[field] for field in ("approver", "approved_at", "approval_reference", "authorization_sha256")):
        raise ValueError("El adaptador requiere un borrador sin aprobación previa.")
    if draft["arguments"]:
        raise ValueError("El borrador no debe contener argumentos previos.")
    if draft["program"].rsplit("/", 1)[-1] != "nmap":
        raise ValueError("La ruta declarada debe identificar un ejecutable llamado nmap.")
    if not isinstance(draft["target"], str) or "%" in draft["target"]:
        raise ValueError("Se requiere una sola dirección IP sin zona.")
    address = ipaddress.ip_address(draft["target"])
    if not ports or len(ports) > 1024 or len(set(ports)) != len(ports) or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise ValueError("Se requieren entre 1 y 1024 puertos TCP distintos.")
    if type(rate) is not int or not 1 <= rate <= 10000 or type(retries) is not int or not 0 <= retries <= 10:
        raise ValueError("La tasa o el número de reintentos está fuera de los límites del adaptador.")
    if type(host_timeout) is not int or host_timeout < 1 or host_timeout >= draft["timeout_seconds"]:
        raise ValueError("El límite por host debe ser positivo y menor que el tiempo del puente.")
    if host_timeout * rate < len(ports):
        raise ValueError("La ventana por host es menor que la duración teórica mínima de los puertos a la tasa indicada.")
    result = dict(draft)
    result["target"] = str(address)
    result["action"] = "Escaneo TCP connect de puertos explícitos con Nmap, sin DNS ni detección de versiones o NSE."
    result["limits"] += f" Nmap: {len(ports)} puertos, tasa máxima {rate}, reintentos {retries}, host-timeout {host_timeout}s."
    result["stdout_format"] = "xml"
    result["arguments"] = (["-6"] if address.version == 6 else []) + [
        "-sT", "-Pn", "-n", "-p", ",".join(str(port) for port in ports),
        "--max-rate", str(rate), "--max-retries", str(retries), "--max-parallelism", "1",
        "--host-timeout", str(host_timeout) + "s", "--no-stylesheet", "-oX", "-", str(address),
    ]
    BRIDGE.validate_request(result, now, require_approval=False)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--draft", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--ports", type=int, nargs="+", required=True)
    parser.add_argument("--max-rate", type=int, required=True)
    parser.add_argument("--max-retries", type=int, required=True)
    parser.add_argument("--host-timeout", type=int, required=True)
    args = parser.parse_args(argv)
    _, _, draft = BRIDGE.read_document(args.draft)
    request = build_request(draft, args.ports, args.max_rate, args.max_retries, args.host_timeout,
                            datetime.datetime.now(datetime.timezone.utc))
    if not pathlib.Path(args.output).is_absolute():
        raise ValueError("El archivo de salida debe ser una ruta absoluta.")
    output = BRIDGE.OFFLINE.safe_path(args.output, must_exist=False)
    if not output.parent.is_dir():
        raise ValueError("La carpeta padre de salida debe existir.")
    if output.is_relative_to(HERE.parent) and not output.is_relative_to(HERE.parent / ".loto-local"):
        raise ValueError("La salida debe estar fuera del paquete o dentro de .loto-local.")
    with output.open("x", encoding="utf-8") as stream:
        json.dump(request, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps({"status": "prepared_not_executed", "request": str(output),
                      "limitation": "No verifica la versión ni autoriza ni ejecuta un escaneo."}, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
