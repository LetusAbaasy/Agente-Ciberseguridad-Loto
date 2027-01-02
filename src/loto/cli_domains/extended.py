"""Subcomandos extendidos de la CLI Loto (compliance, navigator, gate, cti-export, sla, rule-test, timeline, ui, watch, sign)."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any


def _load_json_dict(path: pathlib.Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"Se esperaba un objeto JSON en {path}")
    return data


def register_extended_subcommands(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Registra los subcomandos extendidos en el parser principal de `loto`."""
    p_comp = sub.add_parser("compliance", help="Evalúa controles GRC offline")
    c_sub = p_comp.add_subparsers(dest="compliance_action", required=True)
    c_sub.add_parser("list", help="Lista marcos GRC integrados")
    c_map = c_sub.add_parser("map", help="Cruza un assessment contra un marco GRC")
    c_map.add_argument("assessment")
    c_map.add_argument("--framework", default="nist-csf-2.0")
    c_map.add_argument("--output", default=None)

    p_nav = sub.add_parser("navigator", help="Genera capas MITRE ATT&CK Navigator v4.5")
    p_nav.add_argument("assessment")
    p_nav.add_argument("--rules-dir", default=None)
    p_nav.add_argument("--name", default="Agente Loto - ATT&CK Coverage")
    p_nav.add_argument("--domain", default="enterprise-attack")
    p_nav.add_argument("--output", required=True)

    p_gate = sub.add_parser("gate", help="Evalúa umbrales de riesgo para CI/CD")
    p_gate.add_argument("assessment")
    p_gate.add_argument("--baseline", default=None)
    p_gate.add_argument("--max-critical", type=int, default=0)
    p_gate.add_argument("--max-high", type=int, default=None)
    p_gate.add_argument("--allow-kev", action="store_true")
    p_gate.add_argument("--fail-on-ssvc", default="Act")
    p_gate.add_argument("--min-cvss", type=float, default=None)

    p_cti = sub.add_parser("cti-export", help="Exporta un assessment a STIX 2.1 o MISP JSON")
    p_cti.add_argument("assessment")
    p_cti.add_argument("--format", dest="fmt", choices=["stix", "misp"], default="stix")
    p_cti.add_argument("--output", required=True)

    p_sla = sub.add_parser("sla", help="Verifica vencimientos SLA, VEX y métricas de snapshots")
    s_sub = p_sla.add_subparsers(dest="sla_action", required=True)
    s_chk = s_sub.add_parser("check", help="Revisa SLAs y expiración de excepciones VEX")
    s_chk.add_argument("assessment")
    s_chk.add_argument("--due-soon-days", type=int, default=7)
    s_met = s_sub.add_parser("metrics", help="Calcula métricas de evolución entre dos snapshots")
    s_met.add_argument("before")
    s_met.add_argument("after")

    p_rt = sub.add_parser("rule-test", help="Ejecuta pruebas de regresión de una regla contra fixtures")
    p_rt.add_argument("rule")
    p_rt.add_argument("fixtures")

    p_tl = sub.add_parser("timeline", help="Construye una línea de tiempo DFIR unificada")
    p_tl.add_argument("sources", nargs="+")
    p_tl.add_argument("--format", dest="fmt", choices=["json", "jsonl", "csv", "html", "stix"], default="json")
    p_tl.add_argument("--output", required=True)
    p_tl.add_argument("--dedup-window", type=int, default=0)
    p_tl.add_argument("--correlate-window", type=int, default=0)

    p_ui = sub.add_parser("ui", help="Inicia el panel web local de solo lectura en 127.0.0.1")
    p_ui.add_argument("assessment")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8787)

    p_watch = sub.add_parser("watch", help="Monitorea una carpeta incoming/ para importar reportes")
    p_watch.add_argument("incoming_dir")
    p_watch.add_argument("--assessment", required=True)
    p_watch.add_argument("--interval", type=float, default=5.0)
    p_watch.add_argument("--max-cycles", type=int, default=1)

    p_sig = sub.add_parser("sign", help="Firma o verifica archivos con Ed25519 (extra [crypto])")
    sig_sub = p_sig.add_subparsers(dest="sign_action", required=True)
    sig_gen = sig_sub.add_parser("keygen", help="Genera par de claves Ed25519")
    sig_gen.add_argument("--private-key", required=True)
    sig_gen.add_argument("--public-key", required=True)
    sig_do = sig_sub.add_parser("seal", help="Firma un manifiesto o auditoría")
    sig_do.add_argument("file")
    sig_do.add_argument("--private-key", required=True)
    sig_do.add_argument("--signature", default=None)
    sig_ver = sig_sub.add_parser("verify", help="Verifica una firma Ed25519")
    sig_ver.add_argument("file")
    sig_ver.add_argument("--public-key", required=True)
    sig_ver.add_argument("--signature", required=True)

    p_approval = sub.add_parser("approval", help="Firmar o verificar aprobaciones de operación con Ed25519")
    approval_sub = p_approval.add_subparsers(dest="approval_action", required=True)
    approval_sign = approval_sub.add_parser("sign", help="Firmar un JSON de aprobación sin sobrescribir")
    approval_sign.add_argument("input")
    approval_sign.add_argument("--private-key", required=True)
    approval_sign.add_argument("--output", required=True)
    approval_verify = approval_sub.add_parser("verify", help="Verificar una aprobación contra una clave pública confiada")
    approval_verify.add_argument("input")
    approval_verify.add_argument("--public-key", required=True)

    p_sandbox = sub.add_parser("sandbox", help="Ejecutar comandos offline en un contenedor Docker aislado")
    sandbox_sub = p_sandbox.add_subparsers(dest="sandbox_action", required=True)
    sandbox_run = sandbox_sub.add_parser("run", help="Ejecutar argv en una imagen Docker ya presente localmente")
    sandbox_run.add_argument("--image", required=True)
    command_group = sandbox_run.add_mutually_exclusive_group(required=True)
    command_group.add_argument("--command", dest="sandbox_executable", help="Ejecutable dentro del contenedor")
    command_group.add_argument("--command-json", help="Array JSON de argumentos; no se usa un shell")
    sandbox_run.add_argument("--arg", action="append", default=[], help="Argumento adicional (repetible; útil en PowerShell)")
    sandbox_run.add_argument("--input", help="Archivo local opcional que se entrega por stdin")
    sandbox_run.add_argument("--timeout", type=float, default=30.0)
    sandbox_run.add_argument("--max-input-bytes", type=int, default=8_388_608)
    sandbox_run.add_argument("--max-output-bytes", type=int, default=1_048_576)
    sandbox_run.add_argument("--memory-mb", type=int, default=256)
    sandbox_run.add_argument("--cpu-limit", type=float, default=1.0)
    sandbox_run.add_argument("--pids-limit", type=int, default=64)


EXTENDED_COMMANDS = frozenset({
    "compliance",
    "navigator",
    "gate",
    "cti-export",
    "sla",
    "rule-test",
    "timeline",
    "ui",
    "watch",
    "sign",
    "approval",
    "sandbox",
})


def handle_extended_command(args: argparse.Namespace) -> int:
    """Despacha un subcomando extendido e imprime JSON estructurado."""
    cmd = str(args.command)
    if cmd == "compliance":
        from ..compliance import evaluate_compliance, list_builtin_frameworks

        if args.compliance_action == "list":
            print(json.dumps({"frameworks": list_builtin_frameworks()}, indent=2, ensure_ascii=False))
            return 0
        res = evaluate_compliance(_load_json_dict(pathlib.Path(args.assessment)), framework=args.framework)
        if args.output:
            out = pathlib.Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if cmd == "navigator":
        from ..navigator import export_navigator_layer

        rules_dir = pathlib.Path(args.rules_dir) if args.rules_dir else None
        res = export_navigator_layer(
            _load_json_dict(pathlib.Path(args.assessment)),
            pathlib.Path(args.output),
            name=args.name,
            domain=args.domain,
            rules_dir=rules_dir,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if cmd == "gate":
        from ..gate import evaluate_gate

        baseline = _load_json_dict(pathlib.Path(args.baseline)) if args.baseline else None
        ssvc_tuple = tuple(s.strip() for s in str(args.fail_on_ssvc).split(",") if s.strip())
        res = evaluate_gate(
            _load_json_dict(pathlib.Path(args.assessment)),
            baseline=baseline,
            max_critical=args.max_critical,
            max_high=args.max_high,
            fail_on_kev=not args.allow_kev,
            fail_on_ssvc=ssvc_tuple,
            min_cvss=args.min_cvss,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return int(res["exit_code"])

    if cmd == "cti-export":
        from ..cti_export import export_cti

        res = export_cti(_load_json_dict(pathlib.Path(args.assessment)), pathlib.Path(args.output), fmt=args.fmt)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if cmd == "sla":
        from ..sla_metrics import check_sla_and_vex, compute_snapshot_metrics

        if args.sla_action == "check":
            res = check_sla_and_vex(
                _load_json_dict(pathlib.Path(args.assessment)),
                due_soon_days=args.due_soon_days,
            )
        else:
            res = compute_snapshot_metrics(
                _load_json_dict(pathlib.Path(args.before)),
                _load_json_dict(pathlib.Path(args.after)),
            )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if cmd == "rule-test":
        from ..rule_runner import run_rule_regression_tests

        res = run_rule_regression_tests(pathlib.Path(args.rule), pathlib.Path(args.fixtures))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["passed"] else 1

    if cmd == "timeline":
        from ..timeline import build_timeline, correlate_events, export_timeline

        tl = build_timeline(
            [pathlib.Path(s) for s in args.sources],
            deduplication_window_seconds=args.dedup_window,
        )
        if args.correlate_window:
            tl["correlation"] = correlate_events(tl["events"], args.correlate_window)
        res = export_timeline(tl, pathlib.Path(args.output), fmt=args.fmt)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if cmd == "ui":
        from ..web_ui import serve_ui

        serve_ui(pathlib.Path(args.assessment), host=args.host, port=args.port)
        return 0

    if cmd == "watch":
        from ..watcher import watch_incoming

        res = watch_incoming(
            pathlib.Path(args.incoming_dir),
            pathlib.Path(args.assessment),
            interval_seconds=args.interval,
            max_cycles=args.max_cycles,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if cmd == "sign":
        from ..signing import generate_ed25519_keypair, sign_file_ed25519, verify_file_ed25519

        if args.sign_action == "keygen":
            res = generate_ed25519_keypair(pathlib.Path(args.private_key), pathlib.Path(args.public_key))
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.sign_action == "seal":
            sig_p = pathlib.Path(args.signature) if args.signature else None
            res = sign_file_ed25519(pathlib.Path(args.file), pathlib.Path(args.private_key), sig_path=sig_p)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        res = verify_file_ed25519(pathlib.Path(args.file), pathlib.Path(args.public_key), pathlib.Path(args.signature))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1

    if cmd == "approval":
        from ..signing import sign_approval_file, verify_approval

        input_path = pathlib.Path(args.input)
        try:
            if args.approval_action == "sign":
                result = sign_approval_file(
                    input_path,
                    pathlib.Path(args.output),
                    pathlib.Path(args.private_key),
                )
            else:
                payload = _load_json_dict(input_path)
                result = verify_approval(payload, pathlib.Path(args.public_key))
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if args.approval_action == "verify":
            return 0 if result["valid"] else 1
        return 0

    if cmd == "sandbox":
        from ..sandbox import run_in_docker

        try:
            if args.command_json:
                if args.arg:
                    raise ValueError("--arg no se combina con --command-json.")
                command = json.loads(args.command_json)
                if not isinstance(command, list) or not all(isinstance(item, str) for item in command):
                    raise ValueError("--command-json debe ser un array JSON de cadenas.")
            else:
                command = [args.sandbox_executable, *args.arg]
            input_data = b""
            if args.input:
                input_path = pathlib.Path(args.input)
                if not input_path.is_file():
                    raise FileNotFoundError(f"No existe el archivo de entrada: {input_path}")
                if input_path.stat().st_size > args.max_input_bytes:
                    raise ValueError("El archivo de entrada supera --max-input-bytes.")
                input_data = input_path.read_bytes()
            result = run_in_docker(
                args.image,
                command,
                input_data=input_data,
                timeout_seconds=args.timeout,
                max_input_bytes=args.max_input_bytes,
                max_output_bytes=args.max_output_bytes,
                memory_mb=args.memory_mb,
                cpu_limit=args.cpu_limit,
                pids_limit=args.pids_limit,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["status"] == "completed" else 1

    return 1
