"""CLI offline del MVP de Loto."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sys
from datetime import datetime, timezone

from . import __version__
from .application import AssessmentService
from .assessment import load_assessment, schema_errors
from .cases import create_manifest, init_case, inspect_case, verify_case
from .editors import TARGETS
from .editors import sync as sync_editor
from .exports import (
    dashboard_dual,
    export_docx,
    export_markdown,
    export_pdf,
    validate_docx,
)
from .graph import write_graph
from .integrations import CONNECTORS, connector, request
from .migration import MigrationError
from .observability import append_event
from .parser_plugins import registry as parser_registry
from .parsers import SUPPORTED_FORMATS
from .profiles import PROFILES, policy
from .provenance import record
from .reports import html_report, markdown
from .rules import FORMATS as RULE_FORMATS
from .rules import validate as validate_rule
from .rules import write_candidate
from .security import generate_sbom, release_check


def language(value: str | None) -> str:
    if value in {"es", "en"}:
        return value
    return "en" if (os.environ.get("LANG", "").lower().startswith("en") or os.environ.get("LC_ALL", "").lower().startswith("en")) else "es"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="loto", description="Assessment local, offline y trazable")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--lang", choices=("es", "en"), default=None)
    parser.add_argument("--log-json", help="Anexar eventos estructurados y redactados a un archivo JSONL local")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", help="Mostrar capacidades locales sin ejecutar herramientas")
    init = sub.add_parser("init", help="Crear una plantilla de assessment local")
    init.add_argument("--output", default="assessment.json")
    init.add_argument("--profile", choices=("lab", "fast-triage", "production"), default="fast-triage")
    migrate = sub.add_parser("migrate", help="Migrar un assessment soportado a schema 1.1 sin sobrescribir")
    migrate.add_argument("input")
    migrate.add_argument("--output", required=True)
    migrate.add_argument("--report", help="Informe JSON de campos preservados, transformados y omitidos")
    migrate.add_argument("--profile", choices=("lab", "fast-triage", "production"), default="fast-triage")
    quick = sub.add_parser("quick", help="Importar una entrada local y generar HTML offline")
    quick.add_argument("input")
    quick.add_argument("--output", default="loto-resultados")
    quick.add_argument("--format", choices=sorted(SUPPORTED_FORMATS), default="auto")
    quick.add_argument("--max-records", type=int, default=50000)
    quick.add_argument("--profile", choices=sorted(PROFILES), default="fast-triage")
    imp = sub.add_parser("import", help="Importar un archivo local a assessment JSON")
    imp.add_argument("input")
    imp.add_argument("--output", required=True)
    imp.add_argument("--format", choices=sorted(SUPPORTED_FORMATS), default="auto")
    imp.add_argument("--max-records", type=int, default=50000)
    imp.add_argument("--profile", choices=sorted(PROFILES), default="fast-triage")
    profile = sub.add_parser("profile", help="Mostrar la política visible de un perfil")
    profile.add_argument("name", nargs="?", choices=sorted(PROFILES), default="fast-triage")
    graph = sub.add_parser("graph", help="Generar Attack Path Graph offline")
    graph.add_argument("input")
    graph.add_argument("--output", required=True)
    rules = sub.add_parser("rule", help="Generar o validar una regla defensiva offline")
    rules.add_argument("action", choices=("generate", "validate"))
    rules.add_argument("format", choices=sorted(RULE_FORMATS))
    rules.add_argument("input", nargs="?")
    rules.add_argument("--output")
    rules.add_argument("--title", default="Loto defensive candidate")
    rules.add_argument("--technique", default="unmapped-technique")
    rules.add_argument("--severity", choices=("low", "medium", "high", "critical"), default="medium")
    mcp = sub.add_parser("mcp", help="Mostrar plantillas MCP sin ejecutar conexiones")
    mcp.add_argument("action", choices=("list", "show", "request"))
    mcp.add_argument("name", nargs="?", choices=sorted(CONNECTORS))
    mcp.add_argument("--indicator")
    mcp.add_argument("--classification", choices=("Pública", "Interna", "Confidencial", "Restringida"), default="Pública")
    mcp.add_argument("--destination")
    mcp.add_argument("--approved", action="store_true")
    mcp.add_argument("--secure-channel", action="store_true")
    mcp.add_argument("--retention", default="not-defined")
    mcp.add_argument("--audit-output")
    export = sub.add_parser("export", help="Exportar assessment offline")
    export.add_argument("input")
    export.add_argument("--format", choices=("dashboard", "markdown", "pdf", "docx"), required=True)
    export.add_argument("--output", required=True)
    export.add_argument("--graph")
    editors = sub.add_parser("editors", help="Sincronizar reglas gestionadas de editores")
    editors.add_argument("action", choices=("sync", "check"))
    editors.add_argument("--root", default=".")
    editors.add_argument("--editor", choices=sorted(TARGETS), action="append")
    sbom = sub.add_parser("sbom", help="Generar SBOM local de archivos")
    sbom.add_argument("--root", default=".")
    sbom.add_argument("--output", required=True)
    release = sub.add_parser("release-check", help="Ejecutar comprobaciones locales antes de publicar")
    release.add_argument("--root", default=".")
    release.add_argument("--output")
    val = sub.add_parser("validate", help="Validar un assessment JSON")
    val.add_argument("input")
    report = sub.add_parser("report", help="Generar reporte Markdown")
    report.add_argument("input")
    report.add_argument("--output", required=True)
    seal = sub.add_parser("seal", help="Crear un manifiesto local de integridad; no cifra")
    seal.add_argument("case_directory")
    verify = sub.add_parser("verify", help="Verificar el manifiesto local de integridad")
    verify.add_argument("case_directory")
    case = sub.add_parser("case", help="Gestionar un caso local reproducible")
    case.add_argument("action", choices=("init", "inspect", "manifest", "verify"))
    case.add_argument("case_directory")
    case.add_argument("--case-id", default=None)
    case.add_argument("--classification", choices=("Pública", "Interna", "Confidencial", "Restringida"), default="Confidencial")
    case.add_argument("--profile", choices=sorted(PROFILES), default="fast-triage")
    case.add_argument("--owner")
    case.add_argument("--retention", default="not-defined")
    parsers = sub.add_parser("parsers", help="Mostrar el registro de parsers locales")
    parsers.add_argument("action", choices=("list",))
    library = sub.add_parser("library", help="Consultar el estado local de catálogos")
    library.add_argument("action", choices=("status", "update"))
    privacy = sub.add_parser("privacy", help="Mostrar controles y límites de privacidad")
    privacy.add_argument("action", choices=("explain",))
    provenance = sub.add_parser("provenance", help="Registrar procedencia y hash de un archivo local")
    provenance.add_argument("input")
    provenance.add_argument("--origin")
    provenance.add_argument("--license", dest="license_name")
    provenance.add_argument("--version")
    provenance.add_argument("--output")
    return parser


def _sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest(case: pathlib.Path) -> dict:
    files = []
    for path in sorted(case.rglob("*")):
        if path.is_file() and path.name != "manifest.json":
            files.append({"path": path.relative_to(case).as_posix(), "sha256": _sha256(path), "bytes": path.stat().st_size})
    return {"schema_version": "1.0", "created_at": datetime.now(timezone.utc).isoformat(), "execution_allowed": False, "files": files}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    lang = language(args.lang)
    service = AssessmentService()
    if args.log_json:
        append_event(pathlib.Path(args.log_json), "command.start", command=args.command, profile=getattr(args, "profile", None), network_used=False)
    if args.command == "doctor":
        print(json.dumps({"schema_version": "1.0", "status": "ready", "version": __version__, "execution_allowed": False, "network_used": False, "python": sys.version.split()[0], "notes": ["No se ejecutaron herramientas, escaneos ni consultas externas."]}, ensure_ascii=False, indent=2))
        return 0
    if args.command == "init":
        target = pathlib.Path(args.output)
        if target.exists():
            print("Error: el archivo de salida ya existe.", file=sys.stderr)
            return 2
        template = {"schema_version": "1.1", "assessment_id": "LOTO-NEW", "title": "Nuevo assessment Loto", "classification": "Confidencial", "created_at": datetime.now(timezone.utc).isoformat(), "objective": "Registrar resultados para revisión humana.", "scope": {"assets": [], "environment": "advisory", "authorization_required": True}, "asset_context": [], "sources": [], "findings": [], "detections": [], "control_validations": [], "limitations": ["Plantilla inicial sin evidencia."], "residual_risk": "No determinado.", "profile": args.profile, "policy": {"external_queries": "allowed-within-authorized-lab" if args.profile == "lab" else "approval-required", "active_scans": "allowed-within-authorized-lab" if args.profile == "lab" else ("approval-required" if args.profile == "production" else "blocked"), "mutations": "allowed-within-authorized-lab" if args.profile == "lab" else ("approval-required" if args.profile == "production" else "blocked"), "deletions": "allowed-within-authorized-lab" if args.profile == "lab" else ("approval-required" if args.profile == "production" else "blocked")}, "human_review": {"required": True, "pending_decisions": ["Completar alcance y evidencia para revisión humana."]}}
        target.write_text(json.dumps(template, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Plantilla creada: {target}")
        return 0
    if args.command == "migrate":
        try:
            output = pathlib.Path(args.output)
            report = pathlib.Path(args.report) if args.report else output.with_suffix(output.suffix + ".migration.json")
            result = service.migrate(pathlib.Path(args.input), output, report, args.profile)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (MigrationError, OSError) as exc:
            issue = exc.issue if isinstance(exc, MigrationError) else {"code": "io_error", "path": "$", "message": str(exc)}
            print(json.dumps({"status": "failed", "errors": [issue]}, ensure_ascii=False), file=sys.stderr)
            return 1
    if args.command == "profile":
        print(json.dumps(policy(args.name), ensure_ascii=False, indent=2))
        return 0
    if args.command == "graph":
        try:
            result = write_graph(load_assessment(pathlib.Path(args.input)), pathlib.Path(args.output))
            print(json.dumps(result, ensure_ascii=False))
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "sbom":
        try:
            output = pathlib.Path(args.output)
            if output.exists():
                print("Error: el archivo de salida ya existe; no se sobrescribirá.", file=sys.stderr)
                return 2
            result = generate_sbom(pathlib.Path(args.root))
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"status": "generated", "output": output.as_posix(), "components": len(result["components"]), "network_used": False}, ensure_ascii=False))
            return 0
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "release-check":
        try:
            result = release_check(pathlib.Path(args.root).resolve())
            if args.output:
                output = pathlib.Path(args.output)
                if output.exists():
                    print("Error: el archivo de salida ya existe; no se sobrescribirá.", file=sys.stderr)
                    return 2
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["status"] == "passed" else 1
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "editors":
        try:
            names = args.editor or list(TARGETS)
            check = args.action == "check"
            results = [sync_editor(pathlib.Path(args.root), name, check) for name in names]
            print(json.dumps({"status": "checked" if check else "synchronized", "results": results, "manual_content_preserved": True}, ensure_ascii=False, indent=2))
            return 1 if check and any(item["changed"] for item in results) else 0
        except (OSError, ValueError, UnicodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "export":
        try:
            doc = load_assessment(pathlib.Path(args.input))
            output = pathlib.Path(args.output)
            if output.exists():
                print("Error: el archivo de salida ya existe; no se sobrescribirá.", file=sys.stderr)
                return 2
            output.parent.mkdir(parents=True, exist_ok=True)
            graph_text = pathlib.Path(args.graph).read_text(encoding="utf-8") if args.graph else ""
            if args.format == "dashboard":
                dashboard_dual(doc, output, lang)
            elif args.format == "markdown":
                export_markdown(doc, output, lang)
            elif args.format == "pdf":
                export_pdf(doc, output, graph_text, lang)
            else:
                export_docx(doc, output, lang)
                validate_docx(output)
            print(json.dumps({"status": "exported", "format": args.format, "output": output.as_posix(), "offline": True, "graph_included": bool(graph_text), "docx_validated": args.format == "docx"}, ensure_ascii=False))
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "mcp":
        try:
            if args.action == "list":
                print(json.dumps({"connectors": [connector(name) for name in sorted(CONNECTORS)], "network_used": False}, ensure_ascii=False, indent=2))
                return 0
            if not args.name:
                print("Error: se requiere el nombre del conector.", file=sys.stderr)
                return 2
            if args.action == "show":
                print(json.dumps(connector(args.name), ensure_ascii=False, indent=2))
                return 0
            if not args.indicator:
                print("Error: --indicator es obligatorio para solicitar una consulta. No se ejecutó ninguna consulta.", file=sys.stderr)
                return 2
            destination = args.destination or CONNECTORS[args.name]["destination"]
            result = request(args.name, args.indicator, args.classification, destination, args.approved, args.retention, args.secure_channel, args.audit_output)
            if args.audit_output:
                audit = pathlib.Path(args.audit_output)
                audit.parent.mkdir(parents=True, exist_ok=True)
                with audit.open("a", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps(result, ensure_ascii=False) + "\n")
                result["audit_output"] = audit.as_posix()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "rule":
        try:
            if args.action == "generate":
                if not args.output:
                    print("Error: --output es obligatorio para generar una regla.", file=sys.stderr)
                    return 2
                result = write_candidate(args.format, args.title, pathlib.Path(args.output), args.technique, args.severity)
            else:
                if not args.input:
                    print("Error: se requiere el archivo de regla.", file=sys.stderr)
                    return 2
                text = pathlib.Path(args.input).read_text(encoding="utf-8")
                result = validate_rule(args.format, text)
                result["path"] = pathlib.Path(args.input).as_posix()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["status"] != "failed" else 1
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "privacy":
        print(json.dumps({"classification_required": True, "minimize_before_external_query": True, "destination_must_be_visible": True, "approval_required_for_external_query": True, "host_hook_scope": ["web_fetch when the host executes it"], "not_intercepted": ["shell", "processes", "other MCP", "other tools"], "public_provenance_from_url_syntax": False}, ensure_ascii=False, indent=2))
        return 0
    if args.command == "provenance":
        try:
            result = record(pathlib.Path(args.input), args.license_name, args.version, args.origin)
            if args.output:
                output = pathlib.Path(args.output)
                if output.exists():
                    print("Error: el archivo de salida ya existe; no se sobrescribirá.", file=sys.stderr)
                    return 2
                output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "parsers":
        print(json.dumps({"status": "ready", "network_used": False, "plugins": parser_registry()}, ensure_ascii=False, indent=2))
        return 0
    if args.command == "case":
        try:
            case_path = pathlib.Path(args.case_directory)
            if args.action == "init":
                result = init_case(case_path, args.case_id or case_path.name, args.classification, args.profile, args.owner, args.retention)
            elif args.action == "inspect":
                result = inspect_case(case_path)
            elif args.action == "manifest":
                result = create_manifest(case_path)
            else:
                result = verify_case(case_path)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result.get("status") not in {"failed", "mismatch"} else 1
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "library":
        if args.action == "update":
            print("La actualización requiere una fuente, destino y aprobación explícitos; no se ejecutó ninguna consulta.", file=sys.stderr)
            return 2
        root = pathlib.Path(".loto-local") / "inventory" / "library"
        catalogs = sorted(str(path) for path in root.glob("**/*") if path.is_file()) if root.is_dir() else []
        print(json.dumps({"status": "offline", "path": str(root), "catalogs": catalogs, "network_used": False}, ensure_ascii=False, indent=2))
        return 0
    if args.command in {"seal", "verify"}:
        case = pathlib.Path(args.case_directory)
        if not case.is_dir():
            print("Error: el directorio del caso no existe.", file=sys.stderr)
            return 1
        manifest_path = case / "manifest.json"
        if args.command == "seal":
            if manifest_path.exists():
                print("Error: manifest.json ya existe; no se sobrescribirá.", file=sys.stderr)
                return 2
            manifest_path.write_text(json.dumps(_manifest(case), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"status": "sealed", "encrypted": False, "manifest": str(manifest_path)}, ensure_ascii=False))
            return 0
        if not manifest_path.is_file():
            print("Error: falta manifest.json.", file=sys.stderr)
            return 1
        expected = json.loads(manifest_path.read_text(encoding="utf-8"))
        actual = _manifest(case)
        mismatches = [(entry["path"], entry["sha256"]) for entry in expected.get("files", []) if next((item["sha256"] for item in actual["files"] if item["path"] == entry["path"]), None) != entry["sha256"]]
        expected_paths = {entry["path"] for entry in expected.get("files", [])}
        actual_paths = {entry["path"] for entry in actual["files"]}
        mismatches.extend((path, "missing-or-new") for path in sorted(expected_paths ^ actual_paths))
        print(json.dumps({"status": "verified" if not mismatches else "mismatch", "mismatches": mismatches, "execution_allowed": False}, ensure_ascii=False))
        return 0 if not mismatches else 1
    try:
        if args.command == "validate":
            validation_result = service.validate_path(pathlib.Path(args.input))
            print(json.dumps(validation_result.as_dict(), ensure_ascii=False))
            return 0 if validation_result.status == "valid" else 1
        if args.command == "report":
            doc = load_assessment(pathlib.Path(args.input))
            pathlib.Path(args.output).write_text(markdown(doc, lang), encoding="utf-8")
            return 0
        if args.command == "import":
            source = pathlib.Path(args.input)
            kind, doc, digest = service.import_path(source, args.format, args.max_records, args.profile)
            errors = schema_errors(doc)
            if errors:
                raise ValueError("Assessment incompatible con schema 1.1: " + ", ".join(errors[:20]))
            pathlib.Path(args.output).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"status": "imported", "format": kind, "findings": len(doc["findings"]), "sha256": digest}, ensure_ascii=False))
            return 0
        if args.command == "quick":
            source = pathlib.Path(args.input)
            kind, doc, digest = service.import_path(source, args.format, args.max_records, args.profile)
            errors = schema_errors(doc)
            if errors:
                raise ValueError("Assessment incompatible con schema 1.1: " + ", ".join(errors[:20]))
            output = pathlib.Path(args.output)
            output.mkdir(parents=True, exist_ok=True)
            (output / "assessment.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            (output / "report.md").write_text(markdown(doc, lang), encoding="utf-8")
            html_report(doc, output / "dashboard.html", lang)
            print(json.dumps({"status": "generated", "output": str(output), "format": kind, "findings": len(doc["findings"]), "network_used": False}, ensure_ascii=False))
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    main()
