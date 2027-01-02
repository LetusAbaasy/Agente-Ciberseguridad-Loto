"""CLI offline del MVP de Loto."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sys
from datetime import datetime, timezone
from typing import Any

from .. import __version__
from ..application import AssessmentService
from ..assessment import load_assessment, schema_errors
from ..audience import (
    AUDIENCES,
    filter_findings_for_audience,
    render_audience_markdown_header,
)
from ..bloodhound_ingest import ingest_bloodhound_into_assessment
from ..cases import create_manifest, init_case, inspect_case, verify_case
from ..crypto_store import DEFAULT_ENV_VAR, EncryptionError, resolve_passphrase
from ..diff import write_diff_html
from ..doctor import run_doctor, verify_bundle
from ..editors import TARGETS
from ..editors import sync as sync_editor
from ..exports import (
    dashboard_dual,
    export_docx,
    export_markdown,
    export_pdf,
    serve_dashboard,
    validate_docx,
)
from ..graph import write_graph
from ..handoff import inspect_handoff, purge_handoff, read_handoff, write_handoff
from ..installer import install_workspace
from ..integrations import (
    CONNECTORS,
    DEFAULT_CACHE_PATH,
    DEFAULT_CACHE_TTL_SECONDS,
    IndicatorCache,
    TransportPolicy,
    connector,
    execute_request,
    request,
)
from ..intel import (
    DEFAULT_DB_PATH,
    IntelStore,
    decrypt_database_file,
    discover_catalog_files,
    encrypt_database_file,
    enrich_assessment,
    has_fts5,
    ingest_epss,
    ingest_inventory,
    ingest_kev,
    ingest_nvd,
    ingest_osv,
    ingest_stix,
    lookup_indicator,
    refresh_catalogs,
    search_inventory,
    store_status,
)
from ..mcp_server import serve_stdio
from ..migration import MigrationError
from ..modern_parsers import (
    deduplicate_findings,
    detect_and_parse_modern,
    parse_grype_json,
    parse_prowler_json,
    parse_semgrep_json,
)
from ..observability import append_event
from ..parser_plugins import registry as parser_registry
from ..parsers import SUPPORTED_FORMATS
from ..privacy import evaluate_pre_tool_use, session_start_warning
from ..profiles import PROFILES, policy
from ..provenance import record
from ..reports import html_report, markdown
from ..rules import FORMATS as RULE_FORMATS
from ..rules import validate as validate_rule
from ..rules import write_candidate, write_candidate_from_finding
from ..security import generate_sbom, release_check
from ..ssvc import apply_ssvc_policy, load_policy
from ..ticket_exporters import export_github_issues, export_jira_csv, export_servicenow
from ..vex import (
    active_findings,
    apply_vex_statements,
    load_vex_file,
    suppressed_findings,
    write_vex,
)
from ..workspace import resolve_workspace, validate_workspace


def language(value: str | None) -> str:
    if value in {"es", "en"}:
        return value
    return "en" if (os.environ.get("LANG", "").lower().startswith("en") or os.environ.get("LC_ALL", "").lower().startswith("en")) else "es"


def _classify_artifact(relative: str) -> tuple[str, str, str]:
    """Infer artifact category, readable label, and short description from a relative path."""
    lower = relative.lower()
    name = pathlib.PurePosixPath(relative).name
    stem = pathlib.PurePosixPath(relative).stem
    ext = pathlib.PurePosixPath(relative).suffix.lower()

    if ext == ".zip" and ("bundle" in lower or "case" in lower or "caso" in lower):
        return "report", f"Case Bundle · {name}", "Paquete único comprimido con los artefactos del caso."
    if any(k in lower for k in ("attack-graph", "attack_graph", "graph", "grafo")) and ext in {".html", ".svg", ".mmd", ".json"}:
        return "graph", f"Attack Graph · {name}", "Mapa interactivo de rutas de ataque y puntos críticos."
    if "pareto" in lower:
        return "chart", stem.replace("-", " ").replace("_", " ").title(), "Distribución acumulada (Pareto) de debilidades CWE."
    if any(k in lower for k in ("heatmap", "scatter", "funnel", "donut", "chart", "grafico", "graficos")) or ext == ".svg":
        return "chart", stem.replace("-", " ").replace("_", " ").title(), "Visualización gráfica offline generada desde el assessment."
    if ext == ".sarif" or lower.endswith(".sarif.json"):
        return "data", name, "Salida SARIF 2.1.0 compatible con GitHub Code Scanning."
    if "brief" in lower or "resumen" in lower:
        return "report", name, "Resumen ejecutivo corto listo para correo o chat."
    if ext in {".pdf", ".docx", ".md", ".txt"} or any(k in lower for k in ("report", "informe", "summary")):
        return "report", name, "Informe documental del caso listo para revisión o entrega."
    if ext in {".yml", ".yaml", ".yar", ".yara", ".rules"} or "regla" in lower or "rule" in lower:
        return "rules", name, "Regla de detección offline para validación en SIEM/EDR."
    if ext in {".json", ".jsonl", ".csv", ".xml"}:
        return "data", name, "Datos estructurados exportados para integración o auditoría."
    return "other", name, "Archivo auxiliar asociado al caso."


def _short_sha256(path: pathlib.Path) -> str:
    """Compute a short 12-char SHA-256 hex digest for artifact integrity badges."""
    import hashlib

    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:12]


def case_artifact_links(output: pathlib.Path) -> list[dict[str, str]]:
    """List local case files as categorized relative links with integrity and staleness metadata."""
    root = output.parent.resolve()
    if not root.is_dir():
        return [
            {
                "path": output.name,
                "label": output.name,
                "category": "other",
                "ext": output.suffix.lstrip(".").lower(),
                "description": "Archivo auxiliar asociado al caso.",
            }
        ]
    dashboard_rel = output.name
    assessment_file = root / "assessment.json"
    assessment_mtime = assessment_file.stat().st_mtime if assessment_file.is_file() else 0.0
    links: list[dict[str, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        relative = path.relative_to(root).as_posix()
        if relative == dashboard_rel:
            continue
        category, label, description = _classify_artifact(relative)
        ext = path.suffix.lstrip(".").lower()
        stat = path.stat()
        stale = (
            assessment_mtime > 0.0
            and relative != "assessment.json"
            and stat.st_mtime + 1.0 < assessment_mtime
        )
        links.append(
            {
                "path": relative,
                "label": label,
                "category": category,
                "ext": ext,
                "size_bytes": str(stat.st_size),
                "description": description,
                "sha256": _short_sha256(path),
                "stale": "true" if stale else "false",
            }
        )
    return sorted(links, key=lambda item: (item["category"], item["path"]))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="loto", description="Assessment local, offline y trazable")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--lang", choices=("es", "en"), default=None)
    parser.add_argument("--log-json", help="Anexar eventos estructurados y redactados a un archivo JSONL local")
    parser.add_argument("--describe", "--schema", dest="describe_schema", action="store_true", help="Devolver el esquema JSON de los subcomandos y opciones para agentes LLM")
    sub = parser.add_subparsers(dest="command", required=False)
    doctor_cmd = sub.add_parser("doctor", help="Diagnóstico local offline (Python, catálogos, esquema y MCP)")
    doctor_cmd.add_argument("--root", default=".", help="Directorio raíz del proyecto o workspace")
    vb_cmd = sub.add_parser("verify-bundle", help="Validar hashes SHA-256 de un manifiesto sin scripts externos")
    vb_cmd.add_argument("manifest", nargs="?", default="MANIFEST.sha256.json")
    vb_cmd.add_argument("--root", help="Directorio raíz base (por defecto carpeta del manifiesto)")
    vex_cmd = sub.add_parser("vex", help="Aplicar, exportar o inspeccionar declaraciones OpenVEX / CSAF 2.0")
    vex_sub = vex_cmd.add_subparsers(dest="vex_action", required=True)
    vex_apply = vex_sub.add_parser("apply", help="Aplicar declaraciones VEX a un assessment sin borrar historial")
    vex_apply.add_argument("input")
    vex_apply.add_argument("--vex", required=True, help="Archivo OpenVEX o CSAF 2.0 JSON")
    vex_apply.add_argument("--output", required=True)
    vex_export = vex_sub.add_parser("export", help="Exportar declaraciones VEX a OpenVEX o CSAF 2.0")
    vex_export.add_argument("input")
    vex_export.add_argument("--output", required=True)
    vex_export.add_argument("--format", choices=("openvex", "csaf"), default="openvex")
    vex_status = vex_sub.add_parser("status", help="Resumen de hallazgos activos y suprimidos por VEX")
    vex_status.add_argument("input")
    bh_cmd = sub.add_parser("bloodhound", help="Ingerir un paquete BloodHound CE / SharpHound (.zip, carpeta o JSON)")
    bh_cmd.add_argument("input")
    bh_cmd.add_argument("--output", required=True)
    bh_cmd.add_argument("--assessment", help="Assessment JSON base opcional al que anexar el bundle")
    modern_cmd = sub.add_parser("modern-import", help="Importar y deduplicar hallazgos Prowler, Grype o Semgrep JSON")
    modern_cmd.add_argument("input")
    modern_cmd.add_argument("--output", required=True)
    modern_cmd.add_argument("--format", choices=("auto", "prowler", "grype", "semgrep"), default="auto")
    init = sub.add_parser("init", help="Crear una plantilla de assessment local")
    init.add_argument("--output", default="assessment.json")
    init.add_argument("--profile", choices=("lab", "fast-triage", "production"), default="fast-triage")
    migrate = sub.add_parser("migrate", help="Migrar un assessment soportado a schema 1.1 sin sobrescribir")
    migrate.add_argument("input")
    migrate.add_argument("--output", required=True)
    migrate.add_argument("--report", help="Informe JSON de campos preservados, transformados y omitidos")
    migrate.add_argument("--profile", choices=("lab", "fast-triage", "production"), default="fast-triage")
    quick = sub.add_parser("quick", help="Importar una entrada local (incluidos formatos DFIR y MIME multiparte) y generar HTML offline")
    quick.add_argument("input")
    quick.add_argument("--output", default=None, help="Carpeta de salida (por defecto <workspace>/resultados si existe workspace.json, o loto-resultados)")
    quick.add_argument("--format", choices=sorted(SUPPORTED_FORMATS), default="auto", help="Formato de entrada ('auto' por defecto; incluye DFIR: pcap, pdf, docx, forensic_image, memory_dump, proprietary y email MIME multiparte)")
    quick.add_argument("--max-records", type=int, default=50000)
    quick.add_argument("--profile", choices=sorted(PROFILES), default="fast-triage")
    quick.add_argument("--intel-db", help="Base local SQLite/FTS5 de loto intel para enriquecer hallazgos automáticamente")
    quick.add_argument("--ssvc-policy", help="Ruta a política declarativa SSVC/SLA (YAML o JSON)")
    quick.add_argument("--auto-ssvc", action="store_true", help="Aplicar política SSVC/SLA por defecto automáticamente")
    quick.add_argument("--ssvc-overwrite", action="store_true", help="Sobrescribir decisiones SSVC/SLA existentes")
    quick.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR, help="Variable de entorno para descifrar --intel-db si está cifrada")
    imp = sub.add_parser("import", help="Importar un archivo local (incluidos formatos DFIR y MIME multiparte) a assessment JSON")
    imp.add_argument("input")
    imp.add_argument("--output", required=True)
    imp.add_argument("--format", choices=sorted(SUPPORTED_FORMATS), default="auto", help="Formato de entrada ('auto' por defecto; incluye DFIR: pcap, pdf, docx, forensic_image, memory_dump, proprietary y email MIME multiparte)")
    imp.add_argument("--max-records", type=int, default=50000)
    imp.add_argument("--profile", choices=sorted(PROFILES), default="fast-triage")
    imp.add_argument("--intel-db", help="Base local SQLite/FTS5 de loto intel para enriquecer hallazgos automáticamente")
    imp.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    profile = sub.add_parser("profile", help="Mostrar la política visible de un perfil")
    profile.add_argument("name", nargs="?", choices=sorted(PROFILES), default="fast-triage")
    graph = sub.add_parser("graph", help="Generar Attack Path Graph offline")
    graph.add_argument("input")
    graph.add_argument("--output", required=True)
    graph.add_argument("--format", choices=("all", "json", "cytoscape", "graphml", "plantuml", "plantuml-sequence"), default="all", help="Formato de exportación del grafo")
    graph.add_argument("--simulate-remove", help="Lista de IDs de nodo separados por comas para simulación what-if")
    ssvc_cmd = sub.add_parser("ssvc", help="Aplicar política declarativa SSVC/SLA a un assessment existente")
    ssvc_cmd.add_argument("input")
    ssvc_cmd.add_argument("--output", required=True)
    ssvc_cmd.add_argument("--policy", help="Ruta a política declarativa SSVC/SLA (YAML o JSON)")
    ssvc_cmd.add_argument("--overwrite", action="store_true", help="Sobrescribir decisiones SSVC/SLA existentes")
    trends_cmd = sub.add_parser("trends", help="Analítica agregada de tendencias entre assessments, sin tracking individual")
    trends_cmd.add_argument("inputs", nargs="+", help="Rutas a assessments JSON locales")
    trends_cmd.add_argument("--output", help="Archivo JSON opcional")
    trends_cmd.add_argument("--min-cases", type=int, default=1, help="Tamaño mínimo agregado requerido")
    case_model_cmd = sub.add_parser("case-model", help="Modelar actividades, activos, hipótesis y evidencia")
    case_model_cmd.add_argument("action", choices=("init", "entity", "relationship", "evidence", "status", "verify"))
    case_model_cmd.add_argument("model", help="Archivo JSON del modelo")
    case_model_cmd.add_argument("--case-id")
    case_model_cmd.add_argument("--type", dest="entity_type")
    case_model_cmd.add_argument("--label")
    case_model_cmd.add_argument("--confidence", choices=("low", "medium", "high", "confirmed"), default="medium")
    case_model_cmd.add_argument("--source")
    case_model_cmd.add_argument("--target")
    case_model_cmd.add_argument("--relation")
    case_model_cmd.add_argument("--evidence-id")
    case_model_cmd.add_argument("--sha256")
    case_model_cmd.add_argument("--collector")
    case_model_cmd.add_argument("--acquired-at")
    case_model_cmd.add_argument("--location")
    case_model_cmd.add_argument("--status")
    collaborate_cmd = sub.add_parser("collaborate", help="Comentarios, decisiones y revisión por dos personas")
    collaborate_cmd.add_argument("action", choices=("comment", "decision", "review-request", "review-submit", "verify", "sign"))
    collaborate_cmd.add_argument("record", help="Archivo JSON de colaboración")
    collaborate_cmd.add_argument("--author")
    collaborate_cmd.add_argument("--text")
    collaborate_cmd.add_argument("--decision")
    collaborate_cmd.add_argument("--rationale")
    collaborate_cmd.add_argument("--entity-ref")
    collaborate_cmd.add_argument("--primary-reviewer")
    collaborate_cmd.add_argument("--secondary-reviewer")
    collaborate_cmd.add_argument("--review-id")
    collaborate_cmd.add_argument("--reviewer")
    collaborate_cmd.add_argument("--private-key")
    legacy = sub.add_parser("legacy", help="Reemplazos Python locales de los scripts heredados de reportes")
    legacy.add_argument("action", choices=("generate", "manifest-create", "manifest-verify", "validate", "chat-history"))
    legacy.add_argument("input", nargs="?")
    legacy.add_argument("--output")
    legacy.add_argument("--root", default=".")
    legacy.add_argument("--manifest", default="MANIFEST.sha256.json")
    legacy.add_argument("--format", dest="input_format", default="auto")
    legacy.add_argument("--classification", choices=("Pública", "Interna", "Confidencial", "Restringida"), default="Confidencial")
    legacy.add_argument("--environment", choices=("advisory", "lab", "development", "test", "production", "forensic"), default="advisory")
    legacy.add_argument("--max-records", type=int, default=50000)
    legacy.add_argument("--case-id")
    legacy.add_argument("--summary")
    legacy.add_argument("--status", choices=("open", "in_progress", "completed", "blocked"), default="completed")
    legacy.add_argument("--artifact", action="append", default=[])
    legacy.add_argument("--source", action="append", default=[])
    rules = sub.add_parser("rule", help="Generar o validar una regla defensiva offline")
    rules.add_argument("action", choices=("generate", "validate", "register", "compare", "regression"))
    rules.add_argument("format", choices=sorted(RULE_FORMATS))
    rules.add_argument("input", nargs="?")
    rules.add_argument("--output")
    rules.add_argument("--title", default="Loto defensive candidate")
    rules.add_argument("--technique", default="unmapped-technique")
    rules.add_argument("--severity", choices=("low", "medium", "high", "critical"), default="medium")
    rules.add_argument("--assessment", help="Ruta a assessment.json para generar desde un hallazgo real")
    rules.add_argument("--finding", help="ID del hallazgo (finding_id) dentro de --assessment")
    rules.add_argument("--sid", type=int, default=1000001, help="SID inicial para reglas Suricata")
    rules.add_argument("--fixtures", help="Archivo JSON de fixtures positivos/benignos para validar")
    rules.add_argument("--transpile", choices=("kql", "spl", "yara-l", "eql"), help="Transpilar regla Sigma offline a KQL, SPL, YARA-L o EQL")
    rules.add_argument("--benchmark", help="Archivo JSON con logs sintéticos ({malicious:[...], benign:[...]}) para evaluar precisión y falsos positivos")
    rules.add_argument("--registry", help="Archivo JSON del registro de versiones")
    rules.add_argument("--rule-id")
    rules.add_argument("--version")
    rules.add_argument("--left-version")
    rules.add_argument("--right-version")
    mcp = sub.add_parser("mcp", help="Mostrar plantillas MCP o iniciar servidor stdio/HTTP local de solo lectura")
    mcp.add_argument("action", choices=("list", "show", "request", "cache", "serve"))
    mcp.add_argument("name", nargs="?", choices=sorted(CONNECTORS))
    mcp.add_argument("--indicator")
    mcp.add_argument("--classification", choices=("Pública", "Interna", "Confidencial", "Restringida"), default="Pública")
    mcp.add_argument("--destination")
    mcp.add_argument("--approved", action="store_true")
    mcp.add_argument("--profile", choices=sorted(PROFILES), default="fast-triage", help="Perfil de política para consultas externas")
    mcp.add_argument("--secure-channel", action="store_true")
    mcp.add_argument("--retention", default="not-defined")
    mcp.add_argument("--audit-output")
    mcp.add_argument("--cache", default=None, help="Ruta de caché local JSON con TTL (por defecto <workspace>/cache/indicator-cache.json)")
    mcp.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_SECONDS, help="TTL de la caché local en segundos")
    mcp.add_argument("--no-cache", action="store_true", help="Omitir lectura/escritura de caché local en request")
    mcp.add_argument("--cache-action", choices=("status", "purge"), default="status", help="Operación para mcp cache")
    mcp.add_argument("--root", help="Directorio raíz opcional para confinar lecturas de loto mcp serve")
    mcp.add_argument("--transport", choices=("stdio", "http"), default="stdio", help="Transporte del servidor MCP")
    mcp.add_argument("--host", default="127.0.0.1", help="Host para transporte Streamable HTTP")
    mcp.add_argument("--port", type=int, default=8765, help="Puerto para transporte Streamable HTTP")
    mcp.add_argument("--token-env", help="Variable de entorno opcional con Bearer token para MCP HTTP")
    mcp.add_argument("--execute", action="store_true", help="Habilitar ejecución opt-in controlada en mcp request")
    mcp.add_argument("--rate-limit", type=int, default=30, help="Límite de solicitudes por minuto por destino en --execute")
    mcp.add_argument("--max-retries", type=int, default=3, help="Reintentos máximos ante errores transitorios en --execute")
    mcp.add_argument("--timeout", type=float, default=10.0, help="Timeout HTTP en segundos para --execute")
    mcp.add_argument("--allow-destination", action="append", default=[], help="Destino permitido explícito para allowlist estricta en --execute")
    mcp.add_argument("--allow-private", action="store_true", help="Permitir destinos privados/loopback (p. ej. wazuh/misp) en --execute")
    mcp.add_argument("--api-key-env", help="Variable de entorno opcional con API key para --execute")
    mcp.add_argument("--approval-file", help="JSON de aprobación, opcionalmente firmado con Ed25519")
    mcp.add_argument("--approval-public-key", help="Clave pública Ed25519 confiada para verificar la aprobación")
    mcp.add_argument("--require-signed-approval", action="store_true", help="Exigir aprobación Ed25519 vinculada a identidad, caso y alcance")
    mcp.add_argument("--identity", help="Identidad esperada en una aprobación vinculada")
    mcp.add_argument("--case-id", help="Caso esperado en una aprobación vinculada")
    mcp.add_argument("--scope-json", help="Objeto JSON del alcance esperado en una aprobación vinculada")
    export = sub.add_parser("export", help="Exportar assessment offline")
    export.add_argument("input")
    export.add_argument("--format", choices=("dashboard", "markdown", "pdf", "pdf-unicode", "docx", "sarif", "attack-layer", "charts", "jira-csv", "github-issues", "servicenow", "brief", "deck", "retest"), required=True)
    export.add_argument("--output", required=True)
    export.add_argument("--audience", choices=AUDIENCES, default=None, help="Perfil de audiencia para adaptar la exportación")
    export.add_argument("--graph")
    export.add_argument("--diff", help="Assessment JSON base para vista diff integrada")
    export.add_argument("--snapshot", action="append", default=[], help="Assessment JSON histórico adicional (repetible) para evolución t0 → t1 → t2")
    export.add_argument("--serve", action="store_true", help="Servir el dashboard únicamente en 127.0.0.1")
    export.add_argument("--port", type=int, default=8765, help="Puerto local para --serve")
    export.add_argument("--triage-output", help="Archivo JSON local para guardar decisiones de triage")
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
    diff = sub.add_parser("diff", help="Comparar dos assessments locales sin ejecutar consultas")
    diff.add_argument("previous")
    diff.add_argument("current")
    diff.add_argument("--output", help="Archivo de salida opcional (JSON o HTML)")
    diff.add_argument("--format", choices=("json", "html"), default="json")
    correlate = sub.add_parser("correlate", help="Correlacionar hallazgos de un assessment local")
    correlate.add_argument("input")
    correlate.add_argument("--output", required=True)
    val_refs = sub.add_parser("validate-refs", help="Validar identificadores CVE/CWE/ATT&CK en un assessment")
    val_refs.add_argument("input")
    val_refs.add_argument("--output", required=True)
    val_refs.add_argument("--catalog", action="append", default=[])
    val = sub.add_parser("validate", help="Validar un assessment JSON")
    val.add_argument("input")
    report = sub.add_parser("report", help="Generar reporte Markdown")
    report.add_argument("input")
    report.add_argument("--output", required=True)
    report.add_argument("--audience", choices=AUDIENCES, default=None, help="Perfil de audiencia para adaptar el reporte")
    seal = sub.add_parser("seal", help="Crear un manifiesto local de integridad; no cifra")
    seal.add_argument("case_directory")
    verify = sub.add_parser("verify", help="Verificar el manifiesto local de integridad")
    verify.add_argument("case_directory")
    case = sub.add_parser("case", help="Gestionar un caso local reproducible")
    case.add_argument("action", choices=("init", "inspect", "manifest", "verify", "bundle"))
    case.add_argument("case_directory")
    case.add_argument("--output", default=None, help="Ruta opcional del ZIP de salida para case bundle")
    case.add_argument("--case-id", default=None)
    case.add_argument("--classification", choices=("Pública", "Interna", "Confidencial", "Restringida"), default="Confidencial")
    case.add_argument("--profile", choices=sorted(PROFILES), default="fast-triage")
    case.add_argument("--owner")
    case.add_argument("--retention", default="not-defined")
    parsers = sub.add_parser("parsers", help="Mostrar el registro de parsers locales")
    parsers.add_argument("action", choices=("list",))
    library = sub.add_parser("library", help="Consultar el estado local de catálogos")
    library.add_argument("action", choices=("status", "update"))
    intel = sub.add_parser("intel", help="Almacén local SQLite + FTS5 de inventario y catálogos offline")
    intel_sub = intel.add_subparsers(dest="intel_action", required=True)
    intel_status = intel_sub.add_parser("status", help="Estado de la base local SQLite + FTS5")
    intel_status.add_argument("--db", default=str(DEFAULT_DB_PATH))
    intel_status.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_idx = intel_sub.add_parser("index-inventory", help="Indexar carpeta de inventario en SQLite + FTS5")
    intel_idx.add_argument("inventory_dir")
    intel_idx.add_argument("--db", default=str(DEFAULT_DB_PATH))
    intel_idx.add_argument("--encrypt", action="store_true", help="Cifrar la base en reposo (LOTOENC1)")
    intel_idx.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_search = intel_sub.add_parser("search-inventory", help="Buscar en el inventario indexado con FTS5")
    intel_search.add_argument("query")
    intel_search.add_argument("--db", default=str(DEFAULT_DB_PATH))
    intel_search.add_argument("--limit", type=int, default=50)
    intel_search.add_argument("--no-verify", action="store_true")
    intel_search.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_ing = intel_sub.add_parser("ingest", help="Ingerir un catálogo local (KEV, EPSS, NVD, OSV o STIX 2.1)")
    intel_ing.add_argument("source_type", choices=("kev", "epss", "nvd", "osv", "stix"))
    intel_ing.add_argument("input")
    intel_ing.add_argument("--db", default=str(DEFAULT_DB_PATH))
    intel_ing.add_argument("--full", action="store_true", help="Forzar re-ingesta completa en lugar de incremental")
    intel_ing.add_argument("--encrypt", action="store_true")
    intel_ing.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_lookup = intel_sub.add_parser("lookup", help="Consulta cruzada offline por CVE, CPE, técnica ATT&CK, OSV o texto")
    intel_lookup.add_argument("query")
    intel_lookup.add_argument("--db", default=str(DEFAULT_DB_PATH))
    intel_lookup.add_argument("--limit", type=int, default=25)
    intel_lookup.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_enrich = intel_sub.add_parser("enrich", help="Correlacionar hallazgos de un assessment contra índices locales SQLite/FTS5")
    intel_enrich.add_argument("input")
    intel_enrich.add_argument("--output", required=True)
    intel_enrich.add_argument("--db", default=str(DEFAULT_DB_PATH))
    intel_enrich.add_argument("--overwrite", action="store_true", help="Sobrescribir metadatos KEV/EPSS/CVSS existentes")
    intel_enrich.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_refresh = intel_sub.add_parser("refresh", help="Previsualizar o aplicar actualización incremental de catálogos locales (KEV, EPSS, NVD, OSV, STIX 2.1)")
    intel_refresh.add_argument("--db", default=str(DEFAULT_DB_PATH))
    intel_refresh.add_argument("--catalog-dir", help="Directorio con copias locales de catálogos KEV, EPSS, NVD, OSV o STIX 2.1")
    intel_refresh.add_argument("--kev", help="Ruta al catálogo local CISA KEV (JSON)")
    intel_refresh.add_argument("--epss", help="Ruta al catálogo local EPSS (CSV o CSV.GZ)")
    intel_refresh.add_argument("--nvd", help="Ruta al catálogo local NVD (JSON o SQLite)")
    intel_refresh.add_argument("--osv", help="Ruta al catálogo local OSV (JSON o directorio)")
    intel_refresh.add_argument("--stix", help="Ruta al bundle local MITRE ATT&CK STIX 2.1 (JSON)")
    intel_refresh.add_argument("--dry-run", action="store_true", help="Mostrar cambios previstos, hashes SHA-256 y tamaño sin modificar la base")
    intel_refresh.add_argument("--full", action="store_true", help="Forzar re-ingesta completa en lugar de incremental")
    intel_refresh.add_argument("--encrypt", action="store_true")
    intel_refresh.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_enc = intel_sub.add_parser("encrypt", help="Cifrar en reposo una base SQLite existente")
    intel_enc.add_argument("input")
    intel_enc.add_argument("--output", required=True)
    intel_enc.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    intel_dec = intel_sub.add_parser("decrypt", help="Descifrar una base SQLite cifrada en reposo")
    intel_dec.add_argument("input")
    intel_dec.add_argument("--output", required=True)
    intel_dec.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    handoff = sub.add_parser("handoff", help="Gestionar traspasos locales con cifrado en reposo opcional")
    handoff_sub = handoff.add_subparsers(dest="handoff_action", required=True)
    ho_write = handoff_sub.add_parser("write", help="Crear o actualizar un traspaso")
    ho_write.add_argument("path")
    ho_write.add_argument("--case-id", required=True)
    ho_write.add_argument("--input", required=True)
    ho_write.add_argument("--expected-revision", type=int, default=0)
    ho_write.add_argument("--retention-days", type=int, default=30)
    ho_write.add_argument("--encrypt", action="store_true")
    ho_write.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    ho_read = handoff_sub.add_parser("read", help="Leer un traspaso y actualizar su actividad")
    ho_read.add_argument("path")
    ho_read.add_argument("--case-id", required=True)
    ho_read.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    ho_inspect = handoff_sub.add_parser("inspect", help="Inspeccionar vigencia y cifrado sin modificar")
    ho_inspect.add_argument("path")
    ho_inspect.add_argument("--case-id", required=True)
    ho_inspect.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    ho_purge = handoff_sub.add_parser("purge", help="Purgar un traspaso caducado")
    ho_purge.add_argument("path")
    ho_purge.add_argument("--case-id", required=True)
    ho_purge.add_argument("--expected-revision", type=int, required=True)
    ho_purge.add_argument("--confirm", action="store_true")
    ho_purge.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    install = sub.add_parser("install", help="Instalar un workspace autocontenido de Loto en Linux, macOS o Windows")
    install.add_argument("--workspace", required=True, help="Carpeta destino del workspace")
    install.add_argument("--source", default=".", help="Carpeta raíz del paquete Loto")
    install.add_argument("--profile", choices=("Lab", "Production"), default="Production")
    install.add_argument("--force", action="store_true", help="Sobrescribir archivos destino en conflicto")
    install.add_argument("--dry-run", action="store_true", help="Planificar sin escribir archivos")
    install.add_argument("--sync-editor", choices=sorted(TARGETS), action="append", help="Sincronizar editor tras instalar")
    install.add_argument("--all-editors", action="store_true", help="Sincronizar todos los editores soportados tras instalar")
    ws_parser = sub.add_parser("workspace", help="Resolver y validar el espacio de trabajo local (.loto-local)")
    ws_parser.add_argument("action", nargs="?", choices=("status", "validate"), default="validate")
    ws_parser.add_argument("--root", help="Raíz del repositorio donde buscar .loto-local/workspace.json")
    ws_parser.add_argument("--max-catalog-age-days", type=int, default=7, help="Antigüedad máxima permitida para el snapshot local de catálogos")
    privacy = sub.add_parser("privacy", help="Mostrar controles y ejecutar hooks locales de privacidad")
    privacy.add_argument("action", choices=("explain", "hook"))
    privacy.add_argument("--host", choices=("cline", "copilot"), default="cline")
    privacy.add_argument("--event", choices=("preToolUse", "sessionStart"), default="preToolUse")
    privacy.add_argument("--input", help="Archivo JSON de entrada del hook (por defecto stdin)")
    privacy.add_argument("--internal-domain", action="append", default=[], help="Dominio interno adicional a bloquear")
    provenance = sub.add_parser("provenance", help="Registrar procedencia y hash de un archivo local")
    provenance.add_argument("input")
    provenance.add_argument("--origin")
    provenance.add_argument("--license", dest="license_name")
    provenance.add_argument("--version")
    provenance.add_argument("--output")
    comp_cmd = sub.add_parser("completion", help="Generar autocompletado offline para bash, zsh, fish o powershell")
    comp_cmd.add_argument("shell", choices=("bash", "zsh", "fish", "powershell"))
    inv_cmd = sub.add_parser("inventory", help="Generar inventario canónico del proyecto (reemplazo multiplataforma de New-ProjectInventory.ps1)")
    inv_cmd.add_argument("--root", default=".")
    inv_cmd.add_argument("--output", help="Ruta de salida para PROJECT-INVENTORY.json")
    bkp_cmd = sub.add_parser("backup", help="Respaldo cifrado multiplataforma (LOTOENC1 o age opcional)")
    bkp_cmd.add_argument("source", help="Directorio a respaldar")
    bkp_cmd.add_argument("--output", required=True, help="Archivo de respaldo cifrado de salida")
    bkp_cmd.add_argument("--backend", choices=("auto", "lotoenc1", "age"), default="auto")
    bkp_cmd.add_argument("--recipient", help="Clave pública destinatario cuando se usa backend 'age'")
    bkp_cmd.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    bkp_cmd.add_argument("--dry-run", action="store_true", help="Solo estima tamaño y archivos; no crea el respaldo")
    bkp_cmd.add_argument("--max-bytes", type=int, default=1024 * 1024 * 1024, help="Límite configurable de bytes no comprimidos")
    bkp_cmd.add_argument("--max-files", type=int, default=100000, help="Límite configurable de archivos")
    rst_cmd = sub.add_parser("restore", help="Restaurar respaldo cifrado LOTOENC1 sin path traversal")
    rst_cmd.add_argument("backup_file")
    rst_cmd.add_argument("--output", required=True, help="Directorio destino")
    rst_cmd.add_argument("--passphrase-env", default=DEFAULT_ENV_VAR)
    rst_cmd.add_argument("--max-bytes", type=int, default=1024 * 1024 * 1024)
    rst_cmd.add_argument("--max-files", type=int, default=100000)
    res_cmd = sub.add_parser("resume", help="Guardar o leer estado de reanudación de tareas (reemplazo de TaskResume.ps1)")
    res_cmd.add_argument("action", choices=("save", "load"))
    res_cmd.add_argument("--task-id")
    res_cmd.add_argument("--summary", default="")
    res_cmd.add_argument("--next-step", action="append", default=[])
    res_cmd.add_argument("--state-file")
    llm_cmd = sub.add_parser("llm", help="Conector opcional localhost OpenAI-compatible (LM Studio, Ollama)")
    llm_cmd.add_argument("action", choices=("models", "summarize", "search"))
    llm_cmd.add_argument("--input", help="Archivo assessment.json para summarize o search")
    llm_cmd.add_argument("--query", help="Consulta semántica para search")
    llm_cmd.add_argument("--base-url", help="URL loopback OpenAI-compatible (ej. LM Studio u Ollama)")
    llm_cmd.add_argument("--model", default="local-model")
    llm_cmd.add_argument("--top-k", type=int, default=5)
    from .extended import register_extended_subcommands
    register_extended_subcommands(sub)
    return parser


def _sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest(case: pathlib.Path) -> dict[str, Any]:
    files = []
    for path in sorted(case.rglob("*")):
        if path.is_file() and path.name != "manifest.json":
            files.append({"path": path.relative_to(case).as_posix(), "sha256": _sha256(path), "bytes": path.stat().st_size})
    return {"schema_version": "1.0", "created_at": datetime.now(timezone.utc).isoformat(), "execution_allowed": False, "files": files}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "describe_schema", False):
        from ..shell_introspection import describe_parser
        print(json.dumps(describe_parser(parser, args.command), ensure_ascii=False, indent=2))
        return 0
    if not args.command:
        parser.print_help()
        return 2
    lang = language(args.lang)
    service = AssessmentService()
    if args.log_json:
        append_event(pathlib.Path(args.log_json), "command.start", command=args.command, profile=getattr(args, "profile", None), network_used=False)
    from .extended import EXTENDED_COMMANDS, handle_extended_command
    if args.command in EXTENDED_COMMANDS:
        return handle_extended_command(args)
    if args.command == "completion":
        from ..shell_introspection import generate_completion
        print(generate_completion(parser, args.shell), end="")
        return 0
    if args.command == "inventory":
        from ..inventory import write_project_inventory
        out = pathlib.Path(args.output) if args.output else None
        print(json.dumps(write_project_inventory(pathlib.Path(args.root), out), ensure_ascii=False, indent=2))
        return 0
    if args.command == "backup":
        from ..backup import backup_directory
        try:
            res = backup_directory(
                pathlib.Path(args.source),
                pathlib.Path(args.output),
                backend=args.backend,
                recipient=args.recipient,
                passphrase_env=args.passphrase_env,
                max_bytes=args.max_bytes,
                max_files=args.max_files,
                dry_run=args.dry_run,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, EncryptionError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "restore":
        from ..backup import restore_backup
        try:
            res = restore_backup(
                pathlib.Path(args.backup_file),
                pathlib.Path(args.output),
                passphrase_env=args.passphrase_env,
                max_bytes=args.max_bytes,
                max_files=args.max_files,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, EncryptionError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "resume":
        from ..task_resume import load_resume_state, save_resume_state
        sf = pathlib.Path(args.state_file) if args.state_file else None
        if args.action == "save":
            if not args.task_id:
                print("Error: --task-id es obligatorio para resume save.", file=sys.stderr)
                return 2
            print(json.dumps(save_resume_state(args.task_id, summary=args.summary, next_steps=args.next_step, state_file=sf), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(load_resume_state(args.task_id, state_file=sf), ensure_ascii=False, indent=2))
        return 0
    if args.command == "llm":
        from ..local_llm import (
            DEFAULT_LOCAL_LLM_URL,
            LocalLLMClient,
            LocalLLMError,
            semantic_search_findings,
            summarize_assessment_local,
        )
        try:
            client = LocalLLMClient(args.base_url or DEFAULT_LOCAL_LLM_URL, model=args.model)
            if args.action == "models":
                print(json.dumps({"models": client.list_models(), "endpoint": client.base_url}, ensure_ascii=False, indent=2))
            elif args.action == "summarize":
                if not args.input:
                    print("Error: --input es obligatorio para llm summarize.", file=sys.stderr)
                    return 2
                doc = load_assessment(pathlib.Path(args.input))
                print(json.dumps(summarize_assessment_local(doc, client, lang=lang), ensure_ascii=False, indent=2))
            else:
                if not args.input or not args.query:
                    print("Error: --input y --query son obligatorios para llm search.", file=sys.stderr)
                    return 2
                doc = load_assessment(pathlib.Path(args.input))
                print(json.dumps({"results": semantic_search_findings(doc, args.query, client, top_k=args.top_k)}, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, LocalLLMError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "doctor":
        print(json.dumps(run_doctor(pathlib.Path(args.root), lang=lang), ensure_ascii=False, indent=2))
        return 0
    if args.command == "verify-bundle":
        try:
            result = verify_bundle(
                pathlib.Path(args.manifest),
                pathlib.Path(args.root) if args.root else None,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["status"] == "passed" else 1
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "vex":
        try:
            doc = load_assessment(pathlib.Path(args.input))
            if args.vex_action == "apply":
                stmts = load_vex_file(pathlib.Path(args.vex))
                updated, summary = apply_vex_statements(doc, stmts)
                out_path = pathlib.Path(args.output)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(updated, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                summary["output"] = out_path.as_posix()
                print(json.dumps(summary, ensure_ascii=False, indent=2))
            elif args.vex_action == "export":
                payload = write_vex(doc, pathlib.Path(args.output), fmt=args.format)
                print(json.dumps({"status": "exported", "format": args.format, "output": pathlib.Path(args.output).as_posix(), "statements": len(payload.get("statements") or payload.get("vulnerabilities") or [])}, ensure_ascii=False, indent=2))
            else:
                active = active_findings(doc)
                suppressed = suppressed_findings(doc)
                print(json.dumps({"active_count": len(active), "suppressed_count": len(suppressed), "suppressed_ids": [f.get("finding_id") for f in suppressed]}, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "bloodhound":
        try:
            base_doc = load_assessment(pathlib.Path(args.assessment)) if args.assessment else None
            updated = ingest_bloodhound_into_assessment(pathlib.Path(args.input), base_doc)
            out_path = pathlib.Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(updated, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            meta = updated.get("bloodhound", {}).get("meta", {})
            print(json.dumps({"status": "ingested", "output": out_path.as_posix(), "counts_by_type": meta.get("counts_by_type", {}), "network_used": False}, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "modern-import":
        try:
            src_path = pathlib.Path(args.input)
            if args.format == "auto":
                fmt_name, findings = detect_and_parse_modern(src_path)
            else:
                raw_data = json.loads(src_path.read_text(encoding="utf-8-sig"))
                if args.format == "prowler":
                    findings = deduplicate_findings(parse_prowler_json(raw_data))
                elif args.format == "grype":
                    findings = deduplicate_findings(parse_grype_json(raw_data))
                else:
                    findings = deduplicate_findings(parse_semgrep_json(raw_data))
                fmt_name = args.format
            doc_out = {
                "schema_version": "1.1",
                "assessment_id": f"LOTO-{fmt_name.upper()}-{src_path.stem.upper()[:20]}",
                "title": f"{fmt_name.title()} import ({src_path.name})",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "findings": findings,
            }
            out_path = pathlib.Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(doc_out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"status": "imported", "format": fmt_name, "findings": len(findings), "output": out_path.as_posix(), "network_used": False}, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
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
    if args.command == "case-model":
        from ..case_model import (
            add_case_entity,
            add_case_relationship,
            add_evidence_record,
            init_case_model,
            set_case_status,
            verify_case_model,
        )
        model_path = pathlib.Path(args.model)
        if args.action == "init":
            result = init_case_model(model_path, args.case_id or model_path.stem)
        elif args.action == "entity":
            result = add_case_entity(model_path, entity_type=args.entity_type, label=args.label, confidence=args.confidence)
        elif args.action == "relationship":
            result = add_case_relationship(model_path, source=args.source, target=args.target, relation=args.relation)
        elif args.action == "evidence":
            result = add_evidence_record(
                model_path,
                evidence_id=args.evidence_id,
                sha256=args.sha256,
                collector=args.collector,
                acquired_at=args.acquired_at,
                location=args.location,
            )
        elif args.action == "status":
            result = set_case_status(model_path, args.status)
        else:
            result = verify_case_model(model_path)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.command == "collaborate":
        from ..case_collaboration import (
            add_comment,
            record_decision,
            request_two_person_review,
            sign_collaboration_package,
            submit_review,
            verify_review_status,
        )
        record_path = pathlib.Path(args.record)
        if args.action == "comment":
            result = add_comment(record_path, author=args.author, text=args.text, entity_ref=args.entity_ref)
        elif args.action == "decision":
            result = record_decision(record_path, author=args.author, decision=args.decision, rationale=args.rationale)
        elif args.action == "review-request":
            result = request_two_person_review(record_path, primary_reviewer=args.primary_reviewer, required_secondary_reviewer=args.secondary_reviewer)
        elif args.action == "review-submit":
            result = submit_review(record_path, review_id=args.review_id, reviewer=args.reviewer, decision=args.decision, rationale=args.rationale)
        elif args.action == "sign":
            result = sign_collaboration_package(record_path, pathlib.Path(args.private_key))
        else:
            result = verify_review_status(record_path)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.command == "profile":
        print(json.dumps(policy(args.name), ensure_ascii=False, indent=2))
        return 0
    if args.command == "graph":
        try:
            doc = load_assessment(pathlib.Path(args.input))
            out_path = pathlib.Path(args.output)
            if args.simulate_remove:
                from ..graph import build_graph
                from ..graph_export import simulate_node_removal
                disabled = [x.strip() for x in args.simulate_remove.split(",") if x.strip()]
                sim = simulate_node_removal(build_graph(doc), disabled)
                print(json.dumps(sim, ensure_ascii=False, indent=2))
                return 0
            if args.format in ("json", "cytoscape", "graphml", "plantuml", "plantuml-sequence"):
                from ..graph import build_graph
                from ..graph_export import export_graph_graphml, export_graph_json, export_plantuml
                g = build_graph(doc)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                if args.format == "plantuml":
                    content = export_plantuml(g, diagram="component")
                elif args.format == "plantuml-sequence":
                    content = export_plantuml(g, diagram="sequence")
                else:
                    content = export_graph_graphml(g) if args.format == "graphml" else export_graph_json(g, fmt=args.format)
                out_path.write_text(content + "\n", encoding="utf-8")
                print(json.dumps({"status": "exported", "format": args.format, "output": out_path.as_posix()}, ensure_ascii=False))
                return 0
            result = write_graph(doc, out_path, lang=lang)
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
            baseline_doc = load_assessment(pathlib.Path(args.diff)) if args.diff else None
            history_docs = [load_assessment(pathlib.Path(p)) for p in (args.snapshot or [])]
            graph_text = pathlib.Path(args.graph).read_text(encoding="utf-8") if args.graph else ""
            artifact_links = case_artifact_links(output)
            if args.serve:
                if args.format != "dashboard":
                    print("Error: --serve solo está disponible con --format dashboard.", file=sys.stderr)
                    return 2
                triage_out = pathlib.Path(args.triage_output) if args.triage_output else None
                serve_dashboard(
                    doc,
                    output,
                    lang,
                    host="127.0.0.1",
                    port=args.port,
                    triage_path=triage_out,
                    baseline_doc=baseline_doc,
                    history_docs=history_docs or None,
                    graph_text=graph_text,
                    artifact_links=artifact_links,
                )
                return 0
            if output.exists():
                print("Error: el archivo de salida ya existe; no se sobrescribirá.", file=sys.stderr)
                return 2
            output.parent.mkdir(parents=True, exist_ok=True)
            audience = getattr(args, "audience", None)
            export_doc = doc
            if audience and args.format in ("dashboard", "markdown", "pdf", "docx"):
                visible, _ = filter_findings_for_audience(doc, audience)
                export_doc = dict(doc)
                export_doc["findings"] = visible
            if args.format == "dashboard":
                dashboard_dual(export_doc, output, lang, baseline_doc=baseline_doc, history_docs=history_docs or None, graph_text=graph_text, artifact_links=artifact_links)
            elif args.format == "markdown":
                if audience:
                    header = render_audience_markdown_header(doc, audience, lang)
                    export_markdown(export_doc, output, lang)
                    output.write_text(header + "\n" + output.read_text(encoding="utf-8"), encoding="utf-8")
                else:
                    export_markdown(export_doc, output, lang)
            elif args.format == "pdf":
                export_pdf(export_doc, output, graph_text, lang)
            elif args.format == "pdf-unicode":
                from ..exporters.pdf_unicode import export_pdf_unicode
                pdf_res = export_pdf_unicode(export_doc, output, lang=lang, audience=audience or "soc")
                print(json.dumps(pdf_res, ensure_ascii=False))
                return 0
            elif args.format == "sarif":
                from ..exporters_extra import export_sarif
                export_sarif(doc, output, lang=lang)
            elif args.format == "attack-layer":
                from ..exporters_extra import export_attack_navigator_layer
                export_attack_navigator_layer(doc, output, lang=lang)
            elif args.format == "charts":
                from ..exporters_extra import export_charts_dir
                export_charts_dir(doc, output, lang=lang)
            elif args.format == "jira-csv":
                export_jira_csv(doc, output, lang=lang)
            elif args.format == "github-issues":
                export_github_issues(doc, output, lang=lang)
            elif args.format == "servicenow":
                export_servicenow(doc, output, lang=lang)
            elif args.format == "brief":
                from ..exporters.bundle import export_executive_brief
                brief_res = export_executive_brief(doc, output, lang=lang)
                print(json.dumps(brief_res, ensure_ascii=False))
                return 0
            elif args.format == "deck":
                from ..exporters.suite import export_executive_deck
                deck_res = export_executive_deck(doc, output, lang=lang)
                print(json.dumps(deck_res, ensure_ascii=False))
                return 0
            elif args.format == "retest":
                from ..exporters.suite import export_retest_report
                if not baseline_doc:
                    raise ValueError("Usa --diff <baseline.json> para generar el informe retest.")
                retest_res = export_retest_report(baseline_doc, doc, output, lang=lang)
                print(json.dumps(retest_res, ensure_ascii=False))
                return 0
            else:
                export_docx(export_doc, output, lang)
                validate_docx(output)
            print(json.dumps({"status": "exported", "format": args.format, "output": output.as_posix(), "offline": True, "audience": audience, "graph_included": bool(graph_text), "diff_included": bool(baseline_doc), "docx_validated": args.format == "docx"}, ensure_ascii=False))
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "mcp":
        try:
            if args.action == "serve":
                if getattr(args, "transport", "stdio") == "http":
                    from ..mcp_server import serve_http
                    token = os.environ.get(args.token_env) if getattr(args, "token_env", None) else None
                    return serve_http(
                        host=args.host,
                        port=args.port,
                        root=pathlib.Path(args.root) if args.root else None,
                        auth_token=token,
                    )
                return serve_stdio(root=pathlib.Path(args.root) if args.root else None)
            if args.action == "list":
                print(json.dumps({"connectors": [connector(name) for name in sorted(CONNECTORS)], "network_used": False}, ensure_ascii=False, indent=2))
                return 0
            ws_cfg = resolve_workspace()
            cache_target = args.cache if args.cache is not None else str(ws_cfg.cache_file if ws_cfg is not None else DEFAULT_CACHE_PATH)
            if args.action == "cache":
                cache = IndicatorCache(pathlib.Path(cache_target), ttl_seconds=args.cache_ttl)
                if args.cache_action == "purge":
                    removed = cache.purge_expired()
                    payload = cache.stats()
                    payload["purged_entries"] = removed
                    print(json.dumps(payload, ensure_ascii=False, indent=2))
                else:
                    print(json.dumps(cache.stats(), ensure_ascii=False, indent=2))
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
            approval: dict[str, Any] | None = None
            if args.approval_file:
                approval_value = json.loads(pathlib.Path(args.approval_file).read_text(encoding="utf-8-sig"))
                if not isinstance(approval_value, dict):
                    raise ValueError("El archivo de aprobación debe contener un objeto JSON.")
                approval = approval_value
            scope = json.loads(args.scope_json) if args.scope_json else None
            if args.require_signed_approval:
                missing = [
                    name
                    for name, value in (
                        ("--approval-file", approval),
                        ("--approval-public-key", args.approval_public_key),
                        ("--identity", args.identity),
                        ("--case-id", args.case_id),
                        ("--scope-json", scope),
                    )
                    if value is None
                ]
                if missing:
                    raise ValueError(
                        "--require-signed-approval requiere " + ", ".join(missing) + "."
                    )
            if args.execute:
                transport_policy = TransportPolicy(
                    enabled=True,
                    allowed_destinations=tuple(args.allow_destination or ()),
                    rate_limit_per_minute=args.rate_limit,
                    max_retries=args.max_retries,
                    timeout_seconds=args.timeout,
                    allow_private_destinations=args.allow_private,
                )
                api_key = os.environ.get(args.api_key_env) if args.api_key_env else None
                result = execute_request(
                    args.name,
                    args.indicator,
                    args.classification,
                    destination,
                    args.approved,
                    args.retention,
                    args.secure_channel,
                    args.audit_output,
                    policy=transport_policy,
                    api_key=api_key,
                    approval=approval,
                    identity=args.identity,
                    case=args.case_id,
                    scope=scope,
                    signature_public_key=args.approval_public_key,
                    require_signed_approval=args.require_signed_approval,
                    profile=args.profile,
                    cache_path=None if args.no_cache else cache_target,
                    cache_ttl=args.cache_ttl,
                    use_cache=not args.no_cache,
                )
            else:
                result = request(
                    args.name,
                    args.indicator,
                    args.classification,
                    destination,
                    args.approved,
                    args.retention,
                    args.secure_channel,
                    args.audit_output,
                    approval=approval,
                    identity=args.identity,
                    case=args.case_id,
                    scope=scope,
                    signature_public_key=args.approval_public_key,
                    require_signed_approval=args.require_signed_approval,
                    profile=args.profile,
                    cache_path=None if args.no_cache else cache_target,
                    cache_ttl=args.cache_ttl,
                    use_cache=not args.no_cache,
                )
            if args.audit_output:
                audit = pathlib.Path(args.audit_output)
                audit.parent.mkdir(parents=True, exist_ok=True)
                with audit.open("a", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps(result, ensure_ascii=False) + "\n")
                result["audit_output"] = audit.as_posix()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "rule":
        try:
            if args.action == "generate":
                if not args.output:
                    print("Error: --output es obligatorio para generar una regla.", file=sys.stderr)
                    return 2
                if args.assessment:
                    result = write_candidate_from_finding(
                        args.format,
                        pathlib.Path(args.assessment),
                        pathlib.Path(args.output),
                        finding_id=args.finding,
                        sid=args.sid,
                    )
                else:
                    result = write_candidate(args.format, args.title, pathlib.Path(args.output), args.technique, args.severity)
            elif args.action == "register":
                from ..rule_registry import register_rule
                if not args.registry or not args.input or not args.rule_id or not args.version:
                    raise ValueError("--registry, input, --rule-id y --version son obligatorios.")
                text = pathlib.Path(args.input).read_text(encoding="utf-8")
                result = register_rule(pathlib.Path(args.registry), rule_format=args.format, text=text, rule_id=args.rule_id, version=args.version)
            elif args.action == "compare":
                from ..rule_registry import compare_rule_versions
                if not args.registry or not args.rule_id or not args.left_version or not args.right_version:
                    raise ValueError("--registry, --rule-id, --left-version y --right-version son obligatorios.")
                result = compare_rule_versions(pathlib.Path(args.registry), args.rule_id, args.left_version, args.right_version)
            elif args.action == "regression":
                from ..rule_registry import run_registry_regression
                if not args.registry or not args.rule_id or not args.version or not args.fixtures:
                    raise ValueError("--registry, --rule-id, --version y --fixtures son obligatorios.")
                result = run_registry_regression(pathlib.Path(args.registry), args.rule_id, args.version, pathlib.Path(args.fixtures))
            else:
                if not args.input:
                    print("Error: se requiere el archivo de regla.", file=sys.stderr)
                    return 2
                text = pathlib.Path(args.input).read_text(encoding="utf-8")
                fixtures_path = pathlib.Path(args.fixtures) if args.fixtures else None
                result = validate_rule(args.format, text, fixtures=fixtures_path)
                result["path"] = pathlib.Path(args.input).as_posix()
                if args.format == "sigma" and getattr(args, "transpile", None):
                    from ..sigma_transpile import transpile_sigma
                    result["transpiled"] = transpile_sigma(text, target=args.transpile)
                if args.format == "sigma" and getattr(args, "benchmark", None):
                    from ..sigma_transpile import evaluate_sigma_logs
                    bench_data = json.loads(pathlib.Path(args.benchmark).read_text(encoding="utf-8-sig"))
                    result["benchmark"] = evaluate_sigma_logs(
                        text,
                        malicious_logs=list(bench_data.get("malicious") or []),
                        benign_logs=list(bench_data.get("benign") or []),
                    )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if str(result.get("status", "ok")) not in {"failed", "invalid"} else 1
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "install":
        try:
            editors_list = list(TARGETS) if args.all_editors else list(args.sync_editor or ())
            result = install_workspace(
                pathlib.Path(args.source),
                pathlib.Path(args.workspace),
                profile=args.profile,
                force=args.force,
                dry_run=args.dry_run,
                sync_editors=editors_list,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, UnicodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "workspace":
        try:
            if args.action == "status":
                ws_info = resolve_workspace(args.root, require_config=True)
                if ws_info is None:
                    raise ValueError("El workspace no pudo resolverse.")
                print(json.dumps(ws_info.as_dict(), ensure_ascii=False, indent=2))
                return 0
            ws_report = validate_workspace(args.root, max_catalog_age_days=args.max_catalog_age_days)
            print(json.dumps(ws_report, ensure_ascii=False, indent=2))
            return 0 if ws_report["status"] != "invalid" else 1
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "privacy":
        if args.action == "explain":
            print(json.dumps({"classification_required": True, "minimize_before_external_query": True, "destination_must_be_visible": True, "approval_required_for_external_query": True, "host_hook_scope": ["web_fetch when the host executes it", "Cline PreToolUse URL-bearing tools when executed by host"], "not_intercepted": ["shell", "processes", "other MCP", "other tools without URL"], "public_provenance_from_url_syntax": False}, ensure_ascii=False, indent=2))
            return 0
        try:
            raw_text = pathlib.Path(args.input).read_text(encoding="utf-8-sig") if args.input else sys.stdin.read()
            if args.event == "sessionStart":
                result = session_start_warning()
                print(json.dumps(result, ensure_ascii=False, indent=2))
                return 0
            event_data = json.loads(raw_text) if raw_text.strip() else {}
            if not isinstance(event_data, dict):
                raise ValueError("La entrada del hook debe ser un objeto JSON.")
            env_domains = [item.strip() for item in os.environ.get("LOTO_INTERNAL_DOMAINS", "").split(";") if item.strip()]
            internal_domains = env_domains + list(args.internal_domain or ())
            result = evaluate_pre_tool_use(event_data, internal_domains=internal_domains, host=args.host)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            if (args.host == "cline" and result.get("cancel")) or (args.host == "copilot" and result.get("permissionDecision") == "deny"):
                return 2
            return 0
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            error_msg = f"Privacidad Loto: entrada inválida para hook ({exc})."
            if args.host == "cline":
                print(json.dumps({"cancel": True, "contextModification": "", "errorMessage": error_msg}, ensure_ascii=False, indent=2))
            else:
                print(json.dumps({"permissionDecision": "deny", "permissionDecisionReason": error_msg}, ensure_ascii=False, indent=2))
            return 2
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
            elif args.action == "bundle":
                from ..exporters.bundle import create_case_bundle
                out_zip = pathlib.Path(args.output) if getattr(args, "output", None) else None
                result = create_case_bundle(case_path, output_zip=out_zip)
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
        intel_db = DEFAULT_DB_PATH
        print(json.dumps({"status": "offline", "path": str(root), "catalogs": catalogs, "intel_db": str(intel_db), "intel_db_exists": intel_db.is_file(), "fts5_available": has_fts5(), "network_used": False}, ensure_ascii=False, indent=2))
        return 0
    if args.command == "intel":
        try:
            passphrase = resolve_passphrase(env_var=args.passphrase_env)
            action = args.intel_action
            db_path = pathlib.Path(args.db)
            if args.db == str(DEFAULT_DB_PATH):
                ws_cfg = resolve_workspace()
                if ws_cfg is not None:
                    db_path = ws_cfg.intel_db
            if action == "encrypt":
                if not passphrase:
                    print(f"Error: define la variable de entorno {args.passphrase_env} para cifrar.", file=sys.stderr)
                    return 2
                result = encrypt_database_file(pathlib.Path(args.input), pathlib.Path(args.output), passphrase)
            elif action == "decrypt":
                if not passphrase:
                    print(f"Error: define la variable de entorno {args.passphrase_env} para descifrar.", file=sys.stderr)
                    return 2
                result = decrypt_database_file(pathlib.Path(args.input), pathlib.Path(args.output), passphrase)
            elif action == "status":
                with IntelStore(db_path, passphrase=passphrase, read_only=True) as store:
                    result = store_status(store)
            elif action == "index-inventory":
                with IntelStore(db_path, passphrase=passphrase, encrypt_on_save=args.encrypt) as store:
                    result = ingest_inventory(store, pathlib.Path(args.inventory_dir))
            elif action == "search-inventory":
                with IntelStore(db_path, passphrase=passphrase, read_only=True) as store:
                    result = search_inventory(store, args.query, verify_sources=not args.no_verify, limit=args.limit)
            elif action == "ingest":
                ingestors = {
                    "kev": ingest_kev,
                    "epss": ingest_epss,
                    "nvd": ingest_nvd,
                    "osv": ingest_osv,
                    "stix": ingest_stix,
                }
                with IntelStore(db_path, passphrase=passphrase, encrypt_on_save=args.encrypt) as store:
                    result = ingestors[args.source_type](store, pathlib.Path(args.input), incremental=not args.full)
            elif action == "enrich":
                doc = load_assessment(pathlib.Path(args.input))
                with IntelStore(db_path, passphrase=passphrase, read_only=True) as store:
                    result = enrich_assessment(store, doc, overwrite=args.overwrite)
                errors = schema_errors(doc)
                if errors:
                    raise ValueError("Assessment enriquecido incompatible con schema 1.1: " + ", ".join(errors[:20]))
                out_path = pathlib.Path(args.output)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                result["output"] = str(out_path)
            elif action == "refresh":
                candidates: dict[str, pathlib.Path] = {}
                if args.catalog_dir:
                    candidates.update(discover_catalog_files(pathlib.Path(args.catalog_dir)))
                for stype in ("kev", "epss", "nvd", "osv", "stix"):
                    val = getattr(args, stype)
                    if val:
                        candidates[stype] = pathlib.Path(val)
                if not candidates:
                    ws_cfg = resolve_workspace()
                    if ws_cfg is not None and ws_cfg.library.is_dir():
                        candidates.update(discover_catalog_files(ws_cfg.library))
                if not candidates:
                    print("Error: indica --catalog-dir o al menos uno de --kev, --epss, --nvd, --osv, --stix.", file=sys.stderr)
                    return 2
                result = refresh_catalogs(
                    db_path,
                    candidates,
                    dry_run=args.dry_run,
                    incremental=not args.full,
                    passphrase=passphrase,
                    encrypt_on_save=args.encrypt,
                )
            else:
                with IntelStore(db_path, passphrase=passphrase, read_only=True) as store:
                    result = lookup_indicator(store, args.query, limit=args.limit)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, EncryptionError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.command == "handoff":
        try:
            passphrase = resolve_passphrase(env_var=args.passphrase_env)
            target = pathlib.Path(args.path)
            action = args.handoff_action
            if action == "write":
                payload = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8-sig"))
                result = write_handoff(
                    target,
                    args.case_id,
                    payload,
                    expected_revision=args.expected_revision,
                    retention_days=args.retention_days,
                    passphrase=passphrase,
                    encrypt=args.encrypt,
                )
            elif action == "read":
                result = read_handoff(target, args.case_id, passphrase=passphrase)
            elif action == "inspect":
                result = inspect_handoff(target, args.case_id, passphrase=passphrase)
            else:
                result = purge_handoff(target, args.case_id, expected_revision=args.expected_revision, confirm_purge=args.confirm, passphrase=passphrase)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, EncryptionError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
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
        expected = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        actual = _manifest(case)
        mismatches = [(entry["path"], entry["sha256"]) for entry in expected.get("files", []) if next((item["sha256"] for item in actual["files"] if item["path"] == entry["path"]), None) != entry["sha256"]]
        expected_paths = {entry["path"] for entry in expected.get("files", [])}
        actual_paths = {entry["path"] for entry in actual["files"]}
        mismatches.extend((path, "missing-or-new") for path in sorted(expected_paths ^ actual_paths))
        print(json.dumps({"status": "verified" if not mismatches else "mismatch", "mismatches": mismatches, "execution_allowed": False}, ensure_ascii=False))
        return 0 if not mismatches else 1
    try:
        if args.command == "legacy":
            from ..legacy_reporting import (
                add_chat_history,
                generate_assessment,
                validate_assessment,
                verify_manifest,
            )
            from ..legacy_reporting import create_manifest as create_legacy_manifest
            if args.action == "generate":
                if not args.input or not args.output:
                    raise ValueError("generate requiere input y --output")
                result = generate_assessment(args.input, args.output, input_format=args.input_format, classification=args.classification, environment=args.environment, max_records=args.max_records, root=args.root)
            elif args.action == "manifest-create":
                result = create_legacy_manifest(args.root, args.manifest, args.classification)
            elif args.action == "manifest-verify":
                result = verify_manifest(args.root, args.manifest)
            elif args.action == "validate":
                if not args.input:
                    raise ValueError("validate requiere input")
                result = validate_assessment(args.input)
            else:
                if not args.root or not args.case_id or args.summary is None:
                    raise ValueError("chat-history requiere --root, --case-id y --summary")
                result = add_chat_history(args.root, args.case_id, args.summary, status=args.status, artifacts=args.artifact, sources=args.source, classification=args.classification)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result.get("status") not in {"failed", "invalid"} else 1
        if args.command == "diff":
            result = service.diff(pathlib.Path(args.previous), pathlib.Path(args.current))
            if args.output:
                output = pathlib.Path(args.output)
                if output.exists():
                    print("Error: el archivo de salida ya existe; no se sobrescribirá.", file=sys.stderr)
                    return 2
                output.parent.mkdir(parents=True, exist_ok=True)
                if args.format == "html":
                    write_diff_html(result, output, lang)
                    print(json.dumps({"status": "generated", "format": "html", "output": output.as_posix(), "counts": result["counts"], "human_review_required": True}, ensure_ascii=False, indent=2))
                    return 0
                output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "correlate":
            output = pathlib.Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            result = service.correlate(pathlib.Path(args.input))
            output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"status": "correlated", "output": output.as_posix(), "findings": len(result["findings"])}, ensure_ascii=False))
            return 0
        if args.command == "validate-refs":
            output = pathlib.Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            errors = service.validate_refs(pathlib.Path(args.input), [pathlib.Path(c) for c in args.catalog])
            payload = {"status": "validated" if not errors else "invalid", "errors": errors}
            output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(payload, ensure_ascii=False))
            return 0 if not errors else 1
        if args.command == "validate":
            validation_result = service.validate_path(pathlib.Path(args.input))
            print(json.dumps(validation_result.as_dict(), ensure_ascii=False))
            return 0 if validation_result.status == "valid" else 1
        if args.command == "report":
            doc = load_assessment(pathlib.Path(args.input))
            if getattr(args, "audience", None):
                visible, _ = filter_findings_for_audience(doc, args.audience)
                scoped = dict(doc)
                scoped["findings"] = visible
                body = render_audience_markdown_header(doc, args.audience, lang) + "\n" + markdown(scoped, lang)
            else:
                body = markdown(doc, lang)
            pathlib.Path(args.output).write_text(body, encoding="utf-8")
            return 0
        if args.command == "import":
            source = pathlib.Path(args.input)
            kind, doc, digest = service.import_path(source, args.format, args.max_records, args.profile)
            intel_summary = None
            if args.intel_db:
                passphrase = resolve_passphrase(env_var=args.passphrase_env)
                with IntelStore(pathlib.Path(args.intel_db), passphrase=passphrase, read_only=True) as store:
                    intel_summary = enrich_assessment(store, doc)
            errors = schema_errors(doc)
            if errors:
                raise ValueError("Assessment incompatible con schema 1.1: " + ", ".join(errors[:20]))
            pathlib.Path(args.output).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            payload = {"status": "imported", "format": kind, "findings": len(doc["findings"]), "sha256": digest}
            if intel_summary is not None:
                payload["intel_enrichment"] = intel_summary
            print(json.dumps(payload, ensure_ascii=False))
            return 0
        if args.command == "ssvc":
            doc = load_assessment(pathlib.Path(args.input))
            pol = load_policy(args.policy if args.policy else None)
            ssvc_summary = apply_ssvc_policy(doc, pol, overwrite=args.overwrite)
            errors = schema_errors(doc)
            if errors:
                raise ValueError("Assessment con SSVC/SLA incompatible con schema 1.1: " + ", ".join(errors[:20]))
            out_path = pathlib.Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            ssvc_summary["output"] = str(out_path)
            print(json.dumps(ssvc_summary, ensure_ascii=False, indent=2))
            return 0
        if args.command == "trends":
            from ..trends import aggregate_assessment_trends
            result = aggregate_assessment_trends(
                [pathlib.Path(item) for item in args.inputs],
                min_cases=args.min_cases,
            )
            if len(result["series"]) < args.min_cases:
                result["status"] = "insufficient-cases"
            if args.output:
                output = pathlib.Path(args.output)
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                result["output"] = output.as_posix()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "quick":
            ws_cfg = resolve_workspace()
            source = pathlib.Path(args.input)
            kind, doc, digest = service.import_path(source, args.format, args.max_records, args.profile)
            intel_summary = None
            intel_db_target = pathlib.Path(args.intel_db) if args.intel_db else (ws_cfg.intel_db if ws_cfg is not None and ws_cfg.intel_db.is_file() else None)
            if intel_db_target is not None:
                passphrase = resolve_passphrase(env_var=args.passphrase_env)
                with IntelStore(intel_db_target, passphrase=passphrase, read_only=True) as store:
                    intel_summary = enrich_assessment(store, doc)
            quick_ssvc_summary: dict[str, Any] | None = None
            if args.ssvc_policy or args.auto_ssvc:
                pol = load_policy(args.ssvc_policy if args.ssvc_policy else None)
                quick_ssvc_summary = apply_ssvc_policy(doc, pol, overwrite=args.ssvc_overwrite)
            errors = schema_errors(doc)
            if errors:
                raise ValueError("Assessment incompatible con schema 1.1: " + ", ".join(errors[:20]))
            output = pathlib.Path(args.output) if args.output else (ws_cfg.results if ws_cfg is not None else pathlib.Path("loto-resultados"))
            output.mkdir(parents=True, exist_ok=True)
            (output / "assessment.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            (output / "report.md").write_text(markdown(doc, lang), encoding="utf-8")
            html_report(doc, output / "dashboard.html", lang, graph_href="graph/graph.html")
            graph_summary = write_graph(doc, output / "graph", lang=lang)
            payload = {
                "status": "generated",
                "output": str(output),
                "format": kind,
                "findings": len(doc["findings"]),
                "graph": graph_summary,
                "network_used": False,
            }
            if intel_summary is not None:
                payload["intel_enrichment"] = intel_summary
            if quick_ssvc_summary is not None:
                payload["ssvc_summary"] = quick_ssvc_summary
            print(json.dumps(payload, ensure_ascii=False))
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    main()
