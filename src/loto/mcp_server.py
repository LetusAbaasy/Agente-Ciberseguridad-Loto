"""Servidor MCP ligero por stdio con herramientas locales de solo lectura para Loto."""
from __future__ import annotations

import json
import pathlib
import sys
from collections.abc import Callable, Mapping
from typing import Any, TextIO

from . import __version__
from .application import AssessmentService
from .cases import inspect_case
from .crypto_store import DEFAULT_ENV_VAR, resolve_passphrase
from .graph import build_graph, mermaid
from .intel import DEFAULT_DB_PATH, IntelStore, lookup_indicator
from .parsers import SUPPORTED_FORMATS
from .profiles import PROFILES
from .rules import FORMATS as RULE_FORMATS
from .rules import validate as validate_rule

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

_READ_ONLY_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def _resolve_path(raw_path: str, root: pathlib.Path | None = None) -> pathlib.Path:
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError("La ruta debe ser una cadena no vacía.")
    candidate = pathlib.Path(raw_path)
    if root is not None:
        base = root.resolve()
        resolved = (base / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()
        try:
            resolved.relative_to(base)
        except ValueError as exc:
            raise ValueError(f"Ruta fuera del directorio raíz permitido ({base.as_posix()}): {raw_path}") from exc
        return resolved
    return candidate.resolve()


def _tool_validate(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    path = _resolve_path(str(arguments.get("path", "")), root)
    result = AssessmentService().validate_path(path).as_dict()
    result["path"] = path.as_posix()
    result["read_only"] = True
    result["network_used"] = False
    return result


def _tool_import(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    path = _resolve_path(str(arguments.get("path", "")), root)
    input_format = str(arguments.get("format", "auto")).strip().lower()
    if input_format not in SUPPORTED_FORMATS:
        raise ValueError(f"Formato no soportado: {input_format}")
    max_records = int(arguments.get("max_records", 50_000))
    if not 1 <= max_records <= 50_000:
        raise ValueError("max_records debe estar entre 1 y 50000.")
    profile = str(arguments.get("profile", "fast-triage"))
    if profile not in PROFILES:
        raise ValueError(f"Perfil no soportado: {profile}")
    include_assessment = bool(arguments.get("include_assessment", False))
    max_findings = max(0, int(arguments.get("max_findings", 25)))

    service = AssessmentService()
    kind, doc, digest = service.import_path(path, input_format, max_records, profile)
    validation = service.validate(doc).as_dict()
    raw_findings = doc.get("findings")
    findings: list[Any] = raw_findings if isinstance(raw_findings, list) else []
    payload: dict[str, Any] = {
        "status": "imported-preview",
        "path": path.as_posix(),
        "format": kind,
        "profile": profile,
        "sha256": digest,
        "findings_count": len(findings),
        "validation": validation,
        "read_only": True,
        "written_to_disk": False,
        "network_used": False,
    }
    if include_assessment:
        payload["assessment"] = doc
    elif max_findings > 0:
        payload["findings_preview"] = findings[:max_findings]
        payload["findings_truncated"] = len(findings) > max_findings
    return payload


def _tool_intel_lookup(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    query = str(arguments.get("query", "")).strip()
    if not query:
        raise ValueError("El parámetro 'query' es obligatorio.")
    db_raw = str(arguments.get("db", DEFAULT_DB_PATH))
    db_path = _resolve_path(db_raw, root)
    limit = int(arguments.get("limit", 25))
    if limit <= 0:
        raise ValueError("limit debe ser mayor que 0.")
    passphrase_env = str(arguments.get("passphrase_env", DEFAULT_ENV_VAR))
    passphrase = resolve_passphrase(env_var=passphrase_env)
    with IntelStore(db_path, passphrase=passphrase, read_only=True) as store:
        result = lookup_indicator(store, query, limit=limit)
    result["db"] = db_path.as_posix()
    result["read_only"] = True
    result["network_used"] = False
    return result


def _tool_rule_validate(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    rule_format = str(arguments.get("format", "")).strip().lower()
    if rule_format not in RULE_FORMATS:
        raise ValueError(f"Formato de regla no soportado: {rule_format}")
    rule_path_raw = arguments.get("path")
    rule_content = arguments.get("content")
    if not rule_path_raw and rule_content is None:
        raise ValueError("Indica 'path' o 'content' para validar la regla.")
    resolved_path: pathlib.Path | None = None
    if rule_path_raw:
        resolved_path = _resolve_path(str(rule_path_raw), root)
        text = resolved_path.read_text(encoding="utf-8")
    else:
        text = str(rule_content)
    fixtures_raw = arguments.get("fixtures")
    fixtures_path = _resolve_path(str(fixtures_raw), root) if fixtures_raw else None
    result = validate_rule(rule_format, text, fixtures=fixtures_path)
    if resolved_path is not None:
        result["path"] = resolved_path.as_posix()
    result["read_only"] = True
    result["network_used"] = False
    return result


def _tool_graph(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    path = _resolve_path(str(arguments.get("path", "")), root)
    include_mermaid = bool(arguments.get("include_mermaid", False))
    include_plantuml = bool(arguments.get("include_plantuml", False))
    plantuml_diagram = str(arguments.get("plantuml_diagram", "component")).strip().lower()
    doc = AssessmentService().load(path)
    graph_data = build_graph(doc)
    payload: dict[str, Any] = {
        "status": "generated-in-memory",
        "path": path.as_posix(),
        "graph": graph_data,
        "read_only": True,
        "written_to_disk": False,
        "network_used": False,
    }
    if include_mermaid:
        payload["mermaid"] = mermaid(graph_data)
    if include_plantuml:
        from .graph_export import export_plantuml
        payload["plantuml"] = export_plantuml(graph_data, diagram=plantuml_diagram if plantuml_diagram in {"component", "sequence"} else "component")
    return payload


def _tool_case_inspect(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    case_path = _resolve_path(str(arguments.get("case_directory", "")), root)
    result = inspect_case(case_path)
    result["case_directory"] = case_path.as_posix()
    result["read_only"] = True
    result["network_used"] = False
    return result


def _tool_charts(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    from .charts import render_assessment_charts

    path = _resolve_path(str(arguments.get("path", "")), root)
    lang = "en" if str(arguments.get("lang", "es")).lower() == "en" else "es"
    doc = AssessmentService().load(path)
    charts = render_assessment_charts(doc, lang=lang)
    return {
        "status": "generated-in-memory",
        "path": path.as_posix(),
        "lang": lang,
        "charts": charts,
        "chart_names": sorted(charts.keys()),
        "read_only": True,
        "written_to_disk": False,
        "network_used": False,
    }


def _tool_diff(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    from .exports import diff_assessments

    baseline_path = _resolve_path(str(arguments.get("baseline_path", "")), root)
    current_path = _resolve_path(str(arguments.get("current_path", "")), root)
    service = AssessmentService()
    baseline = service.load(baseline_path)
    current = service.load(current_path)
    result = diff_assessments(current, baseline)
    result["baseline_path"] = baseline_path.as_posix()
    result["current_path"] = current_path.as_posix()
    result["read_only"] = True
    result["network_used"] = False
    return result


def _tool_ssvc_evaluate(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    import copy

    from .ssvc import apply_ssvc_policy, load_policy

    path = _resolve_path(str(arguments.get("path", "")), root)
    policy_raw = arguments.get("policy_path")
    policy_path = _resolve_path(str(policy_raw), root) if policy_raw else None
    overwrite = bool(arguments.get("overwrite", False))
    include_assessment = bool(arguments.get("include_assessment", False))

    doc = copy.deepcopy(AssessmentService().load(path))
    policy = load_policy(policy_path)
    summary = apply_ssvc_policy(doc, policy, overwrite=overwrite)
    payload: dict[str, Any] = {
        "status": "evaluated-in-memory",
        "path": path.as_posix(),
        "policy_path": policy_path.as_posix() if policy_path else None,
        "summary": summary,
        "read_only": True,
        "written_to_disk": False,
        "network_used": False,
    }
    if include_assessment:
        payload["assessment"] = doc
    return payload


def _tool_sanitize_preview(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    from .sanitize import sanitize_assessment, sanitize_text

    path_raw = arguments.get("path")
    text_raw = arguments.get("text")
    if not path_raw and text_raw is None:
        raise ValueError("Indica 'path' o 'text' para previsualizar la sanitización.")
    redact_emails = bool(arguments.get("redact_emails", True))
    redact_private_ips = bool(arguments.get("redact_private_ips", True))
    redact_secrets = bool(arguments.get("redact_secrets", True))
    include_output = bool(arguments.get("include_output", True))

    if path_raw:
        path = _resolve_path(str(path_raw), root)
        if path.suffix.lower() == ".json":
            doc = AssessmentService().load(path)
            sanitized, counts = sanitize_assessment(
                doc,
                redact_emails=redact_emails,
                redact_private_ips=redact_private_ips,
                redact_secrets=redact_secrets,
            )
            payload: dict[str, Any] = {
                "status": "sanitized-preview",
                "path": path.as_posix(),
                "mode": "assessment-json",
                "redactions": counts,
                "total_redactions": sum(counts.values()),
                "read_only": True,
                "written_to_disk": False,
                "network_used": False,
            }
            if include_output:
                payload["sanitized_assessment"] = sanitized
            return payload
        raw_text = path.read_text(encoding="utf-8")
        resolved_label: str | None = path.as_posix()
    else:
        raw_text = str(text_raw)
        resolved_label = None

    clean_text, counts = sanitize_text(
        raw_text,
        redact_emails=redact_emails,
        redact_private_ips=redact_private_ips,
        redact_secrets=redact_secrets,
    )
    payload = {
        "status": "sanitized-preview",
        "mode": "text",
        "redactions": counts,
        "total_redactions": sum(counts.values()),
        "read_only": True,
        "written_to_disk": False,
        "network_used": False,
    }
    if resolved_label is not None:
        payload["path"] = resolved_label
    if include_output:
        payload["sanitized_text"] = clean_text
    return payload


def _tool_trends(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    paths_raw = arguments.get("paths")
    if not isinstance(paths_raw, list) or not paths_raw:
        raise ValueError("El parámetro 'paths' debe contener al menos una ruta.")
    paths = [_resolve_path(str(raw), root) for raw in paths_raw]
    from .trends import aggregate_assessment_trends
    return aggregate_assessment_trends(paths, min_cases=int(arguments.get("min_cases", 1)))


ToolHandler = Callable[[Mapping[str, Any], pathlib.Path | None], dict[str, Any]]

TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "loto_validate",
        "title": "Validar assessment Loto",
        "description": "Valida en modo solo lectura un archivo assessment.json local contra el esquema 1.1.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo assessment.json."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_import",
        "title": "Importar entrada local (solo lectura)",
        "description": "Normaliza en memoria un archivo local (SARIF, Trivy con Misconfigurations/Secrets redactados/Licenses, Nuclei JSONL, EML/MIME multiparte y DFIR nativo: pcap, pdf, docx, forensic_image, memory_dump, proprietary, etc.) a assessment 1.1 sin escribir en disco.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo de entrada."},
                "format": {
                    "type": "string",
                    "enum": sorted(SUPPORTED_FORMATS),
                    "default": "auto",
                    "description": "Formato de entrada o 'auto' para detección automática (incluye DFIR nativo: pcap, pdf, docx, forensic_image, memory_dump, proprietary y email MIME multiparte).",
                },
                "max_records": {"type": "integer", "minimum": 1, "default": 50000},
                "profile": {
                    "type": "string",
                    "enum": sorted(PROFILES),
                    "default": "fast-triage",
                },
                "include_assessment": {
                    "type": "boolean",
                    "default": False,
                    "description": "Incluir el documento assessment completo en la respuesta.",
                },
                "max_findings": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 25,
                    "description": "Máximo de hallazgos en findings_preview cuando include_assessment es false.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_intel_lookup",
        "title": "Consulta offline en loto intel",
        "description": "Consulta cruzada de solo lectura en la base local SQLite/FTS5 de loto intel por CVE, CPE, técnica ATT&CK, OSV o texto.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Indicador, CVE, CPE, ID ATT&CK, OSV o texto a consultar."},
                "db": {
                    "type": "string",
                    "default": str(DEFAULT_DB_PATH),
                    "description": "Ruta a la base local SQLite/FTS5 de loto intel.",
                },
                "limit": {"type": "integer", "minimum": 1, "default": 25},
                "passphrase_env": {
                    "type": "string",
                    "default": DEFAULT_ENV_VAR,
                    "description": "Variable de entorno con la clave si la base está cifrada (LOTOENC1).",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_rule_validate",
        "title": "Validar regla defensiva",
        "description": "Valida sintáctica y semánticamente una regla defensiva (Sigma, YARA, Suricata, etc.) desde un archivo local o contenido inline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "format": {"type": "string", "enum": sorted(RULE_FORMATS)},
                "path": {"type": "string", "description": "Ruta local al archivo de regla."},
                "content": {"type": "string", "description": "Contenido de la regla cuando no se especifica path."},
                "fixtures": {"type": "string", "description": "Ruta opcional a un archivo JSON de fixtures positivos/benignos."},
            },
            "required": ["format"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_graph",
        "title": "Generar Attack Path Graph (en memoria)",
        "description": "Construye en memoria el grafo de rutas de ataque (nodos, aristas, métricas y choke points) a partir de un assessment.json sin escribir en disco.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo assessment.json."},
                "include_mermaid": {
                    "type": "boolean",
                    "default": False,
                    "description": "Incluir la representación Mermaid del grafo.",
                },
                "include_plantuml": {
                    "type": "boolean",
                    "default": False,
                    "description": "Incluir UML textual PlantUML formal.",
                },
                "plantuml_diagram": {
                    "type": "string",
                    "enum": ["component", "sequence"],
                    "default": "component",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_case_inspect",
        "title": "Inspeccionar caso local Loto",
        "description": "Inspecciona en modo solo lectura un directorio de caso Loto y verifica su manifiesto de integridad.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_directory": {"type": "string", "description": "Ruta local al directorio del caso."},
            },
            "required": ["case_directory"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_charts",
        "title": "Generar gráficas SVG offline (en memoria)",
        "description": "Genera en memoria gráficas SVG offline (barras de severidad, mapa de calor Activo × Severidad, dispersión CVSS/EPSS, embudo de triage y Pareto CWE) desde un assessment.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo assessment.json."},
                "lang": {"type": "string", "enum": ["es", "en"], "default": "es"},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_diff",
        "title": "Comparar dos assessments locales (solo lectura)",
        "description": "Compara un assessment base y uno actual para devolver hallazgos agregados, eliminados, modificados y sin cambios.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_path": {"type": "string", "description": "Ruta local al assessment base (.json)."},
                "current_path": {"type": "string", "description": "Ruta local al assessment actual (.json)."},
            },
            "required": ["baseline_path", "current_path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_ssvc_evaluate",
        "title": "Evaluar prioridades SSVC/SLA (solo lectura)",
        "description": "Aplica en memoria una política SSVC/SLA (YAML/JSON) a un assessment.json sin escribir en disco.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo assessment.json."},
                "policy_path": {"type": "string", "description": "Ruta opcional a una política SSVC YAML/JSON."},
                "overwrite": {"type": "boolean", "default": False},
                "include_assessment": {"type": "boolean", "default": False},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_sanitize_preview",
        "title": "Previsualizar sanitización de secretos/PII (solo lectura)",
        "description": "Enmascara en memoria secretos, tokens, correos e IPs privadas en un assessment.json o texto plano sin escribir en disco.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo (.json o texto)."},
                "text": {"type": "string", "description": "Texto plano cuando no se especifica path."},
                "redact_emails": {"type": "boolean", "default": True},
                "redact_private_ips": {"type": "boolean", "default": True},
                "redact_secrets": {"type": "boolean", "default": True},
                "include_output": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_trends",
        "title": "Analítica agregada de tendencias",
        "description": "Agrega severidad, estado y CWE entre assessments locales sin conservar IDs individuales, usuarios ni activos.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Rutas locales a assessments JSON.",
                },
                "min_cases": {"type": "integer", "minimum": 1, "default": 1},
            },
            "required": ["paths"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_ssvc",
        "title": "Evaluar prioridades SSVC/SLA (alias)",
        "description": "Alias corto de loto_ssvc_evaluate: aplica en memoria una política SSVC/SLA (YAML/JSON) a un assessment.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo assessment.json."},
                "policy_path": {"type": "string", "description": "Ruta opcional a una política SSVC YAML/JSON."},
                "overwrite": {"type": "boolean", "default": False},
                "include_assessment": {"type": "boolean", "default": False},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "loto_intel_enrich",
        "title": "Enriquecer assessment con loto intel (solo lectura)",
        "description": "Correlaciona en memoria los hallazgos de un assessment.json contra la base local SQLite/FTS5 (KEV, EPSS, NVD, OSV, STIX) sin escribir en disco.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Ruta local al archivo assessment.json."},
                "db": {"type": "string", "default": str(DEFAULT_DB_PATH)},
                "passphrase_env": {"type": "string", "default": DEFAULT_ENV_VAR},
                "include_assessment": {"type": "boolean", "default": False},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
    },
)


def _tool_intel_enrich(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    import copy

    from .intel import enrich_assessment

    path = _resolve_path(str(arguments.get("path", "")), root)
    db_raw = str(arguments.get("db", DEFAULT_DB_PATH))
    db_path = _resolve_path(db_raw, root)
    passphrase_env = str(arguments.get("passphrase_env", DEFAULT_ENV_VAR))
    passphrase = resolve_passphrase(env_var=passphrase_env)
    include_assessment = bool(arguments.get("include_assessment", False))
    doc = copy.deepcopy(AssessmentService().load(path))
    with IntelStore(db_path, passphrase=passphrase, read_only=True) as store:
        summary = enrich_assessment(store, doc)
    payload: dict[str, Any] = {
        "status": "enriched-in-memory",
        "path": path.as_posix(),
        "db": db_path.as_posix(),
        "summary": summary,
        "read_only": True,
        "written_to_disk": False,
        "network_used": False,
    }
    if include_assessment:
        payload["assessment"] = doc
    return payload


PROMPTS: tuple[dict[str, Any], ...] = (
    {
        "name": "triage_executive",
        "description": "Plantilla ejecutiva para priorizar hallazgos críticos según SSVC, KEV y SLA.",
        "arguments": [
            {"name": "assessment_path", "description": "Ruta local al assessment.json", "required": True},
            {"name": "audience", "description": "executive | soc | dev | auditor", "required": False},
        ],
    },
    {
        "name": "audit_vex_review",
        "description": "Revisión de auditoría y trazabilidad para justificaciones VEX (not_affected / fixed).",
        "arguments": [
            {"name": "assessment_path", "description": "Ruta local al assessment.json", "required": True},
        ],
    },
    {
        "name": "detection_engineering",
        "description": "Plantilla para validar, transpilar (KQL/SPL/YARA-L/EQL) y probar reglas Sigma/YARA/Suricata.",
        "arguments": [
            {"name": "rule_path", "description": "Ruta local a la regla defensiva", "required": True},
            {"name": "target", "description": "kql | spl | yara-l | eql", "required": False},
        ],
    },
)


def _list_resources(root: pathlib.Path | None) -> list[dict[str, Any]]:
    if root is None or not root.is_dir():
        return []
    resources: list[dict[str, Any]] = []
    allowed_ext = {".json", ".md", ".html", ".svg", ".yaml", ".yml", ".xml"}
    for entry in sorted(root.iterdir()):
        if not entry.is_file() or entry.is_symlink() or entry.suffix.lower() not in allowed_ext:
            continue
        mime = "application/json" if entry.suffix.lower() == ".json" else "text/plain"
        if entry.suffix.lower() == ".html":
            mime = "text/html"
        elif entry.suffix.lower() == ".svg":
            mime = "image/svg+xml"
        resources.append(
            {
                "uri": f"loto://case/{entry.name}",
                "name": entry.name,
                "description": f"Artefacto local del caso ({entry.suffix.lower().lstrip('.')})",
                "mimeType": mime,
            }
        )
    return resources[:100]


def _read_resource(uri: str, root: pathlib.Path | None) -> dict[str, Any]:
    prefix = "loto://case/"
    if not uri.startswith(prefix):
        raise ValueError(f"URI de recurso no soportada: {uri}")
    rel_name = uri[len(prefix) :]
    if "/" in rel_name or "\\" in rel_name or ".." in rel_name or not rel_name:
        raise ValueError(f"Nombre de recurso inválido: {rel_name}")
    if root is None:
        raise ValueError("No hay directorio raíz configurado para exponer MCP Resources.")
    target = _resolve_path(rel_name, root)
    if not target.is_file():
        raise ValueError(f"Recurso no encontrado: {uri}")
    text = target.read_text(encoding="utf-8", errors="replace")
    mime = "application/json" if target.suffix.lower() == ".json" else "text/plain"
    return {"contents": [{"uri": uri, "mimeType": mime, "text": text}]}


def _get_prompt(name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    if name == "triage_executive":
        path = str(arguments.get("assessment_path", "assessment.json"))
        audience = str(arguments.get("audience", "executive"))
        return {
            "description": "Triaje ejecutivo offline de hallazgos Loto",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": (
                            f"Analiza el archivo {path} con enfoque {audience}. "
                            "Ejecuta loto_validate y loto_ssvc, resume riesgos críticos por SLA y propón 3 acciones prioritarias."
                        ),
                    },
                }
            ],
        }
    if name == "audit_vex_review":
        path = str(arguments.get("assessment_path", "assessment.json"))
        return {
            "description": "Auditoría de justificaciones VEX",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": (
                            f"Revisa {path} validando evidencia e historial de supresiones VEX. "
                            "Lista cualquier hallazgo suprimido sin justificación suficiente o con vencimiento próximo."
                        ),
                    },
                }
            ],
        }
    if name == "detection_engineering":
        rule_path = str(arguments.get("rule_path", "rule.yml"))
        target = str(arguments.get("target", "kql"))
        return {
            "description": "Validación y transpilación de regla defensiva",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": (
                            f"Valida la regla {rule_path} con loto_rule_validate, identifica falsos positivos potenciales "
                            f"y prepara una versión transpilada a {target}."
                        ),
                    },
                }
            ],
        }
    raise ValueError(f"Prompt desconocido: {name}")


_HANDLERS: dict[str, ToolHandler] = {
    "loto_validate": _tool_validate,
    "loto_import": _tool_import,
    "loto_intel_lookup": _tool_intel_lookup,
    "loto_intel_enrich": _tool_intel_enrich,
    "loto_rule_validate": _tool_rule_validate,
    "loto_graph": _tool_graph,
    "loto_case_inspect": _tool_case_inspect,
    "loto_charts": _tool_charts,
    "loto_diff": _tool_diff,
    "loto_ssvc": _tool_ssvc_evaluate,
    "loto_ssvc_evaluate": _tool_ssvc_evaluate,
    "loto_sanitize_preview": _tool_sanitize_preview,
    "loto_trends": _tool_trends,
}


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def handle_message(message: Any, *, root: pathlib.Path | None = None) -> dict[str, Any] | None:
    """Procesa un único mensaje JSON-RPC 2.0 MCP; devuelve None para notificaciones."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid Request")
    req_id = message.get("id")
    has_id = "id" in message
    method = message.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(req_id if has_id else None, -32600, "Invalid Request")

    # Las notificaciones no tienen id y nunca llevan respuesta.
    if not has_id:
        return None

    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")

    if method == "initialize":
        requested_version = params.get("protocolVersion")
        negotiated = (
            requested_version
            if isinstance(requested_version, str) and requested_version in SUPPORTED_PROTOCOL_VERSIONS
            else DEFAULT_PROTOCOL_VERSION
        )
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"listChanged": False, "subscribe": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {"name": "loto-mcp", "version": __version__},
                "instructions": (
                    "Servidor MCP local y de solo lectura de Agente Ciberseguridad Loto. "
                    "Expone herramientas, Resources del caso y Prompts reutilizables offline sin usar red."
                ),
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "resources/list":
        return _jsonrpc_result(req_id, {"resources": _list_resources(root)})

    if method == "resources/read":
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri:
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'uri' is required")
        try:
            return _jsonrpc_result(req_id, _read_resource(uri, root))
        except Exception as exc:
            return _jsonrpc_error(req_id, -32002, str(exc))

    if method == "prompts/list":
        return _jsonrpc_result(req_id, {"prompts": list(PROMPTS)})

    if method == "prompts/get":
        p_name = params.get("name")
        p_args = params.get("arguments", {})
        if not isinstance(p_name, str) or not p_name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' is required")
        if not isinstance(p_args, Mapping):
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")
        try:
            return _jsonrpc_result(req_id, _get_prompt(p_name, p_args))
        except Exception as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": list(TOOLS)})

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or tool_name not in _HANDLERS:
            return _jsonrpc_error(req_id, -32602, f"Herramienta desconocida: {tool_name}")
        if not isinstance(arguments, Mapping):
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")
        try:
            payload = _HANDLERS[tool_name](arguments, root)
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                    "structuredContent": payload,
                    "isError": False,
                },
            )
        except Exception as exc:
            error_payload = {
                "status": "error",
                "tool": tool_name,
                "error": str(exc),
                "read_only": True,
                "network_used": False,
            }
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(error_payload, ensure_ascii=False, indent=2)}],
                    "structuredContent": error_payload,
                    "isError": True,
                },
            )

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    *,
    root: pathlib.Path | None = None,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
) -> int:
    """Ejecuta el bucle principal del servidor MCP sobre stdio (JSON-RPC delimitado por líneas)."""
    instream = input_stream if input_stream is not None else sys.stdin
    outstream = output_stream if output_stream is not None else sys.stdout
    resolved_root = root.resolve() if root is not None else None
    if resolved_root is not None and not resolved_root.is_dir():
        raise ValueError(f"El directorio raíz MCP no existe: {resolved_root}")

    for raw_line in instream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            response: dict[str, Any] | None = _jsonrpc_error(None, -32700, f"Parse error: {exc.msg}")
        else:
            response = handle_message(message, root=resolved_root)
        if response is not None:
            outstream.write(json.dumps(response, ensure_ascii=False) + "\n")
            outstream.flush()
    return 0


def serve_http(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    root: pathlib.Path | None = None,
    auth_token: str | None = None,
) -> int:
    """Transporte opcional Streamable HTTP (JSON-RPC POST /mcp y GET /healthz)."""
    import hmac
    import http.server
    import uuid

    resolved_root = root.resolve() if root is not None else None
    if resolved_root is not None and not resolved_root.is_dir():
        raise ValueError(f"El directorio raíz MCP no existe: {resolved_root}")

    class _McpHTTPHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, body: dict[str, Any], session_id: str | None = None) -> None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            if not auth_token:
                return True
            header = self.headers.get("Authorization", "")
            expected = f"Bearer {auth_token}"
            return hmac.compare_digest(header, expected)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "server": "loto-mcp", "version": __version__})
                return
            self._send_json(404, {"error": "Not Found"})

        def do_POST(self) -> None:
            if not self._authorized():
                self._send_json(401, _jsonrpc_error(None, -32001, "Unauthorized"))
                return
            if self.path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not Found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, _jsonrpc_error(None, -32700, "Invalid Content-Length"))
                return
            if length <= 0 or length > 10_000_000:
                self._send_json(400, _jsonrpc_error(None, -32600, "Invalid request body length"))
                return
            raw = self.rfile.read(length)
            try:
                message = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, _jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                return
            session_id = self.headers.get("Mcp-Session-Id") or uuid.uuid4().hex
            response = handle_message(message, root=resolved_root)
            if response is None:
                self.send_response(202)
                self.send_header("Mcp-Session-Id", session_id)
                self.end_headers()
                return
            self._send_json(200, response, session_id=session_id)

    server = http.server.ThreadingHTTPServer((host, int(port)), _McpHTTPHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0
