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
    findings = doc.get("findings") if isinstance(doc.get("findings"), list) else []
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
    return payload


def _tool_case_inspect(arguments: Mapping[str, Any], root: pathlib.Path | None) -> dict[str, Any]:
    case_path = _resolve_path(str(arguments.get("case_directory", "")), root)
    result = inspect_case(case_path)
    result["case_directory"] = case_path.as_posix()
    result["read_only"] = True
    result["network_used"] = False
    return result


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
)

_HANDLERS: dict[str, ToolHandler] = {
    "loto_validate": _tool_validate,
    "loto_import": _tool_import,
    "loto_intel_lookup": _tool_intel_lookup,
    "loto_rule_validate": _tool_rule_validate,
    "loto_graph": _tool_graph,
    "loto_case_inspect": _tool_case_inspect,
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
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "loto-mcp", "version": __version__},
                "instructions": (
                    "Servidor MCP local y de solo lectura de Agente Ciberseguridad Loto. "
                    "Todas las herramientas operan offline sobre archivos locales sin modificar el disco ni usar red."
                ),
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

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
