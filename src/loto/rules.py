"""Generación declarativa, validación estructural/esquema y pruebas offline de reglas defensivas."""
from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import re
import uuid
from typing import Any

FORMATS = {"sigma", "yara", "suricata"}

_SIGMA_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
_SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
_SURICATA_ACTIONS = {"alert", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth", "pass"}
_SURICATA_FLOW_KEYWORDS = {
    "to_client", "to_server", "from_client", "from_server",
    "established", "not_established", "stateless", "only_stream", "no_stream",
    "only_frag", "no_frag",
}
_YARA_KEYWORDS = {
    "all", "and", "any", "ascii", "at", "base64", "base64wide", "condition",
    "contains", "endswith", "entrypoint", "false", "filesize", "for", "fullword",
    "global", "icontains", "iendswith", "iequals", "in", "include", "import",
    "istartswith", "matches", "meta", "nocase", "not", "of", "or", "private",
    "rule", "startswith", "strings", "them", "true", "wide", "xor", "defined",
}
_INCOMPLETE_MARKERS = (
    "TO" + "DO", "T" + "BD", "FIX" + "ME", "CHANGE" + "ME", "REPLACE" + "_ME", "RULE" + "_VALUE",
)
_MARKER_RE = re.compile(r"\b(?:" + "|".join(_INCOMPLETE_MARKERS) + r")\b", re.IGNORECASE)
_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_URL_RE = re.compile(r"\bhttps?://[A-Za-z0-9.-]+(?::\d+)?(?:/[^\s\"'<>)]*)?", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|gov|edu|mil|info|biz|co|me|xyz|top|ru|cn|uk|de|fr|es|br|local|internal|corp)\b",
    re.IGNORECASE,
)
_SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b", re.IGNORECASE)
_SHA1_RE = re.compile(r"\b[0-9a-f]{40}\b", re.IGNORECASE)
_MD5_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_EXEC_RE = re.compile(
    r"\b[A-Za-z0-9_.-]+\.(?:exe|dll|ps1|psm1|bat|cmd|vbs|js|hta|scr|msi|sh|py|elf|so)\b",
    re.IGNORECASE,
)
_IGNORED_DOMAINS = {"github.com", "www.first.org", "attack.mitre.org", "example.com"}


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")[:60] or "loto_rule"


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'"{escaped}"'


def _yara_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


def _suricata_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;").replace("\n", " ").replace("\r", " ")


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in values:
        cleaned = item.strip()
        key = cleaned.casefold()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


def _normalize_severity(value: str | None) -> str:
    raw = str(value or "medium").strip().lower()
    if raw in ("critical", "high", "medium", "low"):
        return raw
    if raw in ("info", "informational", "none"):
        return "low"
    return "medium"


def _infer_logsource(indicators: dict[str, list[str]], text: str) -> dict[str, str]:
    lowered = text.lower()
    if indicators["urls"] or any(k in lowered for k in ("http", "web ", "proxy", "user-agent", "uri")):
        return {"category": "proxy"}
    if indicators["domains"] and any(k in lowered for k in ("dns", "query", "domain", "c2")):
        return {"category": "dns"}
    if indicators["ips"]:
        return {"category": "network_connection"}
    if indicators["hashes"]:
        return {"category": "file_event"}
    if indicators["executables"]:
        return {"category": "process_creation"}
    if indicators["domains"]:
        return {"category": "dns"}
    return {"category": "process_creation"}


def extract_finding_context(finding: dict[str, Any]) -> dict[str, Any]:
    """Extrae indicadores observables, logsource inferido y técnicas ATT&CK de un hallazgo."""
    finding_id = str(finding.get("finding_id") or "FINDING-UNKNOWN")
    title = str(finding.get("title") or "Loto defensive candidate").strip()
    severity = _normalize_severity(finding.get("severity"))
    raw_reporting = finding.get("reporting")
    reporting: dict[str, Any] = raw_reporting if isinstance(raw_reporting, dict) else {}
    raw_tech = reporting.get("technical_analysis")
    tech_analysis: dict[str, Any] = raw_tech if isinstance(raw_tech, dict) else {}
    description = str(tech_analysis.get("description") or "").strip()

    text_parts: list[str] = [title]
    if description:
        text_parts.append(description)
    for key in ("facts", "aliases", "inferences", "recommendations"):
        raw = finding.get(key)
        if isinstance(raw, list):
            for entry in raw:
                if isinstance(entry, str):
                    text_parts.append(entry)
                elif isinstance(entry, dict):
                    text_parts.append(json.dumps(entry, ensure_ascii=False))
        elif isinstance(raw, str):
            text_parts.append(raw)

    explicit_indicators = finding.get("indicators")
    if isinstance(explicit_indicators, list):
        for item in explicit_indicators:
            if isinstance(item, str):
                text_parts.append(item)
            elif isinstance(item, dict):
                for val in item.values():
                    if isinstance(val, str):
                        text_parts.append(val)

    corpus = "\n".join(text_parts)
    if not description:
        facts = finding.get("facts")
        if isinstance(facts, list) and facts:
            description = str(facts[0]).strip()
        else:
            description = f"Candidate generated from finding {finding_id}."

    urls = _unique(_URL_RE.findall(corpus))
    ips = _unique([ip for ip in _IPV4_RE.findall(corpus) if not ip.startswith(("0.", "127."))])
    hashes = _unique(_SHA256_RE.findall(corpus) + _SHA1_RE.findall(corpus) + _MD5_RE.findall(corpus))
    executables = _unique(_EXEC_RE.findall(corpus))
    domains = _unique([
        d for d in _DOMAIN_RE.findall(corpus)
        if d.casefold() not in _IGNORED_DOMAINS
        and not any(d.casefold() in u.casefold() for u in urls)
        and not any(d.casefold() == e.casefold() for e in executables)
    ])
    cves = _unique([c.upper() for c in _CVE_RE.findall(corpus)])

    meta_cve = finding.get("vulnerability_metadata", {}).get("cve", {}) if isinstance(finding.get("vulnerability_metadata"), dict) else {}
    if isinstance(meta_cve, dict) and isinstance(meta_cve.get("ids"), list):
        cves = _unique(cves + [str(c).upper() for c in meta_cve["ids"] if str(c).strip()])

    # ATT&CK mapping
    attack_techniques: list[str] = []
    raw_attack = reporting.get("attack_mapping")
    attack_mapping: dict[str, Any] = raw_attack if isinstance(raw_attack, dict) else {}
    raw_mappings = attack_mapping.get("mappings")
    mappings: list[Any] = raw_mappings if isinstance(raw_mappings, list) else []
    for entry in mappings:
        if isinstance(entry, str):
            attack_techniques.extend(t.upper() for t in _TECHNIQUE_RE.findall(entry))
        elif isinstance(entry, dict):
            for field in ("technique_id", "id", "technique", "external_id"):
                val = entry.get(field)
                if isinstance(val, str):
                    attack_techniques.extend(t.upper() for t in _TECHNIQUE_RE.findall(val))
    attack_techniques = _unique(attack_techniques + [t.upper() for t in _TECHNIQUE_RE.findall(corpus)])

    indicators = {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "hashes": hashes,
        "executables": executables,
        "cves": cves,
    }
    indicator_count = sum(len(indicators[k]) for k in ("ips", "domains", "urls", "hashes", "executables"))
    logsource = _infer_logsource(indicators, corpus)
    return {
        "finding_id": finding_id,
        "title": title,
        "severity": severity,
        "description": description[:300],
        "indicators": indicators,
        "indicator_count": indicator_count,
        "attack_techniques": attack_techniques,
        "logsource": logsource,
    }


def load_finding(assessment_path: pathlib.Path, finding_id: str | None = None) -> dict[str, Any]:
    """Carga un hallazgo específico desde un archivo assessment.json."""
    payload = json.loads(assessment_path.read_text(encoding="utf-8-sig"))
    findings = payload.get("findings") if isinstance(payload, dict) else None
    if not isinstance(findings, list) or not findings:
        raise ValueError("El archivo de assessment no contiene una lista 'findings' válida.")
    if finding_id is None:
        if len(findings) == 1 and isinstance(findings[0], dict):
            return findings[0]
        available = [str(f.get("finding_id") or "") for f in findings[:10]]
        raise ValueError(
            "El assessment contiene múltiples hallazgos; especifique --finding. "
            f"Disponibles (primeros {len(available)}): {', '.join(available)}"
        )
    target = finding_id.strip().casefold()
    for item in findings:
        if isinstance(item, dict) and str(item.get("finding_id") or "").strip().casefold() == target:
            return item
    available = [str(f.get("finding_id") or "") for f in findings[:10]]
    raise ValueError(
        f"No se encontró el hallazgo '{finding_id}' en {assessment_path.name}. "
        f"Disponibles (primeros {len(available)}): {', '.join(available)}"
    )


def candidate(rule_format: str, title: str, technique: str = "unmapped-technique", severity: str = "medium") -> str:
    """Genera una plantilla declarativa base (requiere completar RULE_VALUE)."""
    if rule_format not in FORMATS:
        raise ValueError(f"Formato no soportado: {rule_format}")
    title = title.strip() or "Loto defensive candidate"
    if rule_format == "sigma":
        return (
            f"title: {title}\n"
            f"id: RULE_VALUE\n"
            f"status: experimental\n"
            f"description: Candidate generated from reviewed evidence; tune before deployment.\n"
            f"logsource:\n"
            f"  category: process_creation\n"
            f"detection:\n"
            f"  selection:\n"
            f'    Image|endswith: ".example"\n'
            f"  condition: selection\n"
            f"level: {severity}\n"
            f"tags:\n"
            f"  - attack.{technique.lower()}\n"
        )
    if rule_format == "yara":
        return (
            f"rule {_safe_name(title)} {{\n"
            f"    meta:\n"
            f'        description = "Candidate generated from reviewed evidence"\n'
            f'        technique = "{technique}"\n'
            f'        severity = "{severity}"\n'
            f"    strings:\n"
            f'        $marker = "RULE_VALUE" ascii\n'
            f"    condition:\n"
            f"        $marker\n"
            f"}}\n"
        )
    return (
        f'alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"{title}"; '
        f'flow:to_server; content:"RULE_VALUE"; sid:1000001; rev:1;)\n'
    )


def candidate_from_finding(rule_format: str, finding: dict[str, Any], *, sid: int = 1000001) -> str:
    """Genera una regla defensiva real mapeando indicadores, logsource y ATT&CK de un finding."""
    if rule_format not in FORMATS:
        raise ValueError(f"Formato no soportado: {rule_format}")
    ctx = extract_finding_context(finding)
    if ctx["indicator_count"] == 0:
        tech = ctx["attack_techniques"][0] if ctx["attack_techniques"] else "unmapped-technique"
        return candidate(rule_format, ctx["title"], tech, ctx["severity"])

    indicators = ctx["indicators"]
    title = ctx["title"]
    description = ctx["description"]
    severity = ctx["severity"]
    finding_id = ctx["finding_id"]
    techniques = ctx["attack_techniques"]
    logsource = ctx["logsource"]
    rule_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"loto:{finding_id}:{title}"))

    if rule_format == "sigma":
        lines = [
            f"title: {_yaml_quote(title)}",
            f"id: {rule_uuid}",
            "status: experimental",
            f"description: {_yaml_quote(description)}",
            "logsource:",
        ]
        for k, v in logsource.items():
            lines.append(f"  {k}: {v}")
        lines.append("detection:")
        selections: list[str] = []
        if indicators["urls"]:
            selections.append("selection_url")
            lines.append("  selection_url:")
            lines.append("    c-uri|contains:")
            for val in indicators["urls"][:10]:
                lines.append(f"      - {_yaml_quote(val)}")
        if indicators["domains"]:
            selections.append("selection_domain")
            lines.append("  selection_domain:")
            lines.append("    QueryName|contains:")
            for val in indicators["domains"][:10]:
                lines.append(f"      - {_yaml_quote(val)}")
        if indicators["ips"]:
            selections.append("selection_ip")
            lines.append("  selection_ip:")
            lines.append("    DestinationIp:")
            for val in indicators["ips"][:10]:
                lines.append(f"      - {_yaml_quote(val)}")
        if indicators["executables"]:
            selections.append("selection_exec")
            lines.append("  selection_exec:")
            lines.append("    Image|endswith:")
            for val in indicators["executables"][:10]:
                lines.append(f"      - {_yaml_quote(val)}")
        if indicators["hashes"]:
            selections.append("selection_hash")
            lines.append("  selection_hash:")
            lines.append("    Hashes|contains:")
            for val in indicators["hashes"][:10]:
                lines.append(f"      - {_yaml_quote(val)}")
        condition = selections[0] if len(selections) == 1 else " or ".join(selections)
        lines.append(f"  condition: {condition}")
        lines.append(f"level: {severity}")
        if techniques:
            lines.append("tags:")
            for tech in techniques:
                lines.append(f"  - attack.{tech.lower()}")
        if indicators["cves"]:
            lines.append("references:")
            for cve in indicators["cves"][:5]:
                lines.append(f"  - https://nvd.nist.gov/vuln/detail/{cve}")
        return "\n".join(lines) + "\n"

    if rule_format == "yara":
        rule_name = _safe_name(f"{finding_id}_{title}")
        if rule_name[0].isdigit():
            rule_name = "loto_" + rule_name
        tech_meta = ", ".join(techniques) if techniques else "unmapped-technique"
        lines = [
            f"rule {rule_name} {{",
            "    meta:",
            f'        description = "{_yara_escape(description)}"',
            f'        finding_id = "{_yara_escape(finding_id)}"',
            f'        technique = "{_yara_escape(tech_meta)}"',
            f'        severity = "{severity}"',
        ]
        if indicators["cves"]:
            lines.append(f'        cve = "{_yara_escape(", ".join(indicators["cves"][:5]))}"')
        lines.append("    strings:")
        idx = 1
        for group_key, label in (
            ("urls", "url"),
            ("domains", "domain"),
            ("ips", "ip"),
            ("executables", "exec"),
            ("hashes", "hash"),
        ):
            for val in indicators[group_key][:8]:
                lines.append(f'        ${label}_{idx} = "{_yara_escape(val)}" ascii nocase')
                idx += 1
        lines.extend([
            "    condition:",
            "        any of them",
            "}",
        ])
        return "\n".join(lines) + "\n"

    # Suricata
    msg = _suricata_escape(f"{finding_id}: {title}")
    refs = "".join(f" reference:cve,{cve.upper().replace('CVE-', '')};" for cve in indicators["cves"][:3])
    if indicators["urls"]:
        target = _suricata_escape(indicators["urls"][0])
        return (
            f'alert http $HOME_NET any -> $EXTERNAL_NET any '
            f'(msg:"{msg}"; flow:to_server,established; content:"{target}"; http_uri; nocase;{refs} sid:{sid}; rev:1;)\n'
        )
    if indicators["domains"]:
        target = _suricata_escape(indicators["domains"][0])
        return (
            f'alert dns $HOME_NET any -> any 53 '
            f'(msg:"{msg}"; dns.query; content:"{target}"; nocase;{refs} sid:{sid}; rev:1;)\n'
        )
    if indicators["ips"]:
        dst_ip = indicators["ips"][0]
        return (
            f'alert ip $HOME_NET any -> {dst_ip} any '
            f'(msg:"{msg}";{refs} sid:{sid}; rev:1;)\n'
        )
    primary = indicators["executables"][0] if indicators["executables"] else indicators["hashes"][0]
    target = _suricata_escape(primary)
    return (
        f'alert tcp $HOME_NET any -> $EXTERNAL_NET any '
        f'(msg:"{msg}"; flow:to_server,established; content:"{target}"; nocase;{refs} sid:{sid}; rev:1;)\n'
    )


# ------------------------------------------------------------------ YAML parser (stdlib)

def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escape = False
    for idx, ch in enumerate(line):
        if escape:
            escape = False
            continue
        if in_double and ch == "\\":
            escape = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    if in_single or in_double:
        raise ValueError(f"Comilla sin cerrar en línea YAML: {line.strip()}")
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return None
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n").replace("\\r", "\r")
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    lower = text.lower()
    if lower in ("true", "yes"):
        return True
    if lower in ("false", "no"):
        return False
    if lower in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def _parse_yaml_block(lines: list[tuple[int, int, str]], index: int, indent: int) -> tuple[Any, int]:
    if index >= len(lines):
        return None, index
    _, first_indent, first_content = lines[index]
    if first_indent < indent:
        return None, index
    if first_content.startswith("- ") or first_content == "-":
        items: list[Any] = []
        base_indent = first_indent
        while index < len(lines):
            lineno, cur_indent, content = lines[index]
            if cur_indent < base_indent:
                break
            if cur_indent > base_indent:
                raise ValueError(f"Indentación inesperada en lista YAML (línea {lineno}).")
            if not (content.startswith("- ") or content == "-"):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            index += 1
            if not rest:
                child, index = _parse_yaml_block(lines, index, base_indent + 1)
                items.append(child)
            elif ":" in rest and not rest.startswith(('"', "'")):
                key_part, val_part = rest.split(":", 1)
                key = key_part.strip()
                if not key:
                    raise ValueError(f"Clave vacía en elemento de lista YAML (línea {lineno}).")
                entry: dict[str, Any] = {}
                val_stripped = val_part.strip()
                if val_stripped:
                    entry[key] = _parse_yaml_scalar(val_stripped)
                else:
                    entry[key], index = _parse_yaml_block(lines, index, base_indent + 2)
                if index < len(lines) and lines[index][1] > base_indent and not lines[index][2].startswith("- "):
                    extra, index = _parse_yaml_block(lines, index, lines[index][1])
                    if isinstance(extra, dict):
                        entry.update(extra)
                items.append(entry)
            else:
                items.append(_parse_yaml_scalar(rest))
        return items, index

    mapping: dict[str, Any] = {}
    base_indent = first_indent
    while index < len(lines):
        lineno, cur_indent, content = lines[index]
        if cur_indent < base_indent:
            break
        if cur_indent > base_indent:
            raise ValueError(f"Indentación inesperada en mapa YAML (línea {lineno}).")
        if content.startswith("- "):
            raise ValueError(f"Elemento de lista inesperado dentro de mapa YAML (línea {lineno}).")
        if ":" not in content:
            raise ValueError(f"Se esperaba 'clave: valor' en YAML (línea {lineno}).")
        colon_idx = content.find(":")
        key = content[:colon_idx].strip()
        val_raw = content[colon_idx + 1:].strip()
        if not key:
            raise ValueError(f"Clave YAML vacía en línea {lineno}.")
        if key in mapping:
            raise ValueError(f"Clave YAML duplicada '{key}' en línea {lineno}.")
        index += 1
        if val_raw:
            mapping[key] = _parse_yaml_scalar(val_raw)
        else:
            child, index = _parse_yaml_block(lines, index, base_indent + 1)
            mapping[key] = child
    return mapping, index


def parse_sigma_yaml(text: str) -> dict[str, Any]:
    """Parsea un documento YAML de regla Sigma usando únicamente biblioteca estándar."""
    tokens: list[tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if "\t" in raw_line[:len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError(f"Indentación con tabulador no válida en YAML (línea {lineno}).")
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip() or cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((lineno, indent, cleaned.strip()))
    if not tokens:
        raise ValueError("Documento YAML vacío.")
    parsed, next_index = _parse_yaml_block(tokens, 0, tokens[0][1])
    if next_index < len(tokens):
        raise ValueError(f"Contenido YAML inesperado en línea {tokens[next_index][0]}.")
    if not isinstance(parsed, dict):
        raise ValueError("La raíz de una regla Sigma debe ser un mapa YAML.")
    return parsed


# ------------------------------------------------------------------ Condition helpers

_COND_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


def _condition_identifiers(condition: str) -> list[str]:
    tokens = _COND_TOKEN_RE.findall(condition)
    reserved = {"and", "or", "not", "of", "them", "all", "1"}
    found: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if tok in ("(", ")") or low in reserved or tok.isdigit():
            continue
        found.append(tok)
    return found


def _validate_sigma_condition(condition: str, detection: dict[str, Any]) -> tuple[bool, str]:
    selection_keys = [k for k in detection if k not in ("condition", "timeframe")]
    if not selection_keys:
        return False, "detection no define ningún bloque de selección."
    tokens = _COND_TOKEN_RE.findall(condition)
    depth = 0
    for tok in tokens:
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
            if depth < 0:
                return False, "Paréntesis desbalanceados en detection.condition."
    if depth != 0:
        return False, "Paréntesis sin cerrar en detection.condition."
    missing: list[str] = []
    for ident in _condition_identifiers(condition):
        if ident.endswith("*"):
            prefix = ident[:-1]
            if not any(k.startswith(prefix) for k in selection_keys):
                missing.append(ident)
        elif ident not in selection_keys:
            missing.append(ident)
    if missing:
        return False, f"Identificadores no definidos en detection: {', '.join(missing)}."
    return True, "Todas las referencias de condition existen en detection."


# ------------------------------------------------------------------ Validators

def _validate_sigma(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        doc = parse_sigma_yaml(text)
    except ValueError as exc:
        checks.append({"name": "yaml_syntax", "passed": False, "detail": str(exc)})
        return checks, warnings
    checks.append({"name": "yaml_syntax", "passed": True, "detail": "YAML Sigma parseado correctamente."})

    title = doc.get("title")
    detection = doc.get("detection")
    condition = detection.get("condition") if isinstance(detection, dict) else None
    req_ok = (
        isinstance(title, str) and bool(title.strip())
        and isinstance(detection, dict)
        and isinstance(condition, str) and bool(condition.strip())
    )
    checks.append({
        "name": "sigma_required_fields",
        "passed": req_ok,
        "detail": "title, detection y detection.condition presentes y válidos." if req_ok else "Faltan campos obligatorios (title, detection, detection.condition).",
    })

    if isinstance(detection, dict) and isinstance(condition, str) and condition.strip():
        cond_ok, cond_detail = _validate_sigma_condition(condition, detection)
        checks.append({"name": "sigma_detection_integrity", "passed": cond_ok, "detail": cond_detail})
    else:
        checks.append({"name": "sigma_detection_integrity", "passed": False, "detail": "No se puede validar integridad sin detection.condition."})

    status = doc.get("status")
    level = doc.get("level")
    enum_errors: list[str] = []
    if status is not None and str(status).lower() not in _SIGMA_STATUSES:
        enum_errors.append(f"status inválido: {status}")
    if level is not None and str(level).lower() not in _SIGMA_LEVELS:
        enum_errors.append(f"level inválido: {level}")
    checks.append({
        "name": "sigma_enum_values",
        "passed": not enum_errors,
        "detail": "Valores de status/level válidos." if not enum_errors else "; ".join(enum_errors),
    })

    logsource = doc.get("logsource")
    if not isinstance(logsource, dict) or not any(logsource.get(k) for k in ("category", "product", "service")):
        warnings.append("Se recomienda definir 'logsource' con category, product o service.")
    tags = doc.get("tags")
    if isinstance(tags, list):
        bad_tags = [t for t in tags if not isinstance(t, str) or "." not in t]
        if bad_tags:
            warnings.append(f"Tags Sigma sin namespace esperado: {bad_tags}")
    return checks, warnings


def _strip_yara_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError("Comentario de bloque /* sin cerrar en regla YARA.")
            i = end + 2
        else:
            out.append(ch)
            i += 1
    if in_str:
        raise ValueError("Cadena de texto sin cerrar en regla YARA.")
    return "".join(out)


def _extract_yara_sections(body: str) -> dict[str, str]:
    pattern = re.compile(r"(?m)^\s*(meta|strings|condition)\s*:")
    matches = list(pattern.finditer(body))
    sections: dict[str, str] = {}
    for idx, match in enumerate(matches):
        name = match.group(1)
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        sections[name] = body[start:end].strip()
    return sections


def _parse_yara_strings(strings_block: str) -> tuple[dict[str, dict[str, Any]], list[str]]:
    errors: list[str] = []
    declared: dict[str, dict[str, Any]] = {}
    entry_re = re.compile(
        r"^\s*(\$[A-Za-z0-9_]*)\s*=\s*"
        r"(?P<val>\"(?:\\.|[^\"\\])*\"|/[^/\n]+/[is]?|\{[0-9A-Fa-f?\s]+\})"
        r"(?P<mods>.*)$"
    )
    for line in strings_block.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = entry_re.match(stripped)
        if not match:
            errors.append(f"Definición de string YARA inválida: {stripped[:60]}")
            continue
        ident = match.group(1)
        if ident in declared:
            errors.append(f"Identificador YARA duplicado: {ident}")
            continue
        val = match.group("val")
        mods = set(match.group("mods").lower().split())
        if val.startswith('"'):
            kind = "text"
            raw = val[1:-1].replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n").replace("\\r", "\r")
        elif val.startswith("/"):
            kind = "regex"
            last_slash = val.rfind("/")
            raw = val[1:last_slash]
            if "i" in val[last_slash + 1:]:
                mods.add("nocase")
        else:
            kind = "hex"
            raw = re.sub(r"\s+", "", val[1:-1])
        declared[ident] = {"kind": kind, "value": raw, "modifiers": mods}
    return declared, errors


def _validate_yara(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        cleaned = _strip_yara_comments(text)
    except ValueError as exc:
        checks.append({"name": "yara_syntax", "passed": False, "detail": str(exc)})
        return checks, warnings
    checks.append({"name": "yara_syntax", "passed": True, "detail": "Comentarios y comillas YARA balanceados."})

    header = re.search(r"\brule\s+([A-Za-z_]\w*)(?:\s*:\s*[A-Za-z0-9_\s]+)?\s*\{", cleaned)
    if not header:
        checks.append({"name": "yara_structure", "passed": False, "detail": "No se encontró encabezado 'rule <nombre> {' válido."})
        return checks, warnings
    rule_name = header.group(1)
    if rule_name.lower() in _YARA_KEYWORDS:
        checks.append({"name": "yara_structure", "passed": False, "detail": f"Nombre de regla reservado en YARA: {rule_name}"})
        return checks, warnings

    depth = 0
    end_idx = -1
    for pos in range(header.end() - 1, len(cleaned)):
        if cleaned[pos] == "{":
            depth += 1
        elif cleaned[pos] == "}":
            depth -= 1
            if depth == 0:
                end_idx = pos
                break
    if end_idx == -1:
        checks.append({"name": "yara_structure", "passed": False, "detail": "Llaves desbalanceadas en la regla YARA."})
        return checks, warnings
    body = cleaned[header.end():end_idx]
    sections = _extract_yara_sections(body)
    cond = sections.get("condition", "").strip()
    checks.append({
        "name": "yara_structure",
        "passed": bool(cond),
        "detail": "Regla, llaves balanceadas y sección condition presentes." if cond else "Falta sección condition no vacía.",
    })

    declared: dict[str, dict[str, Any]] = {}
    str_errors: list[str] = []
    if "strings" in sections:
        declared, str_errors = _parse_yara_strings(sections["strings"])
    checks.append({
        "name": "yara_strings_valid",
        "passed": not str_errors,
        "detail": "Definiciones de strings YARA válidas." if not str_errors else "; ".join(str_errors),
    })

    refs = set(re.findall(r"[$#@!]([A-Za-z_]\w*)", cond))
    missing_refs = sorted(f"${r}" for r in refs if f"${r}" not in declared)
    checks.append({
        "name": "yara_condition_refs",
        "passed": not missing_refs,
        "detail": "Todas las referencias de condition están declaradas." if not missing_refs else f"Strings no declarados en condition: {', '.join(missing_refs)}.",
    })
    if "meta" not in sections:
        warnings.append("Se recomienda incluir sección 'meta:' con descripción y referencia.")
    return checks, warnings


def _split_suricata_options(options_str: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_str = False
    escape = False
    for ch in options_str:
        if escape:
            buf.append(ch)
            escape = False
            continue
        if in_str and ch == "\\":
            buf.append(ch)
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            buf.append(ch)
            continue
        if ch == ";" and not in_str:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    if in_str:
        raise ValueError("Cadena entre comillas sin cerrar en opciones Suricata.")
    tail = "".join(buf).strip()
    if tail:
        raise ValueError(f"Opción Suricata sin ';' final: {tail[:40]}")
    return parts


def _valid_suricata_port(port: str) -> bool:
    if port == "any" or port.startswith("$") or (port.startswith("[") and port.endswith("]")):
        return True
    cleaned = port.lstrip("!")
    if ":" in cleaned:
        left, right = cleaned.split(":", 1)
        return all((not p or (p.isdigit() and 0 <= int(p) <= 65535)) for p in (left, right))
    return cleaned.isdigit() and 0 <= int(cleaned) <= 65535


def _parse_suricata_rule(line: str) -> dict[str, Any]:
    paren_open = line.find("(")
    paren_close = line.rfind(")")
    if paren_open == -1 or paren_close == -1 or paren_close < paren_open:
        raise ValueError("No se encontraron paréntesis balanceados '(...)' en la regla Suricata.")
    header = line[:paren_open].strip().split()
    if len(header) != 7:
        raise ValueError(f"La cabecera Suricata debe tener 7 tokens (se encontraron {len(header)}).")
    action, proto, src_ip, src_port, direction, dst_ip, dst_port = header
    if action.lower() not in _SURICATA_ACTIONS:
        raise ValueError(f"Acción Suricata inválida: {action}")
    if direction not in ("->", "<>"):
        raise ValueError(f"Dirección Suricata inválida: {direction}")
    if not _valid_suricata_port(src_port) or not _valid_suricata_port(dst_port):
        raise ValueError(f"Puerto Suricata inválido: {src_port} / {dst_port}")
    raw_opts = _split_suricata_options(line[paren_open + 1:paren_close])
    options: list[tuple[str, str | None]] = []
    for opt in raw_opts:
        if ":" in opt:
            k, v = opt.split(":", 1)
            options.append((k.strip().lower(), v.strip()))
        else:
            options.append((opt.strip().lower(), None))
    return {
        "action": action.lower(),
        "proto": proto.lower(),
        "src_ip": src_ip,
        "src_port": src_port,
        "direction": direction,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "options": options,
    }


def _validate_suricata(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        checks.append({"name": "suricata_structure", "passed": False, "detail": "No se encontró ninguna regla Suricata activa."})
        return checks, warnings
    parsed_rules: list[dict[str, Any]] = []
    errors: list[str] = []
    for idx, line in enumerate(lines, start=1):
        try:
            parsed_rules.append(_parse_suricata_rule(line))
        except ValueError as exc:
            errors.append(f"Línea {idx}: {exc}")
    checks.append({
        "name": "suricata_structure",
        "passed": not errors,
        "detail": f"{len(parsed_rules)} regla(s) Suricata con cabecera y opciones válidas." if not errors else "; ".join(errors),
    })

    opt_errors: list[str] = []
    for idx, rule in enumerate(parsed_rules, start=1):
        opts = rule["options"]
        opt_map: dict[str, list[str | None]] = {}
        for k, v in opts:
            opt_map.setdefault(k, []).append(v)
        sids = opt_map.get("sid", [])
        if not sids or sids[0] is None or not sids[0].isdigit() or int(sids[0]) <= 0:
            opt_errors.append(f"Regla {idx}: sid obligatorio positivo ausente o inválido.")
        if "msg" not in opt_map:
            warnings.append(f"Regla {idx}: se recomienda incluir opción 'msg'.")
        else:
            msg_val = opt_map["msg"][0] or ""
            if not (len(msg_val) >= 2 and msg_val[0] == '"' and msg_val[-1] == '"' and msg_val[1:-1].strip()):
                opt_errors.append(f"Regla {idx}: msg debe ser una cadena no vacía entre comillas.")
        if "rev" in opt_map:
            rev_val = opt_map["rev"][0] or ""
            if not rev_val.isdigit() or int(rev_val) <= 0:
                opt_errors.append(f"Regla {idx}: rev debe ser entero positivo.")
        if "flow" in opt_map and opt_map["flow"][0]:
            bad_flow = [kw.strip() for kw in opt_map["flow"][0].split(",") if kw.strip().lower() not in _SURICATA_FLOW_KEYWORDS]
            if bad_flow:
                opt_errors.append(f"Regla {idx}: palabras flow desconocidas: {', '.join(bad_flow)}.")
        for content_val in opt_map.get("content", []):
            if content_val is None or len(content_val.lstrip("!")) < 2 or not content_val.strip().endswith('"'):
                opt_errors.append(f"Regla {idx}: valor content inválido.")
    checks.append({
        "name": "suricata_options",
        "passed": not opt_errors,
        "detail": "Opciones Suricata (sid, msg, rev, flow, content) válidas." if not opt_errors else "; ".join(opt_errors),
    })
    return checks, warnings


# ------------------------------------------------------------------ Offline fixture runner

def _match_sigma_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    if isinstance(expected, list):
        if modifier == "all":
            return all(_match_sigma_value(actual, item, None) for item in expected)
        return any(_match_sigma_value(actual, item, modifier) for item in expected)
    if actual is None:
        return False
    act_s = str(actual)
    exp_s = str(expected)
    if modifier == "contains":
        return exp_s.casefold() in act_s.casefold()
    if modifier == "startswith":
        return act_s.casefold().startswith(exp_s.casefold())
    if modifier == "endswith":
        return act_s.casefold().endswith(exp_s.casefold())
    if modifier == "re":
        return bool(re.search(exp_s, act_s))
    return act_s.casefold() == exp_s.casefold()


def _eval_sigma_selection(sel: Any, event: dict[str, Any]) -> bool:
    if isinstance(sel, list):
        return any(_eval_sigma_selection(item, event) for item in sel)
    if not isinstance(sel, dict):
        return False
    for raw_key, expected in sel.items():
        if "|" in raw_key:
            field, modifier = raw_key.split("|", 1)
            modifier = modifier.lower()
        else:
            field, modifier = raw_key, None
        actual = event.get(field)
        if isinstance(expected, list) and modifier == "all":
            if not all(_match_sigma_value(actual, item, "contains" if actual is not None else None) for item in expected):
                return False
        elif not _match_sigma_value(actual, expected, modifier):
            return False
    return True


def _eval_boolean_expr(condition: str, values: dict[str, bool]) -> bool:
    expr = condition.strip()
    lower_expr = expr.lower()
    if lower_expr == "all of them":
        return bool(values) and all(values.values())
    if lower_expr in ("1 of them", "any of them"):
        return any(values.values())
    m_of = re.fullmatch(r"(\d+)\s+of\s+([A-Za-z0-9_*]+)", expr, re.IGNORECASE)
    if m_of:
        needed = int(m_of.group(1))
        pat = m_of.group(2)
        if pat.lower() == "them":
            hits = sum(1 for v in values.values() if v)
        else:
            prefix = pat[:-1] if pat.endswith("*") else pat
            hits = sum(1 for k, v in values.items() if (k.startswith(prefix) if pat.endswith("*") else k == prefix) and v)
        return hits >= needed
    tokens = _COND_TOKEN_RE.findall(expr)
    py_tokens: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low in ("and", "or", "not") or tok in ("(", ")"):
            py_tokens.append(low)
        elif tok in values:
            py_tokens.append("True" if values[tok] else "False")
        else:
            py_tokens.append("False")
    expression = ast.parse(" ".join(py_tokens), mode="eval")

    def _evaluate(node: ast.AST) -> bool:
        if isinstance(node, ast.Expression):
            return _evaluate(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not _evaluate(node.operand)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                return all(_evaluate(value) for value in node.values)
            if isinstance(node.op, ast.Or):
                return any(_evaluate(value) for value in node.values)
        raise ValueError("Expresión lógica no soportada")

    return _evaluate(expression)


def _match_yara_fixture(text: str, fixture_data: Any) -> bool:
    haystack = fixture_data if isinstance(fixture_data, str) else json.dumps(fixture_data, ensure_ascii=False)
    cleaned = _strip_yara_comments(text)
    header = re.search(r"\brule\s+[A-Za-z_]\w*(?:\s*:\s*[A-Za-z0-9_\s]+)?\s*\{", cleaned)
    if not header:
        return False
    sections = _extract_yara_sections(cleaned[header.end():cleaned.rfind("}")])
    declared, _ = _parse_yara_strings(sections.get("strings", ""))
    matches: dict[str, bool] = {}
    for ident, spec in declared.items():
        mods = spec["modifiers"]
        if spec["kind"] == "text":
            if "nocase" in mods:
                matches[ident] = spec["value"].casefold() in haystack.casefold()
            else:
                matches[ident] = spec["value"] in haystack
        elif spec["kind"] == "regex":
            flags = re.IGNORECASE if "nocase" in mods else 0
            matches[ident] = bool(re.search(spec["value"], haystack, flags))
        else:
            matches[ident] = spec["value"].lower() in haystack.replace(" ", "").lower()
    cond = sections.get("condition", "").strip()
    return _eval_boolean_expr(cond, matches)


def _match_suricata_fixture(text: str, fixture_data: Any) -> bool:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if isinstance(fixture_data, dict):
        haystack = json.dumps(fixture_data, ensure_ascii=False)
        proto_val = str(fixture_data.get("proto") or "").lower()
        dst_ip_val = str(fixture_data.get("dst_ip") or "")
    else:
        haystack = str(fixture_data)
        proto_val = ""
        dst_ip_val = ""
    for line in lines:
        rule = _parse_suricata_rule(line)
        if proto_val and rule["proto"] not in ("ip", proto_val):
            continue
        if dst_ip_val and not rule["dst_ip"].startswith("$") and rule["dst_ip"] != "any" and rule["dst_ip"] != dst_ip_val:
            continue
        contents: list[tuple[str, bool]] = []
        opts = rule["options"]
        for i, (k, v) in enumerate(opts):
            if k == "content" and v:
                raw = v.lstrip("!")
                if raw.startswith('"') and raw.endswith('"'):
                    nocase = i + 1 < len(opts) and opts[i + 1][0] == "nocase"
                    contents.append((raw[1:-1], nocase))
        if not contents:
            if dst_ip_val and rule["dst_ip"] == dst_ip_val:
                return True
            continue
        if all((pat.casefold() in haystack.casefold()) if nc else (pat in haystack) for pat, nc in contents):
            return True
    return False


def _normalize_fixtures(fixtures: pathlib.Path | dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    raw = json.loads(fixtures.read_text(encoding="utf-8-sig")) if isinstance(fixtures, pathlib.Path) else fixtures
    cases: list[dict[str, Any]] = []
    if isinstance(raw, list):
        for idx, item in enumerate(raw, start=1):
            if isinstance(item, dict):
                cases.append({
                    "name": str(item.get("name") or f"case_{idx}"),
                    "expected": bool(item.get("expected")),
                    "data": item.get("event") if "event" in item else item.get("text", ""),
                })
        return cases
    if isinstance(raw, dict):
        for idx, item in enumerate(raw.get("positive", []), start=1):
            cases.append({"name": f"positive_{idx}", "expected": True, "data": item})
        neg_items = list(raw.get("negative", [])) + list(raw.get("benign", []))
        for idx, item in enumerate(neg_items, start=1):
            cases.append({"name": f"benign_{idx}", "expected": False, "data": item})
        return cases
    raise ValueError("Formato de fixtures inválido; se espera lista de casos u objeto con 'positive'/'negative'.")


def run_rule_fixtures(
    rule_format: str,
    text: str,
    fixtures: pathlib.Path | dict[str, Any] | list[dict[str, Any]],
) -> dict[str, Any]:
    """Ejecuta pruebas offline contra fixtures positivos y benignos."""
    cases = _normalize_fixtures(fixtures)
    tp = fn = tn = fp = 0
    details: list[dict[str, Any]] = []
    sigma_doc = parse_sigma_yaml(text) if rule_format == "sigma" else None

    for case in cases:
        if rule_format == "sigma":
            detection = sigma_doc.get("detection", {}) if isinstance(sigma_doc, dict) else {}
            event = case["data"] if isinstance(case["data"], dict) else {"message": str(case["data"])}
            sel_results = {
                k: _eval_sigma_selection(v, event)
                for k, v in detection.items()
                if k not in ("condition", "timeframe")
            }
            actual = _eval_boolean_expr(str(detection.get("condition") or ""), sel_results)
        elif rule_format == "yara":
            actual = _match_yara_fixture(text, case["data"])
        else:
            actual = _match_suricata_fixture(text, case["data"])

        expected = case["expected"]
        ok = actual == expected
        if expected and actual:
            tp += 1
        elif expected and not actual:
            fn += 1
        elif not expected and not actual:
            tn += 1
        else:
            fp += 1
        details.append({"name": case["name"], "expected": expected, "matched": actual, "passed": ok})

    passed = tp + tn
    total = len(cases)
    return {
        "passed": passed,
        "total": total,
        "all_passed": passed == total and total > 0,
        "true_positives": tp,
        "false_negatives": fn,
        "true_negatives": tn,
        "false_positives": fp,
        "cases": details,
    }


def validate(
    rule_format: str,
    text: str,
    fixtures: pathlib.Path | dict[str, Any] | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Valida una regla defensiva contra su esquema/estructura y opcionalmente fixtures."""
    if rule_format not in FORMATS:
        raise ValueError(f"Formato no soportado: {rule_format}")
    checks: list[dict[str, Any]] = [
        {"name": "non_empty", "passed": bool(text.strip()), "detail": "La regla contiene texto."},
        {
            "name": "no_incomplete_markers",
            "passed": not bool(_MARKER_RE.search(text)),
            "detail": "No contiene marcadores pendientes.",
        },
    ]
    warnings: list[str] = []
    if rule_format == "sigma":
        fmt_checks, warnings = _validate_sigma(text)
    elif rule_format == "yara":
        fmt_checks, warnings = _validate_yara(text)
    else:
        fmt_checks, warnings = _validate_suricata(text)
    checks.extend(fmt_checks)

    fixture_report: dict[str, Any] | None = None
    if fixtures is not None:
        fixture_report = run_rule_fixtures(rule_format, text, fixtures)
        checks.append({
            "name": "fixture_tests",
            "passed": bool(fixture_report["all_passed"]),
            "detail": (
                f"Fixtures: {fixture_report['passed']}/{fixture_report['total']} correctos "
                f"(TP={fixture_report['true_positives']}, FN={fixture_report['false_negatives']}, "
                f"TN={fixture_report['true_negatives']}, FP={fixture_report['false_positives']})."
            ),
        })

    failed = [item for item in checks if not item["passed"]]
    if failed:
        status = "failed"
    elif fixture_report is not None:
        status = "validated_with_fixtures"
    else:
        status = "partially_validated"
    result: dict[str, Any] = {
        "status": status,
        "format": rule_format,
        "checks": checks,
        "warnings": warnings,
        "human_review_required": True,
        "limitations": [
            "Validación estructural y de esquema offline; no sustituye compilación en la plataforma real.",
            "Debe probarse con telemetría representativa benigna y positiva en SIEM/EDR/IDS antes de producción.",
        ],
    }
    if fixture_report is not None:
        result["fixtures"] = fixture_report
    return result


def write_candidate(
    rule_format: str,
    title: str,
    output: pathlib.Path,
    technique: str,
    severity: str,
) -> dict[str, Any]:
    if output.exists():
        raise ValueError("El archivo de salida ya existe; no se sobrescribirá.")
    text = candidate(rule_format, title, technique, severity)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    result = validate(rule_format, text)
    result.update({
        "path": output.as_posix(),
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "generated": True,
    })
    return result


def write_candidate_from_finding(
    rule_format: str,
    assessment_path: pathlib.Path,
    output: pathlib.Path,
    finding_id: str | None = None,
    sid: int = 1000001,
) -> dict[str, Any]:
    if output.exists():
        raise ValueError("El archivo de salida ya existe; no se sobrescribirá.")
    finding = load_finding(assessment_path, finding_id)
    ctx = extract_finding_context(finding)
    text = candidate_from_finding(rule_format, finding, sid=sid)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    result = validate(rule_format, text)
    result.update({
        "path": output.as_posix(),
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "generated": True,
        "finding_id": ctx["finding_id"],
        "indicators_mapped": ctx["indicator_count"],
        "attack_techniques": ctx["attack_techniques"],
        "logsource": ctx["logsource"],
    })
    return result
