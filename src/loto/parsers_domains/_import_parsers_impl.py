"""Portable, offline input parsers for the assessment importer.

Python port of the parsing layer of scripts/New-SecurityAssessment.ps1
(Add-ParsedRecord, Protect-Text, format autodetection and per-format parsers).
It performs no network access and no scanning; it only reads one local file.
"""

import csv
import email
import hashlib
import html
import io
import ipaddress
import json
import math
import os
import re
import struct
import xml.etree.ElementTree as XML_ET
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from email import policy as email_policy
from typing import Any, cast
from xml.parsers import expat

from defusedxml import ElementTree as ET  # type: ignore[import-untyped]

from ..cvss4 import cvss_v40_score as cvss_v40_base_score

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_XML_DEPTH = 128
MAX_ARCHIVE_ENTRIES = 512
MAX_ARCHIVE_UNCOMPRESSED = 32 * 1024 * 1024
MAX_STREAM_DECOMPRESSED = 8 * 1024 * 1024
MAX_MIME_PARTS = 128
MAX_PCAP_PACKETS = 50000
DEFAULT_MAX_RECORDS = 50000
FORMATS = (
    "auto", "assessment", "json", "csv", "sarif", "nmap", "openvas", "nessus", "burp",
    "wazuh", "bloodhound", "legion", "zap", "nuclei", "trivy", "ioc", "email",
    "openscap", "tenable", "qualys", "crowdstrike", "sentinelone", "stix",
    "pcap", "pdf", "docx", "forensic_image", "memory_dump", "proprietary",
)



class ImportParserError(ValueError):
    """Raised for invalid input, unsupported formats and exceeded limits."""


# ---------------------------------------------------------------- PowerShell-like helpers

def _num_text(value: Any) -> str:
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        if value == int(value) and abs(value) < 1e15:
            return str(int(value))
        return repr(value).replace("e", "E")
    return str(value)


def _ps_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, (int, float)):
        return _num_text(value)
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(_ps_str(item) for item in value)
    if isinstance(value, dict):
        return "@{" + "; ".join(f"{key}={_ps_str(item)}" for key, item in value.items()) + "}"
    return str(value)


def _blank(text: str) -> bool:
    return not text.strip()


def _truthy(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, list):
        return len(value) > 1 or (len(value) == 1 and _truthy(value[0]))
    if isinstance(value, dict):
        return True
    if isinstance(value, str):
        return value != ""
    return bool(value)


def _as_array(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else [value]


def _prop(obj: Any, name: str) -> tuple[bool, Any]:
    """Case-insensitive property lookup; returns (found, value)."""
    if isinstance(obj, dict):
        if name in obj:
            return True, obj[name]
        lowered = name.lower()
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() == lowered:
                return True, value
    return False, None


def _has(obj: Any, name: str) -> bool:
    return _prop(obj, name)[0]


def _raw(obj: Any, name: str) -> Any:
    return _prop(obj, name)[1]


def _sget(obj: Any, name: str) -> Any:
    """Strict-mode member access: null propagates, a missing property fails."""
    if obj is None:
        return None
    found, value = _prop(obj, name)
    if not found:
        raise ImportParserError(f"La propiedad '{name}' no se encontró en el objeto de entrada.")
    return value


def _gpv(obj: Any, names: Sequence[str]) -> Any:
    for name in names:
        found, value = _prop(obj, name)
        if found and value is not None and not _blank(_ps_str(value)):
            return value
    return None


def _gtv(obj: Any, names: Sequence[str], default: str = "") -> str:
    value = _gpv(obj, names)
    if value is None:
        return default
    if isinstance(value, list):
        return "; ".join(_ps_str(item) for item in value)
    return _ps_str(value)


_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_SPECIAL_FLOAT_RE = re.compile(r"^[+-]?(?:infinity|nan)$", re.I)


def _try_float(text: str) -> float | None:
    text = text.strip()
    if _FLOAT_RE.match(text) or _SPECIAL_FLOAT_RE.match(text):
        try:
            return float(text)
        except ValueError:
            return None
    return None


def _try_int(text: str) -> int | None:
    text = text.strip()
    if re.match(r"^[+-]?[0-9]+$", text):
        number = int(text)
        if -2147483648 <= number <= 2147483647:
            return number
    return None


# ---------------------------------------------------------------- Protect-Text

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_URL_STRICT_RE = re.compile(
    r"(https?)://(?:[^/?#@]*@)?([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?([^?#]*)(?:[?#].*)?",
    re.I | re.S)
_URL_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._~!$&'()*+,;=:@-]*)*")


def _canonical_url(value: str) -> str | None:
    """Conservative URL cleanup: strips credentials, query and fragment.

    Anything unusual (percent escapes, non-ASCII, backslashes, dot segments, bad ports)
    returns None and the caller redacts the whole URL instead of approximating .NET.
    """
    match = _URL_STRICT_RE.fullmatch(value)
    if not match:
        return None
    scheme, host, port, path = match.group(1).lower(), match.group(2).lower(), match.group(3), match.group(4)
    if not _URL_PATH_RE.fullmatch(path) or any(part in (".", "..") for part in path.split("/")):
        return None
    if port:
        if int(port) > 65535:
            return None
        if (scheme, int(port)) in (("http", 80), ("https", 443)):
            port = ""
    return f"{scheme}://{host}{(':' + port) if port else ''}{path}".rstrip("/")


def _redact_url(match: re.Match[str]) -> str:
    canonical = _canonical_url(match.group(0).rstrip(".,;)]"))
    return "[URL_REDACTED]" if canonical is None else canonical


_AUTH_RE = re.compile(r"\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n;]+", re.I)
_SECRET_RE = re.compile(
    r"\b(password|passwd|token|secret|api[_-]?key|session(?:id)?|auth[_-]?key)\s*[:=]\s*[^\s,;&]+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)


def protect_text(value: str | None) -> str:
    if value is None:
        return ""
    if _blank(value):
        return value
    clean = _URL_RE.sub(_redact_url, value)
    clean = _AUTH_RE.sub(r"\1: [REDACTED]", clean)
    clean = _SECRET_RE.sub(r"\1=[REDACTED]", clean)
    return _EMAIL_RE.sub("[EMAIL_REDACTED]", clean)


# ---------------------------------------------------------------- severity and CVSS

def _severity_from_number(number: float) -> str | None:
    if number >= 9.0:
        return "critical"
    if number >= 7.0:
        return "high"
    if number >= 4.0:
        return "medium"
    if number > 0.0:
        return "low"
    if number == 0.0:
        return "informational"
    return None


_SEVERITY_WORDS = (
    (r"^(critical|crit|urgent)\b", "critical"),
    (r"^(high|severe|error)\b", "high"),
    (r"^(medium|moderate|warning)\b", "medium"),
    (r"^(low)\b", "low"),
    (r"^(info|informational|note|none)\b", "informational"),
    (r"^(3)$", "high"),
    (r"^(2)$", "medium"),
    (r"^(1)$", "low"),
    (r"^(0)$", "informational"),
)


def convert_severity(value: Any, cvss_score: Any) -> str:
    text = _ps_str(value).strip().lower()
    for pattern, result in _SEVERITY_WORDS:
        if re.search(pattern, text, re.I):
            return result
    number = _try_float(text)
    if number is not None:
        sev = _severity_from_number(number)
        if sev:
            return sev
    if cvss_score is not None:
        score = _try_float(_ps_str(cvss_score))
        if score is not None:
            sev = _severity_from_number(score)
            if sev:
                return sev
    return "not_determined"


_V31_RE = re.compile(
    r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH](?:/[A-Z]{1,3}:[A-Za-z0-9.]+)*$",
    re.I)


def cvss_v31_base_score(vector: str) -> float | None:
    if not _V31_RE.match(vector):
        return None
    metrics = {}
    for part in vector.split("/"):
        match = re.match(r"^([A-Z]{1,3}):([A-Za-z0-9.]+)$", part, re.I)
        if match:
            metrics[match.group(1).upper()] = match.group(2).upper()
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac = {"L": 0.77, "H": 0.44}
    ui = {"N": 0.85, "R": 0.62}
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    changed = metrics["S"] != "U"
    pr = {"N": 0.85, "L": 0.68, "H": 0.50} if changed else {"N": 0.85, "L": 0.62, "H": 0.27}
    exploitability = 8.22 * av[metrics["AV"]] * ac[metrics["AC"]] * pr[metrics["PR"]] * ui[metrics["UI"]]
    isc = 1 - ((1 - cia[metrics["C"]]) * (1 - cia[metrics["I"]]) * (1 - cia[metrics["A"]]))
    if changed:
        impact = 7.52 * (isc - 0.029) - 3.25 * math.pow(isc - 0.02, 15)
    else:
        impact = 6.42 * isc
    if impact <= 0:
        return 0.0
    base = min(1.08 * (impact + exploitability), 10) if changed else min(impact + exploitability, 10)
    return math.ceil((base - 0.0000001) * 10) / 10


_CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.I)
_CWE_RE = re.compile(r"CWE-[0-9]{1,6}", re.I)


def _unique(items: Iterable[Any]) -> list[Any]:
    return list(dict.fromkeys(items))


def _joined_text(value: Any) -> str:
    if isinstance(value, list):
        return " ".join(_ps_str(item) for item in value)
    return _ps_str(value)


class _Collector:
    def __init__(self, max_records: int) -> None:
        self.max_records = max_records
        self.records: list[dict[str, Any]] = []

    def add(self, title: Any = "", asset: Any = "", severity: Any = "", description: Any = "", recommendation: Any = "",
            cve: Any = None, cwe: Any = None, cvss_score: Any = None, cvss_version: Any = "", cvss_vector: Any = "",
            epss_score: Any = None, epss_percentile: Any = None, epss_date: Any = "", kev_status: Any = "",
            kev_date_added: Any = "", kev_due_date: Any = "", kev_checked_at: Any = "",
            kev_ransomware: Any = None, source_record: Any = None, record_type: str = "vulnerability",
            observed_at: Any = "") -> None:
        if len(self.records) >= self.max_records:
            raise ImportParserError(f"La entrada excede el límite de {self.max_records} registros importables.")
        title, asset, severity = _ps_str(title), _ps_str(asset), _ps_str(severity)
        description, recommendation = _ps_str(description), _ps_str(recommendation)
        cvss_version, cvss_vector = _ps_str(cvss_version), _ps_str(cvss_vector)
        cve_ids: list[str] = []
        cwe_ids: list[str] = []
        if cve is not None:
            cve_ids = _unique(m.group(0).upper() for m in _CVE_RE.finditer(_joined_text(cve)))
        if cwe is not None:
            cwe_text = _joined_text(cwe)
            cwe_ids = _unique(m.group(0).upper() for m in _CWE_RE.finditer(cwe_text))
            if not cwe_ids and re.match(r"^\s*[0-9]{1,6}\s*$", cwe_text):
                cwe_ids = ["CWE-" + cwe_text.strip()]
        if re.match(r"^CVSS:3\.1/", cvss_vector, re.I):
            cvss_version = "3.1"
        elif re.match(r"^CVSS:4\.0/", cvss_vector, re.I):
            cvss_version = "4.0"
        calculated, cvss_error = False, ""
        if re.match(r"^CVSS:3\.1/", cvss_vector, re.I):
            computed = cvss_v31_base_score(cvss_vector)
            if computed is None:
                cvss_error = "El vector CVSS 3.1 está incompleto o malformado."
                cvss_score = None
            else:
                provided = _try_float(_ps_str(cvss_score)) if cvss_score is not None else None
                if provided is not None and abs(provided - computed) > 0.05:
                    cvss_error = (f"El score CVSS de la fuente ({_num_text(provided)}) no coincide "
                                  f"con el score calculado del vector ({_num_text(computed)}).")
                    cvss_score = None
                else:
                    cvss_score = computed
                    calculated = True
        elif re.match(r"^CVSS:4\.0/", cvss_vector, re.I):
            computed = cvss_v40_base_score(cvss_vector)
            if computed is None:
                cvss_error = "El vector CVSS 4.0 está incompleto o malformado."
                cvss_score = None
            else:
                provided = _try_float(_ps_str(cvss_score)) if cvss_score is not None else None
                if provided is not None and abs(provided - computed) > 0.05:
                    cvss_error = (f"El score CVSS de la fuente ({_num_text(provided)}) no coincide "
                                  f"con el score calculado del vector ({_num_text(computed)}).")
                    cvss_score = None
                else:
                    cvss_score = computed
                    calculated = True
        safe_title, safe_asset = protect_text(title), protect_text(asset)
        record = {
            "title": "Hallazgo importado sin título" if _blank(safe_title) else safe_title.strip(),
            "asset": "Activo no identificado" if _blank(safe_asset) else safe_asset.strip(),
            "severity": convert_severity(severity, cvss_score),
            "description": protect_text(description),
            "recommendation": protect_text(recommendation),
            "cve_ids": cve_ids,
            "cwe_ids": cwe_ids,
            "cvss_score": None,
            "cvss_version": cvss_version,
            "cvss_vector": cvss_vector,
            "cvss_calculated": calculated,
            "cvss_error": cvss_error,
            "epss_score": None,
            "epss_percentile": None,
            "epss_date": _ps_str(epss_date),
            "kev_status": _ps_str(kev_status),
            "kev_date_added": _ps_str(kev_date_added),
            "kev_due_date": _ps_str(kev_due_date),
            "kev_checked_at": _ps_str(kev_checked_at),
            "kev_ransomware": kev_ransomware,
            "source_record": protect_text(_ps_str(source_record)),
            "record_type": record_type,
            "observed_at": protect_text(_ps_str(observed_at)),
        }
        for key, raw, upper in (("cvss_score", cvss_score, 10), ("epss_score", epss_score, 1),
                                ("epss_percentile", epss_percentile, 1)):
            if raw is not None:
                number = _try_float(_ps_str(raw))
                if number is not None and 0 <= number <= upper:
                    record[key] = number
        self.records.append(record)


# ---------------------------------------------------------------- XML

def _safe_xml(text: str, ignore_dtd: bool) -> XML_ET.Element:
    """Parse XML without entities or external resources and with depth <= 128.

    ignore_dtd=False rejects any DOCTYPE. ignore_dtd=True tolerates a DOCTYPE but rejects
    any entity declaration (stricter than .NET, which only fails when one is referenced).
    """
    data = text.encode("utf-8")
    parser = expat.ParserCreate("utf-8")
    state = {"depth": -1}

    def fail_depth() -> None:
        raise ImportParserError("XML excede la profundidad máxima de 128.")

    def start(_name: str, _attrs: dict[str, str]) -> None:
        state["depth"] += 1
        if state["depth"] > MAX_XML_DEPTH:
            fail_depth()

    def end(_name: str) -> None:
        state["depth"] -= 1

    def child_node(*_args: Any) -> None:
        if state["depth"] + 1 > MAX_XML_DEPTH:
            fail_depth()

    def doctype(*_args: Any) -> None:
        raise ImportParserError("XML con DTD no permitido.")

    def entity(*_args: Any) -> None:
        raise ImportParserError("XML con declaraciones de entidades no permitido.")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = child_node
    parser.CommentHandler = child_node
    parser.ProcessingInstructionHandler = child_node
    if ignore_dtd:
        parser.EntityDeclHandler = entity
    else:
        parser.StartDoctypeDeclHandler = doctype
    try:
        parser.Parse(data, True)
        return cast(XML_ET.Element, ET.fromstring(data))
    except (expat.ExpatError, ET.ParseError) as error:
        raise ImportParserError(f"XML inválido: {error}") from error


def _ln(element: XML_ET.Element) -> str:
    tag = element.tag
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _children(element: XML_ET.Element | None, name: str) -> list[XML_ET.Element]:
    if element is None:
        return []
    return [child for child in element if _ln(child) == name]


def _child(element: XML_ET.Element | None, name: str) -> XML_ET.Element | None:
    for child in _children(element, name):
        return child
    return None


def _inner(element: XML_ET.Element | None) -> str:
    return "" if element is None else "".join(element.itertext())


def _attr(element: XML_ET.Element | None, name: str) -> str:
    return "" if element is None else element.attrib.get(name, "")


def _parse_nmap(root: XML_ET.Element, out: _Collector) -> None:
    host_count = 0
    up_host_count = 0
    scanned_ports_count = 0
    open_ports_count = 0
    for host in _children(root, "host"):
        host_count += 1
        status = _child(host, "status")
        if _attr(status, "state").lower() == "up":
            up_host_count += 1
        if any("addrtype" not in node.attrib for node in _children(host, "address")):
            raise ImportParserError("Nmap: la dirección requiere addrtype.")
        address = ""
        for node in _children(host, "address"):
            if _attr(node, "addrtype").lower() in ("ipv4", "ipv6"):
                address = _attr(node, "addr")
                break
        names = _children(_child(host, "hostnames"), "hostname")
        hostname = _attr(names[0], "name") if names else ""
        target = hostname if hostname else address
        for port in _children(_child(host, "ports"), "port"):
            scanned_ports_count += 1
            if not _attr(_child(port, "state"), "state"):
                raise ImportParserError("Nmap: falta el estado de un puerto.")
            if _attr(_child(port, "state"), "state").lower() != "open":
                continue
            if not target:
                raise ImportParserError("Nmap: host con puerto abierto sin dirección IP ni hostname.")
            service = _child(port, "service")
            if any(not _attr(port, key) for key in ("portid", "protocol")):
                raise ImportParserError("Nmap: puerto abierto sin puerto o protocolo.")
            open_ports_count += 1
            name, product, version = _attr(service, "name"), _attr(service, "product"), _attr(service, "version")
            portid, protocol = _attr(port, "portid"), _attr(port, "protocol")
            label = name or "no determinado"
            product_label = product or "no determinado"
            version_label = version or "no determinada"
            service_description = ("servicio estimado por tabla de puertos"
                                   if _attr(service, "method") == "table" else "servicio reportado")
            description = (f"Nmap reportó el puerto {portid}/{protocol} abierto; {service_description}: {label}; "
                           f"producto: {product_label}; versión: {version_label}.")
            out.add(title=f"Servicio detectado: {target}:{portid}/{protocol}", asset=target,
                    severity="informational", description=description,
                    source_record=f"port:{portid}/{protocol}", record_type="service-observation")
    if open_ports_count == 0:
        asset_label = f"{host_count} host(s) evaluados" if host_count else "Alcance no especificado en XML"
        description = (
            f"Nmap finalizó un XML válido ({host_count} host(s), {up_host_count} activo(s), "
            f"{scanned_ports_count} puerto(s) evaluado(s)) sin puertos en estado 'open'. "
            "La ausencia de puertos abiertos no demuestra seguridad, cierre de hallazgos, "
            "cobertura completa ni ausencia de vulnerabilidades; requiere revisión humana."
        )
        out.add(
            title="Cobertura Nmap sin puertos abiertos reportados",
            asset=asset_label,
            severity="not_determined",
            description=description,
            recommendation=(
                "Conservar el XML original como evidencia y verificar alcance, privilegios, "
                "tiempos y filtros de red antes de emitir conclusiones."
            ),
            source_record="nmaprun:empty-coverage",
            record_type="empty-coverage",
        )


def _parse_openvas(root: XML_ET.Element, out: _Collector) -> None:
    for result in [element for element in root.iter() if _ln(element) == "result"]:
        nvt = _child(result, "nvt")
        if nvt is None:
            raise ImportParserError("OpenVAS: el resultado no contiene nvt.")
        vector = _inner(_child(nvt, "cvss_base_vector"))
        version = "3.1" if re.match(r"^CVSS:3\.1/", vector, re.I) else (
            "4.0" if re.match(r"^CVSS:4\.0/", vector, re.I) else "")
        out.add(title=_inner(_child(nvt, "name")), asset=_inner(_child(result, "host")),
                severity=_inner(_child(result, "severity")), description=_inner(_child(result, "description")),
                recommendation=_inner(_child(nvt, "solution")), cve=_inner(_child(nvt, "cve")),
                cwe=_inner(_child(nvt, "cwe")), cvss_score=_inner(_child(nvt, "cvss_base")),
                cvss_version=version, cvss_vector=vector, source_record=_inner(_child(result, "port")))


def _parse_nessus(root: XML_ET.Element, out: _Collector) -> None:
    if _ln(root) != "NessusClientData_v2":
        raise ImportParserError("La entrada no es NessusClientData_v2 XML.")
    reports = _children(root, "Report")
    if len(reports) != 1:
        raise ImportParserError("El XML Nessus debe contener exactamente un Report.")
    levels = {"0": "informational", "1": "low", "2": "medium", "3": "high", "4": "critical"}
    for host in _children(reports[0], "ReportHost"):
        host_name = _attr(host, "name")
        if _blank(host_name):
            raise ImportParserError("Cada ReportHost de Nessus requiere un nombre.")
        for item in _children(host, "ReportItem"):
            plugin_id, plugin_name, code = _attr(item, "pluginID"), _attr(item, "pluginName"), _attr(item, "severity")
            if not re.match(r"^\d+$", plugin_id) or _blank(plugin_name) or not re.match(r"^[0-4]$", code):
                raise ImportParserError("Cada ReportItem de Nessus requiere pluginID, pluginName y severity válidos.")
            port, protocol = _attr(item, "port"), _attr(item, "protocol")
            description_node = _child(item, "description")
            description = (_inner(description_node) if description_node is not None
                           else "La fuente Nessus no proporciona descripción.")
            description += f" Puerto: {port}; protocolo: {protocol}."
            score_node = _child(item, "cvss3_base_score")
            out.add(title=plugin_name, asset=host_name, severity=levels[code], description=description,
                    recommendation=_inner(_child(item, "solution")),
                    cve=[_inner(node) for node in _children(item, "cve")],
                    cvss_score=_inner(score_node) if score_node is not None else None,
                    cvss_vector=_inner(_child(item, "cvss3_vector")),
                    source_record=f"nessus:{plugin_id}:{port}/{protocol}")


def _parse_burp(root: XML_ET.Element, out: _Collector) -> None:
    if _ln(root) != "issues":
        raise ImportParserError("La entrada no es un informe Burp XML de issues.")
    for item in _children(root, "issue"):
        type_node, name_node, host_node = _child(item, "type"), _child(item, "name"), _child(item, "host")
        if (type_node is None or not re.match(r"^\d+$", _inner(type_node)) or name_node is None
                or _blank(_inner(name_node)) or host_node is None or _blank(_inner(host_node))):
            raise ImportParserError("Cada issue de Burp requiere type, name y host válidos.")
        path_node, detail = _child(item, "path"), _child(item, "issueDetail")
        background, confidence = _child(item, "issueBackground"), _child(item, "confidence")
        remediation = _child(item, "remediationDetail")
        if remediation is None:
            remediation = _child(item, "remediationBackground")
        asset = _inner(host_node).rstrip("/")
        if path_node is not None and _inner(path_node).startswith("/"):
            asset += _inner(path_node)
        if detail is not None:
            description = _inner(detail)
        elif background is not None:
            description = _inner(background)
        else:
            description = "La fuente Burp no proporciona descripción."
        if confidence is not None:
            description += " Confianza declarada por Burp: " + _inner(confidence) + "."
        out.add(title=_inner(name_node), asset=asset, severity=_inner(_child(item, "severity")),
                description=description, recommendation=_inner(remediation),
                source_record="burp-type:" + _inner(type_node), record_type="web-observation")


# ---------------------------------------------------------------- JSON based parsers

def _load_json(text: str) -> Any:
    def reject_constant(name: str) -> Any:
        raise ValueError(f"constante no válida: {name}")

    try:
        return json.loads(text, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise ImportParserError(f"JSON inválido: {error}") from error


def _non_blank_lines(text: str) -> list[str]:
    return [line for line in re.split(r"\r?\n", text) if not _blank(line)]


def _parse_generic(item: Any, out: _Collector) -> None:
    cvss_object = _gpv(item, ["cvss"])
    score = _gpv(item, ["cvss_score", "cvssScore", "base_score", "baseScore"])
    if score is None and cvss_object is not None and not isinstance(cvss_object, str):
        score = _gpv(cvss_object, ["base_score", "baseScore", "score"])
    if score is None and isinstance(cvss_object, str):
        score = cvss_object
    vector = _gtv(item, ["cvss_vector", "vector", "cvssVector"])
    if not vector and cvss_object is not None and not isinstance(cvss_object, str):
        vector = _gtv(cvss_object, ["vector", "vector_string", "vectorString"])
    version = _gtv(item, ["cvss_version", "cvssVersion"])
    if not version and cvss_object is not None and not isinstance(cvss_object, str):
        version = _gtv(cvss_object, ["version"])
    if re.match(r"^CVSS:3\.1/", vector, re.I):
        version = "3.1"
    elif re.match(r"^CVSS:4\.0/", vector, re.I):
        version = "4.0"
    epss_object = _gpv(item, ["epss"])
    epss = _gpv(item, ["epss_score", "epssScore"])
    if epss is None and epss_object is not None and not isinstance(epss_object, str):
        epss = _gpv(epss_object, ["score"])
    if epss is None and isinstance(epss_object, str):
        epss = epss_object
    out.add(
        title=_gtv(item, ["title", "name", "alert", "message", "ruleName"]),
        asset=_gtv(item, ["asset", "host", "hostname", "target", "url", "uri", "location"]),
        severity=_gtv(item, ["severity", "risk", "level", "threat"]),
        description=_gtv(item, ["description", "message", "detail", "evidence"]),
        recommendation=_gtv(item, ["recommendation", "solution", "remediation", "fix"]),
        cve=_gpv(item, ["cve", "cve_id", "cve_ids", "cves"]),
        cwe=_gpv(item, ["cwe", "cwe_id", "cwe_ids", "cwes"]),
        cvss_score=score, cvss_version=version, cvss_vector=vector, epss_score=epss,
        epss_percentile=_gpv(item, ["epss_percentile", "epssPercentile"]),
        epss_date=_gtv(item, ["epss_date", "epss_as_of", "epssDate"]),
        kev_status=_gtv(item, ["kev_status", "kev", "cisa_kev"]),
        kev_date_added=_gtv(item, ["kev_date_added", "kevDateAdded", "date_added"]),
        kev_due_date=_gtv(item, ["kev_due_date", "kevDueDate", "due_date"]),
        kev_checked_at=_gtv(item, ["kev_checked_at", "kevCheckedAt", "checked_at"]),
        kev_ransomware=_gpv(item, ["kev_ransomware", "kevRansomware", "known_ransomware_campaign_use"]),
        source_record=_gtv(item, ["id", "ruleId", "plugin_id", "alertRef", "port"]))


def _parse_sarif(document: Any, out: _Collector) -> None:
    for run in _as_array(_sget(document, "runs")):
        rules = _as_array(_sget(_sget(_sget(run, "tool"), "driver"), "rules"))
        rule_map = {}
        for rule in rules:
            if _truthy(_sget(rule, "id")):
                rule_map[_ps_str(_sget(rule, "id")).lower()] = rule
        for result in _as_array(_sget(run, "results")):
            rule_id = _ps_str(_sget(result, "ruleId"))
            rule = rule_map.get(rule_id.lower())
            properties = _sget(rule, "properties") if rule is not None else None
            location = ""
            locations = _as_array(_sget(result, "locations"))
            if locations:
                first = locations[0]
                location = _ps_str(_sget(_sget(_sget(first, "physicalLocation"), "artifactLocation"), "uri"))
            message = _gtv(_sget(result, "message"), ["text", "markdown"])
            title = _gtv(rule, ["name", "shortDescription"], rule_id) if rule is not None else rule_id
            level = _ps_str(_sget(result, "level"))
            security_severity = _gpv(properties, ["security-severity"])
            cvss_score = _gpv(properties, ["cvssScore", "cvss_score"])
            cvss_vector = _gtv(properties, ["cvssVector", "cvss_vector"])
            if cvss_score is None or not cvss_vector:
                cvss_score, cvss_vector = None, ""
            out.add(
                title=title, asset=location,
                severity=_ps_str(security_severity) if security_severity is not None else level,
                description=message, recommendation=_gtv(rule, ["help", "fullDescription"]),
                cve=_gpv(properties, ["cve", "cve_id"]), cwe=_gpv(properties, ["cwe", "cwe_id"]),
                cvss_score=cvss_score, cvss_version=_gtv(properties, ["cvssVersion"]), cvss_vector=cvss_vector,
                epss_score=_gpv(properties, ["epss"]), epss_percentile=_gpv(properties, ["epssPercentile"]),
                epss_date=_gtv(properties, ["epssDate"]), kev_status=_gtv(properties, ["kevStatus"]),
                kev_date_added=_gtv(properties, ["kevDateAdded"]), kev_due_date=_gtv(properties, ["kevDueDate"]),
                kev_checked_at=_gtv(properties, ["kevCheckedAt"]),
                kev_ransomware=_gpv(properties, ["kevRansomware"]), source_record=rule_id)


def _parse_zap(document: Any, out: _Collector) -> None:
    for site in _as_array(_sget(document, "site")):
        for alert in _as_array(_sget(site, "alerts")):
            instances = _as_array(_sget(alert, "instances"))
            if not instances:
                instances = [None]
            for instance in instances:
                asset = _gtv(instance, ["uri"], _ps_str(_sget(site, "name")))
                out.add(title=_gtv(alert, ["alert", "name"]), asset=asset,
                        severity=_gtv(alert, ["riskdesc", "riskcode"]),
                        description=_gtv(alert, ["desc"]) + " " + _gtv(instance, ["evidence"]),
                        recommendation=_gtv(alert, ["solution"]), cwe=_gpv(alert, ["cweid"]),
                        source_record=_gtv(alert, ["alertRef", "pluginid"]), record_type="web-observation")


def _parse_nuclei(text: str, out: _Collector) -> None:
    for number, line in enumerate(re.split(r"\r?\n", text), start=1):
        if _blank(line):
            continue
        try:
            item = _load_json(line)
        except ImportParserError as error:
            raise ImportParserError(f"Nuclei JSONL inválido en la línea {number}: {error}") from error
        template = _gtv(item, ["template-id"])
        info = _gpv(item, ["info"])
        if not template or info is None or isinstance(info, (str, list)):
            raise ImportParserError(f"Nuclei JSONL: la línea {number} requiere template-id e info.")
        classification = _gpv(info, ["classification"])
        out.add(title=_gtv(info, ["name"], template), asset=_gtv(item, ["matched-at", "host"]),
                severity=_gtv(info, ["severity"]),
                description=_gtv(info, ["description"], "La fuente Nuclei no proporciona una descripción del resultado."),
                recommendation=_gtv(info, ["remediation"]), cve=_gpv(classification, ["cve-id"]),
                cwe=_gpv(classification, ["cwe-id"]), source_record=template)


def _parse_trivy(document: Any, out: _Collector) -> None:
    found, results = _prop(document, "Results")
    if isinstance(document, list) or not found or not isinstance(results, list):
        raise ImportParserError("Trivy JSON requiere un arreglo Results.")
    for result in results:
        if result is None or isinstance(result, (str, list)):
            raise ImportParserError("Resultado Trivy inválido.")
        target = _gtv(result, ["Target"])
        if not target:
            raise ImportParserError("Cada resultado Trivy requiere Target.")
        present, vulnerabilities = _prop(result, "Vulnerabilities")
        if present and vulnerabilities is not None:
            if not isinstance(vulnerabilities, list):
                raise ImportParserError("Vulnerabilities de Trivy debe ser un arreglo.")
            for vulnerability in vulnerabilities:
                identifier, package = _gtv(vulnerability, ["VulnerabilityID"]), _gtv(vulnerability, ["PkgName"])
                if not identifier or not package:
                    raise ImportParserError("Cada vulnerabilidad Trivy requiere VulnerabilityID y PkgName.")
                installed = _gtv(vulnerability, ["InstalledVersion"], "no determinada")
                fixed = _gtv(vulnerability, ["FixedVersion"])
                description = _gtv(vulnerability, ["Description"], "Trivy reportó una vulnerabilidad pendiente de validación.")
                description += f" Paquete: {package}; versión instalada: {installed}."
                recommendation = f"Revisar actualización a versión corregida indicada por la fuente: {fixed}." if fixed else ""
                cve = identifier if re.match(r"^CVE-\d{4}-\d{4,}$", identifier, re.I) else None
                out.add(title=_gtv(vulnerability, ["Title"], identifier), asset=target,
                        severity=_gtv(vulnerability, ["Severity"]), description=description,
                        recommendation=recommendation, cve=cve, cwe=_gpv(vulnerability, ["CweIDs"]),
                        source_record=identifier)
        present, misconfigs = _prop(result, "Misconfigurations")
        if present and misconfigs is not None:
            if not isinstance(misconfigs, list):
                raise ImportParserError("Misconfigurations de Trivy debe ser un arreglo.")
            for item in misconfigs:
                if not isinstance(item, dict):
                    raise ImportParserError("Entrada Misconfiguration de Trivy inválida.")
                identifier = _gtv(item, ["ID", "AVDID"], "TRIVY-MISCONFIG")
                title = _gtv(item, ["Title"], identifier)
                message = _gtv(item, ["Message"], "")
                description = _gtv(item, ["Description"], "Trivy reportó una mala configuración pendiente de validación.")
                if message:
                    description += f" Detalle: {message}"
                cause = _gpv(item, ["CauseMetadata"])
                if isinstance(cause, dict):
                    start_line = _gtv(cause, ["StartLine"])
                    end_line = _gtv(cause, ["EndLine"])
                    if start_line:
                        loc = f"{start_line}-{end_line}" if end_line and end_line != start_line else start_line
                        description += f" Líneas: {loc}."
                recommendation = _gtv(item, ["Resolution"], "Revisar y corregir la configuración insegura según la política de seguridad.")
                out.add(title=f"Trivy Misconfig ({identifier}): {title}", asset=target,
                        severity=_gtv(item, ["Severity"]), description=description,
                        recommendation=recommendation, source_record=f"trivy-misconfig:{identifier}",
                        record_type="iac-misconfiguration")
        present, secrets = _prop(result, "Secrets")
        if present and secrets is not None:
            if not isinstance(secrets, list):
                raise ImportParserError("Secrets de Trivy debe ser un arreglo.")
            for item in secrets:
                if not isinstance(item, dict):
                    raise ImportParserError("Entrada Secret de Trivy inválida.")
                rule_id = _gtv(item, ["RuleID"], "trivy-secret")
                category = _gtv(item, ["Category"], "secret")
                title = _gtv(item, ["Title"], rule_id)
                start_line = _gtv(item, ["StartLine"])
                end_line = _gtv(item, ["EndLine"])
                loc = f" líneas {start_line}-{end_line}" if start_line and end_line and end_line != start_line else (f" línea {start_line}" if start_line else "")
                description = (f"Trivy detectó un posible secreto expuesto (categoría: {category}, regla: {rule_id}){loc}. "
                               "El valor coincidente se omite y redacta localmente ([REDACTED]).")
                out.add(title=f"Trivy Secret ({rule_id}): {title}", asset=target,
                        severity=_gtv(item, ["Severity"], "high"), description=description,
                        recommendation="Rotar y revocar la credencial potencialmente expuesta, y retirarla del artefacto o historial.",
                        source_record=f"trivy-secret:{rule_id}", record_type="secret-exposure")
        present, licenses = _prop(result, "Licenses")
        if present and licenses is not None:
            if not isinstance(licenses, list):
                raise ImportParserError("Licenses de Trivy debe ser un arreglo.")
            for item in licenses:
                if not isinstance(item, dict):
                    raise ImportParserError("Entrada License de Trivy inválida.")
                name = _gtv(item, ["Name"], "Licencia no especificada")
                package = _gtv(item, ["PkgName"], "")
                category = _gtv(item, ["Category"], "unknown")
                file_path = _gtv(item, ["FilePath"], "")
                confidence = _gtv(item, ["Confidence"], "")
                details = [f"Licencia: {name}", f"categoría: {category}"]
                if package:
                    details.append(f"paquete: {package}")
                if file_path:
                    details.append(f"archivo: {file_path}")
                if confidence:
                    details.append(f"confianza: {confidence}")
                description = "Trivy reportó un hallazgo de licencia (" + "; ".join(details) + ")."
                recommendation = "Verificar compatibilidad legal y cumplimiento de obligaciones de la licencia antes de distribuir."
                out.add(title=f"Trivy License ({name}): {package or target}", asset=target,
                        severity=_gtv(item, ["Severity"], "informational"), description=description,
                        recommendation=recommendation, source_record=f"trivy-license:{name}",
                        record_type="license-finding")


def _wazuh_shape(document: Any) -> bool:
    return (isinstance(document, dict) and _has(document, "rule") and _has(document, "agent")
            and _has(document, "timestamp"))


def _parse_wazuh(text: str, out: _Collector) -> None:
    try:
        loaded = _load_json(text)
        documents = loaded if isinstance(loaded, list) else [loaded]
    except ImportParserError:
        documents = []
        for number, line in enumerate(re.split(r"\r?\n", text), start=1):
            if _blank(line):
                continue
            try:
                documents.append(_load_json(line))
            except ImportParserError as error:
                raise ImportParserError(f"Wazuh JSONL: línea {number} inválida.") from error
    for event in documents:
        if not _wazuh_shape(event):
            raise ImportParserError("Wazuh requiere rule, agent y timestamp por alerta.")
        rule, agent = _gpv(event, ["rule"]), _gpv(event, ["agent"])
        identifier, level = _gtv(rule, ["id"]), _gtv(rule, ["level"])
        description = _gtv(rule, ["description"])
        agent_id, agent_name = _gtv(agent, ["id"]), _gtv(agent, ["name"])
        timestamp = _gtv(event, ["timestamp"])
        level_number = _try_int(level)
        if (not re.match(r"^\d+$", identifier) or level_number is None or level_number < 0 or level_number > 16
                or not description or (not agent_id and not agent_name) or not timestamp):
            raise ImportParserError(
                "Alerta Wazuh inválida: se requieren regla, nivel 0-16, descripción, agente y timestamp.")
        target = agent_name if agent_name else f"Agente Wazuh {agent_id}"
        out.add(title=f"Alerta Wazuh regla {identifier}", asset=target,
                description=f"Alerta de regla Wazuh nivel {level_number}: {description}. "
                            f"Fecha declarada por la fuente: {timestamp}.",
                recommendation="Correlacionar la alerta y verificar su contexto antes de concluir impacto o incidente.",
                source_record=f"wazuh-rule:{identifier}", record_type="alert-observation", observed_at=timestamp)


_ID_RE = r"^[A-Za-z0-9._:-]{1,256}$"


def _parse_bloodhound(document: Any, out: _Collector) -> None:
    if (not isinstance(document, dict) or not _has(document, "meta") or not _has(document, "data")
            or not isinstance(_raw(document, "data"), list)):
        raise ImportParserError("BloodHound requiere meta y un arreglo data.")
    meta = _raw(document, "meta")
    kind, version = _gtv(meta, ["type"]), _gtv(meta, ["version"])
    if kind.lower() not in ("users", "groups", "computers") or version.lower() not in ("5", "6"):
        raise ImportParserError(f"BloodHound: tipo o versión no soportados: {kind} / {version}.")
    for node in _raw(document, "data"):
        object_id = _gtv(node, ["ObjectIdentifier"])
        if not re.match(_ID_RE, object_id):
            raise ImportParserError("BloodHound: ObjectIdentifier ausente o inválido.")
        asset = f"Objeto AD {object_id}"
        out.add(title=f"Objeto de directorio observado ({kind})", asset=asset, severity="informational",
                description=f"La colección BloodHound versión {version} contiene el objeto {object_id}. "
                            "Esto no confirma una vulnerabilidad.",
                recommendation="Corroborar el objeto y sus relaciones en el contexto del directorio.",
                source_record=f"bloodhound-object:{kind}:{object_id}", record_type="directory-observation")
        for field in ("Aces", "Members", "AllowedToDelegate", "AllowedToAct"):
            present, value = _prop(node, field)
            if not present or value is None:
                continue
            if not isinstance(value, list):
                raise ImportParserError(f"BloodHound: {field} debe ser un arreglo.")
            for edge in value:
                if field == "Aces":
                    other, relation = _gtv(edge, ["PrincipalSID"]), _gtv(edge, ["RightName"])
                else:
                    other, relation = _gtv(edge, ["ObjectIdentifier"]), field
                if not re.match(_ID_RE, other) or not re.match(r"^[A-Za-z0-9._:-]{1,128}$", relation):
                    raise ImportParserError(f"BloodHound: relación {field} incompleta o inválida.")
                out.add(title=f"Relación de directorio observada ({field})", asset=asset, severity="informational",
                        description=f"La colección declara {field} / {relation} entre {object_id} y {other}. "
                                    "No se verificó su vigencia ni se infiere explotación.",
                        recommendation="Validar autorización, vigencia y contexto antes de interpretar la relación.",
                        source_record=f"bloodhound-edge:{field}:{relation}:{other}",
                        record_type="directory-observation")


def _parse_legion(document: Any, out: _Collector) -> None:
    if (not isinstance(document, dict) or not isinstance(_raw(document, "hosts"), list)
            or not isinstance(_raw(document, "screenshots"), dict)):
        raise ImportParserError("Legion JSON requiere hosts[] y screenshots como objeto.")
    for entry in _raw(document, "hosts"):
        target = _gtv(entry, ["ip", "hostname", "ipv4", "ipv6"])
        if (not target or not isinstance(_raw(entry, "ports"), list)
                or not isinstance(_raw(entry, "cves"), list)):
            raise ImportParserError("Legion JSON: cada host requiere dirección y arreglos ports y cves.")
        out.add(title="Host registrado en Legion", asset=target, severity="informational",
                description="El proyecto Legion contiene este host; su presencia no demuestra que estuviera "
                            "accesible ni que exista una vulnerabilidad.",
                recommendation="Corroborar el origen, fecha y estado del activo.",
                source_record="legion-host", record_type="host-observation")
        for port in _raw(entry, "ports"):
            if _gtv(port, ["state"]).lower() != "open":
                continue
            port_number = _try_int(_gtv(port, ["portId"]))
            protocol = _gtv(port, ["protocol"]).lower()
            if port_number is None or port_number < 1 or port_number > 65535 or protocol not in ("tcp", "udp", "sctp"):
                raise ImportParserError("Legion JSON: puerto abierto o protocolo inválido.")
            service = _gpv(port, ["service"])
            out.add(title=f"Servicio reportado en Legion: {port_number}/{protocol}", asset=target,
                    severity="informational",
                    description=f"Puerto reportado abierto: {port_number}/{protocol}; "
                                f"servicio: {_gtv(service, ['name'], 'no determinado')}; "
                                f"producto: {_gtv(service, ['product'], 'no determinado')}; "
                                f"versión: {_gtv(service, ['version'], 'no determinada')}. "
                                "La observación requiere verificación.",
                    recommendation="Corroborar exposición y contexto del servicio.",
                    source_record=f"legion-port:{port_number}/{protocol}", record_type="service-observation")
        for cve_entry in _raw(entry, "cves"):
            name = _gtv(cve_entry, ["name"])
            if not name:
                raise ImportParserError("Legion JSON: una entrada CVE no tiene nombre.")
            declared = _gtv(cve_entry, ["severity"], "no determinada")
            out.add(title=f"Referencia de Legion: {name}", asset=target,
                    description=f"Legion registra esta referencia con severidad declarada {declared}; "
                                "no se verificó la afectación del activo.",
                    recommendation="Verificar identificador, producto, versión y evidencia de afectación.",
                    cve=name, source_record=f"legion-cve:{name}", record_type="vulnerability")


# ---------------------------------------------------------------- text parsers

_INDICATOR_RE = re.compile(
    r"\b(?:https?://[^\s<>\"']+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}"
    r"|(?:\d{1,3}\.){3}\d{1,3}|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b", re.I)


def _parse_ioc(text: str, kind: str, out: _Collector) -> None:
    indicators = _unique(m.group(0).rstrip(".,;)]") for m in _INDICATOR_RE.finditer(text))
    for indicator in indicators:
        out.add(title=f"IoC pendiente de verificación: {indicator}", asset=indicator, severity="informational",
                description=f"Indicador extraído localmente de una entrada {kind}. No se afirma que sea malicioso; "
                            "requiere corroboración con fuente autorizada.",
                recommendation="Confirmar contexto y consultar fuentes de reputación aprobadas después de "
                               "autorización explícita.",
                source_record="local-indicator-extraction", record_type="ioc")
    if not indicators:
        out.add(title=f"Entrada {kind} sin IoCs reconocidos", asset="Activo no identificado",
                severity="informational",
                description="El análisis local no encontró indicadores con los patrones soportados.",
                source_record="local-indicator-extraction", record_type="ioc")


def _strip_html(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _parse_email(text: str, out: _Collector, raw_bytes: bytes | None = None) -> None:
    message_bytes = raw_bytes if raw_bytes is not None else text.encode("utf-8", errors="replace")
    msg = email.message_from_bytes(message_bytes, policy=email_policy.default)
    from_hdr = str(msg.get("From", "") or "")
    sender_match = re.search(r"@([^>\s;,]+)", from_hdr)
    domain = sender_match.group(1).rstrip(">") if sender_match else ""
    subject = str(msg.get("Subject", "") or "")
    date_hdr = str(msg.get("Date", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")
    return_path = str(msg.get("Return-Path", "") or "")
    msg_id = str(msg.get("Message-ID", "") or "")
    auth_values = msg.get_all("Authentication-Results") or []
    auth_text = " | ".join(re.sub(r"\s+", " ", str(v)).strip() for v in auth_values)
    received_hops = len(msg.get_all("Received") or [])

    parts_count = 0
    body_chunks = []
    attachments = []
    for part in msg.walk():
        parts_count += 1
        if parts_count > MAX_MIME_PARTS:
            break
        if part.is_multipart():
            continue
        content_type = (part.get_content_type() or "application/octet-stream").lower()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        raw_decoded = part.get_payload(decode=True)
        if isinstance(raw_decoded, bytes):
            payload: bytes = raw_decoded
        else:
            raw_payload = part.get_payload()
            payload = raw_payload.encode("utf-8", errors="replace") if isinstance(raw_payload, str) else b""
        if filename or disposition == "attachment":
            sha256 = hashlib.sha256(payload).hexdigest().upper()
            attachments.append({
                "filename": str(filename or "adjunto-sin-nombre"),
                "content_type": content_type,
                "size_bytes": len(payload),
                "sha256": sha256,
            })
        elif content_type == "text/plain":
            charset = part.get_content_charset() or "utf-8"
            body_chunks.append(payload.decode(charset, errors="replace"))
        elif content_type == "text/html":
            charset = part.get_content_charset() or "utf-8"
            body_chunks.append(_strip_html(payload.decode(charset, errors="replace")))

    details = []
    if auth_text:
        details.append(f"Authentication-Results preservado localmente: {auth_text}")
    else:
        details.append("No se encontró un encabezado Authentication-Results; el importador no consultó DNS ni servicios externos.")
    if subject:
        details.append(f"Asunto: {subject}")
    if date_hdr:
        details.append(f"Fecha declarada: {date_hdr}")
    if reply_to:
        details.append(f"Reply-To: {reply_to}")
    if return_path:
        details.append(f"Return-Path: {return_path}")
    if msg_id:
        details.append(f"Message-ID: {msg_id}")
    details.append(f"Saltos Received: {received_hops}; partes MIME inspeccionadas: {min(parts_count, MAX_MIME_PARTS)}; adjuntos: {len(attachments)}.")
    if parts_count > MAX_MIME_PARTS:
        details.append(f"Análisis MIME acotado al límite preventivo de {MAX_MIME_PARTS} partes.")

    out.add(title="Revisión local de autenticación y estructura MIME de correo",
            asset=domain if domain else "Dominio remitente no determinado", severity="informational",
            description=" ".join(details),
            recommendation="Verificar SPF/DKIM/DMARC con el administrador del dominio y corroborar el resultado "
                           "con el proveedor receptor.",
            source_record="local-email-mime-review", record_type="email")

    for att in attachments:
        out.add(
            title=f"Adjunto MIME: {att['filename']}",
            asset=att["sha256"],
            severity="informational",
            description=(f"Adjunto extraído en memoria (sin escritura ni ejecución). Tipo: {att['content_type']}; "
                         f"tamaño: {att['size_bytes']} bytes; SHA-256: {att['sha256']}."),
            recommendation="Analizar el adjunto en entorno aislado autorizado antes de abrirlo.",
            source_record="local-email-attachment", record_type="email-attachment",
        )

    combined_text = "\n".join([from_hdr, reply_to, return_path, subject, auth_text] + body_chunks) if body_chunks else text
    _parse_ioc(combined_text, "correo", out)


def _parse_csv(text: str, out: _Collector) -> None:
    previous_limit = csv.field_size_limit()
    csv.field_size_limit(MAX_INPUT_BYTES)
    try:
        rows = (row for row in csv.reader(io.StringIO(text, newline="")) if row)
        first = next(rows, None)
        if first is None:
            return
        headers = [header if header else f"H{index + 1}" for index, header in enumerate(first)]
        if len({header.lower() for header in headers}) != len(headers):
            raise ImportParserError("CSV con encabezados duplicados.")
        for row in rows:
            _parse_generic({header: (row[index] if index < len(row) else None)
                            for index, header in enumerate(headers)}, out)
    except csv.Error as error:
        raise ImportParserError(f"CSV inválido: {error}") from error
    finally:
        csv.field_size_limit(previous_limit)


def _parse_openscap(root: XML_ET.Element, out: _Collector) -> None:
    target_name = ""
    for elem in root.iter():
        ln = _ln(elem)
        if ln in ("target", "target-address", "host", "target-facts"):
            if elem.text and elem.text.strip():
                target_name = elem.text.strip()
                break
    for rr in root.iter():
        if "rule-result" in _ln(rr).lower():
            idref = rr.attrib.get("idref") or rr.attrib.get("id") or "Regla OpenSCAP"
            res_elem = _child(rr, "result")
            res_text = res_elem.text.strip() if (res_elem is not None and res_elem.text) else "unknown"
            if res_text.lower() in ("pass", "notapplicable", "not_applicable"):
                continue
            sev = rr.attrib.get("severity") or rr.attrib.get("weight") or "medium"
            ident = _child(rr, "ident")
            cve_id = ident.text.strip() if (ident is not None and ident.text and "CVE" in ident.text.upper()) else None
            out.add(
                title=f"OpenSCAP: {idref} ({res_text})",
                asset=target_name if target_name else "Activo OpenSCAP",
                severity=sev,
                description=f"Resultado de evaluación OpenSCAP/XCCDF: {res_text}. Regla: {idref}.",
                cve=cve_id,
                source_record="openscap-xccdf",
                record_type="compliance"
            )


def _parse_tenable(obj_or_root: Any, out: _Collector) -> None:
    if isinstance(obj_or_root, dict):
        items = _gpv(obj_or_root, ["vulnerabilities", "findings", "assets", "workloads", "data"]) or [obj_or_root]
        if not isinstance(items, list):
            items = [items]
        for item in items:
            if not isinstance(item, dict):
                continue
            title = _gtv(item, ["plugin_name", "title", "name", "vulnerability_name"], "Vulnerabilidad Tenable")
            asset = _gtv(item, ["asset_name", "hostname", "ip", "asset", "target", "ipv4"], "Activo Tenable")
            sev = _gtv(item, ["severity", "risk_factor", "severity_name"], "medium")
            desc = _gtv(item, ["description", "synopsis", "output"], "Exportación Tenable TI/OT")
            recom = _gtv(item, ["solution", "recommendation"], "")
            cve = _gpv(item, ["cve", "cve_id", "cves"])
            cvss = _gpv(item, ["cvss", "cvss3_base_score", "cvss_base_score"])
            cvss_vec = _gtv(item, ["cvss3_vector", "cvss_vector"], "")
            out.add(
                title=f"Tenable: {title}",
                asset=asset,
                severity=sev,
                description=desc,
                recommendation=recom,
                cve=cve,
                cvss_score=cvss if isinstance(cvss, (int, float)) else None,
                cvss_vector=cvss_vec if isinstance(cvss_vec, str) else "",
                source_record="tenable-import",
                record_type="vulnerability"
            )
    else:
        for elem in obj_or_root.iter():
            if _ln(elem) in ("ReportItem", "vulnerability", "finding", "item"):
                title = elem.attrib.get("pluginName") or _gtv(elem, ["title", "name"], "Vulnerabilidad Tenable")
                sev = elem.attrib.get("severity") or _gtv(elem, ["severity", "risk_factor"], "medium")
                desc = _gtv(elem, ["description", "synopsis"], "")
                recom = _gtv(elem, ["solution"], "")
                cve = _gtv(elem, ["cve"], "")
                out.add(
                    title=f"Tenable: {title}",
                    asset="Activo Tenable",
                    severity=sev,
                    description=desc,
                    recommendation=recom,
                    cve=cve if cve else None,
                    source_record="tenable-xml",
                    record_type="vulnerability"
                )

def _parse_qualys(obj_or_root: Any, out: _Collector) -> None:
    if isinstance(obj_or_root, dict):
        findings = _gpv(obj_or_root, ["findings", "vulns", "data", "results", "WAS_FINDING"]) or [obj_or_root]
        if not isinstance(findings, list):
            findings = [findings]
        for item in findings:
            if not isinstance(item, dict):
                continue
            title = _gtv(item, ["title", "name", "qid_title"], "Hallazgo Qualys")
            asset = _gtv(item, ["ip", "dns", "host", "asset", "url", "target"], "Activo Qualys")
            sev = _gtv(item, ["severity", "severity_level", "risk"], "medium")
            desc = _gtv(item, ["diagnosis", "description", "results"], "Exportación Qualys VM/WAS")
            recom = _gtv(item, ["solution", "recommendation"], "")
            cve = _gpv(item, ["cve", "cve_id", "cves"])
            out.add(
                title=f"Qualys: {title}", asset=asset, severity=sev, description=desc,
                recommendation=recom, cve=cve, source_record="qualys-import", record_type="vulnerability"
            )
    else:
        for elem in obj_or_root.iter():
            if _ln(elem) in ("VULN", "DETECTION", "FINDING", "RECORD", "WAS_FINDING"):
                title = _gtv(elem, ["TITLE", "NAME", "QID_TITLE"], "Hallazgo Qualys")
                asset = _gtv(elem, ["IP", "DNS", "HOST", "URL", "ASSET"], "Activo Qualys")
                sev = _gtv(elem, ["SEVERITY", "SEVERITY_LEVEL"], "3")
                desc = _gtv(elem, ["DIAGNOSIS", "DESCRIPTION", "RESULTS"], "")
                recom = _gtv(elem, ["SOLUTION"], "")
                cve = _gtv(elem, ["CVE_ID", "CVE"], "")
                out.add(
                    title=f"Qualys: {title}", asset=asset, severity=sev, description=desc,
                    recommendation=recom, cve=cve if cve else None, source_record="qualys-xml", record_type="vulnerability"
                )


def _parse_crowdstrike(document: Any, out: _Collector) -> None:
    resources = _gpv(document, ["resources", "detections", "vulnerabilities", "incidents", "alerts"]) or [document]
    if not isinstance(resources, list):
        resources = [resources]
    for item in resources:
        if not isinstance(item, dict):
            continue
        vuln_info = _raw(item, "vulnerability") if _has(item, "vulnerability") else item
        device = _raw(item, "device") if _has(item, "device") else item
        title = _gtv(vuln_info, ["title", "name", "cve_id", "detection_type", "tactic"], "Detección CrowdStrike Falcon")
        asset = _gtv(device, ["hostname", "computer_name", "local_ip", "device_id", "aid"], "Host CrowdStrike")
        sev = _gtv(item, ["severity", "risk_score", "confidence"], "high")
        status = _gtv(item, ["status", "state"], "new")
        desc = _gtv(vuln_info, ["description", "details", "summary"], f"Alerta / Vulnerabilidad Falcon ({status})")
        recom = _gtv(vuln_info, ["remediation", "recommendation", "action_taken"], "")
        cve = _gpv(item, ["cve", "cve_id", "id"])
        out.add(
            title=f"CrowdStrike: {title}", asset=asset, severity=sev, description=desc,
            recommendation=recom, cve=cve, source_record="crowdstrike-falcon", record_type="detection"
        )



def _parse_sentinelone(document: Any, out: _Collector) -> None:
    items = _gpv(document, ["data", "threats", "alerts", "results"]) or [document]
    if not isinstance(items, list):
        items = [items]
    for item in items:
        if not isinstance(item, dict):
            continue
        threat_info = _raw(item, "threatInfo") if _has(item, "threatInfo") else item
        agent_info = _raw(item, "agentRealtimeInfo") if _has(item, "agentRealtimeInfo") else (_raw(item, "agentDetectionInfo") if _has(item, "agentDetectionInfo") else item)
        title = _gtv(threat_info, ["threatName", "title", "classification", "fileDisplayName"], "Amenaza SentinelOne")
        asset = _gtv(agent_info, ["agentComputerName", "computerName", "agentIp", "agentId"], "Host SentinelOne")
        sev = _gtv(threat_info, ["confidenceLevel", "severity", "rank"], "high")
        status = _gtv(item, ["mitigationStatus", "analystVerdict", "incidentStatus"], "detected")
        desc = _gtv(threat_info, ["description", "storyline", "filePath"], f"Alerta SentinelOne ({status})")
        cve = _gpv(item, ["cve", "cveId", "cves"])
        out.add(
            title=f"SentinelOne: {title}", asset=asset, severity=sev, description=desc,
            cve=cve, source_record="sentinelone-api", record_type="detection"
        )


def _parse_stix(document: Any, out: _Collector) -> None:
    objects = _gpv(document, ["objects"]) or []
    if not isinstance(objects, list):
        objects = [objects]
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        stix_type = _gtv(obj, ["type"], "")
        if stix_type in ("vulnerability", "indicator", "attack-pattern", "malware", "threat-actor", "intrusion-set", "observed-data", "course-of-action"):
            name = _gtv(obj, ["name", "id"], f"Objeto STIX ({stix_type})")
            desc = _gtv(obj, ["description", "pattern"], f"Inteligencia STIX 2.1 ({stix_type})")
            ext_refs = _gpv(obj, ["external_references"]) or []
            cve_list = []
            if isinstance(ext_refs, list):
                for ref in ext_refs:
                    if isinstance(ref, dict):
                        ext_id = _gtv(ref, ["external_id"], "")
                        if "CVE" in ext_id.upper():
                            cve_list.append(ext_id)
            pattern = _gtv(obj, ["pattern"], "")
            rec = f"Patrón STIX: {pattern}" if pattern else ""
            out.add(
                title=f"STIX ({stix_type}): {name}", asset="Fuente STIX/TAXII",
                severity="medium" if stix_type in ("vulnerability", "malware") else "informational",
                description=desc, recommendation=rec, cve=cve_list if cve_list else None,
                source_record=f"stix-2.1-{stix_type}", record_type="threat_intelligence"
            )


# ---------------------------------------------------------------- DFIR native offline parsers

_PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_EWF_E01_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
_EWF_L01_MAGIC = b"LVF\x09\x0d\x0a\xff\x00"
_AD1_MAGIC = b"ADSEGMENTEDFILE"
_LIME_MAGIC = b"EMiL"
_NOTABLE_PORTS = {21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 1433, 3306, 3389, 4444, 5985, 5986, 8080, 8443}
_FS_SIGS = (
    (3, b"NTFS    ", "NTFS"),
    (54, b"FAT16   ", "FAT16"),
    (82, b"FAT32   ", "FAT32"),
    (1080, b"\x53\xef", "ext2/3/4"),
    (0, b"hsqs", "SquashFS (LE)"),
    (0, b"sqsh", "SquashFS (BE)"),
)


def _decode_packet_frame(frame: bytes, linktype: int) -> tuple[str, str, str, int | None, int | None] | None:
    offset = 0
    ethertype = None
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = struct.unpack("!H", frame[16:18])[0]
            offset = 18
    elif linktype == 101:  # Raw IP
        if not frame:
            return None
        version = frame[0] >> 4
        ethertype = 0x0800 if version == 4 else (0x86DD if version == 6 else None)
    elif linktype == 113 and len(frame) >= 16:  # Linux cooked SLL
        ethertype = struct.unpack("!H", frame[14:16])[0]
        offset = 16
    elif linktype == 0 and len(frame) >= 4:  # BSD Loopback
        family = struct.unpack("<I", frame[:4])[0]
        ethertype = 0x0800 if family == 2 else (0x86DD if family in (24, 28, 30) else None)
        offset = 4
    else:
        return None

    if ethertype == 0x0800 and len(frame) >= offset + 20:  # IPv4
        ihl = (frame[offset] & 0x0F) * 4
        proto = frame[offset + 9]
        src_ip = str(ipaddress.IPv4Address(frame[offset + 12:offset + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[offset + 16:offset + 20]))
        l4_offset = offset + ihl
    elif ethertype == 0x86DD and len(frame) >= offset + 40:  # IPv6
        proto = frame[offset + 6]
        src_ip = str(ipaddress.IPv6Address(frame[offset + 8:offset + 24]))
        dst_ip = str(ipaddress.IPv6Address(frame[offset + 24:offset + 40]))
        l4_offset = offset + 40
    else:
        return None

    proto_name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(proto, f"IP-{proto}")
    sport = dport = None
    if proto in (6, 17) and len(frame) >= l4_offset + 4:
        sport, dport = struct.unpack("!HH", frame[l4_offset:l4_offset + 4])
    return src_ip, dst_ip, proto_name, sport, dport


def _parse_pcap(data: bytes, out: _Collector) -> None:
    if len(data) < 24:
        raise ImportParserError("PCAP/PCAPNG demasiado corto para contener una cabecera válida.")
    magic = data[:4]
    packets: list[tuple[bytes, int]] = []
    timestamps: list[float] = []
    if magic in _PCAP_MAGICS:
        endian, ts_div = _PCAP_MAGICS[magic]
        v_maj, v_min, _, _, snaplen, network = struct.unpack(endian + "HHIIII", data[4:24])
        linktype = network & 0x0FFFFFFF
        pos = 24
        fmt_label = f"PCAP v{v_maj}.{v_min}"
        while pos + 16 <= len(data) and len(packets) < MAX_PCAP_PACKETS:
            ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(endian + "IIII", data[pos:pos + 16])
            pos += 16
            if incl_len > MAX_INPUT_BYTES or pos + incl_len > len(data):
                break
            timestamps.append(ts_sec + (ts_sub / ts_div))
            packets.append((data[pos:pos + incl_len], linktype))
            pos += incl_len
    elif magic == _PCAPNG_MAGIC:
        fmt_label = "PCAPNG"
        pos = 0
        endian = "<"
        linktypes: list[int] = []
        while pos + 12 <= len(data) and len(packets) < MAX_PCAP_PACKETS:
            if data[pos:pos + 4] == _PCAPNG_MAGIC:
                if pos + 28 > len(data):
                    break
                bom = data[pos + 8:pos + 12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else (">" if bom == b"\x1a\x2b\x3c\x4d" else endian)
                linktypes = []
            block_type, block_len = struct.unpack(endian + "II", data[pos:pos + 8])
            if block_len < 12 or pos + block_len > len(data):
                break
            body = data[pos + 8:pos + block_len - 4]
            if block_type == 1 and len(body) >= 8:  # Interface Description Block
                linktypes.append(struct.unpack(endian + "H", body[:2])[0])
            elif block_type == 6 and len(body) >= 20:  # Enhanced Packet Block
                iface_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack(endian + "IIIII", body[:20])
                lt = linktypes[iface_id] if iface_id < len(linktypes) else 1
                if 20 + cap_len <= len(body):
                    ts_val = ((ts_hi << 32) | ts_lo) / 1e6
                    timestamps.append(ts_val)
                    packets.append((body[20:20 + cap_len], lt))
            elif block_type == 3 and len(body) >= 4:  # Simple Packet Block
                lt = linktypes[0] if linktypes else 1
                packets.append((body[4:], lt))
            pos += block_len
    else:
        raise ImportParserError("Cabecera PCAP/PCAPNG no reconocida.")

    protos: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    ports: Counter[int] = Counter()
    flows: Counter[tuple[str, str, str, int | None]] = Counter()
    decoded = 0
    for frame, lt in packets:
        info = _decode_packet_frame(frame, lt)
        if not info:
            continue
        decoded += 1
        src_ip, dst_ip, proto_name, sport, dport = info
        protos[proto_name] += 1
        ips[src_ip] += 1
        ips[dst_ip] += 1
        if dport is not None:
            ports[dport] += 1
        flows[(src_ip, dst_ip, proto_name, dport)] += 1

    ts_summary = ""
    if timestamps:
        t0 = datetime.fromtimestamp(min(timestamps), tz=timezone.utc).isoformat()
        t1 = datetime.fromtimestamp(max(timestamps), tz=timezone.utc).isoformat()
        ts_summary = f" Ventana temporal UTC: {t0} a {t1}."
    proto_text = ", ".join(f"{k}={v}" for k, v in protos.most_common(6)) or "sin protocolos IP decodificados"
    top_ips = ", ".join(f"{ip}({cnt})" for ip, cnt in ips.most_common(5)) or "ninguna"
    notable = sorted(p for p in ports if p in _NOTABLE_PORTS)
    out.add(
        title=f"Resumen de captura de red ({fmt_label})",
        asset=f"captura:{fmt_label.lower().replace(' ', '-')}",
        severity="informational",
        description=(f"Paquetes leídos: {len(packets)} (decodificados IP: {decoded}). Protocolos: {proto_text}. "
                     f"IPs principales: {top_ips}.{ts_summary}"),
        recommendation="Correlacionar los flujos y marcas temporales con registros de firewall/EDR; la presencia "
                       "de un puerto o flujo no demuestra actividad maliciosa.",
        source_record="local-pcap-summary", record_type="network-capture",
        observed_at=datetime.fromtimestamp(min(timestamps), tz=timezone.utc).isoformat() if timestamps else "",
    )
    for (src_ip, dst_ip, proto_name, dport), count in flows.most_common(15):
        dst_label = f"{dst_ip}:{dport}/{proto_name.lower()}" if dport is not None else f"{dst_ip}/{proto_name.lower()}"
        note = " (puerto comúnmente sensible para revisión)" if dport in _NOTABLE_PORTS else ""
        out.add(
            title=f"Flujo observado: {src_ip} -> {dst_label}",
            asset=dst_ip,
            severity="informational",
            description=f"Se observaron {count} paquetes de {src_ip} hacia {dst_label}{note}.",
            recommendation="Validar que la comunicación corresponda a tráfico autorizado del entorno.",
            source_record="local-pcap-flow", record_type="network-flow",
        )
    if notable:
        out.add(
            title="Puertos notables observados en captura PCAP",
            asset=", ".join(str(p) for p in notable),
            severity="informational",
            description=f"Puertos de interés DFIR observados en tráfico destino: {', '.join(str(p) for p in notable)}.",
            recommendation="Confirmar si los servicios correspondientes están autorizados y debidamente protegidos.",
            source_record="local-pcap-ports", record_type="network-capture",
        )


def _safe_zip_read(zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: list[int]) -> bytes:
    if info.file_size > MAX_ARCHIVE_UNCOMPRESSED or budget[0] + info.file_size > MAX_ARCHIVE_UNCOMPRESSED:
        raise ImportParserError("El archivo comprimido excede el límite preventivo de descompresión (32 MiB).")
    data = zf.read(info.filename)
    budget[0] += len(data)
    return data


def _parse_docx(data: bytes, out: _Collector) -> None:
    if not zipfile.is_zipfile(io.BytesIO(data)):
        raise ImportParserError("El archivo DOCX no es un contenedor ZIP/OOXML válido.")
    budget = [0]
    metadata = {}
    text_chunks = []
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ImportParserError(f"DOCX excede el límite preventivo de {MAX_ARCHIVE_ENTRIES} entradas internas.")
        names = {info.filename: info for info in infos}
        if "word/document.xml" not in names:
            raise ImportParserError("DOCX inválido: falta word/document.xml.")
        if "docProps/core.xml" in names:
            core_xml = _safe_zip_read(zf, names["docProps/core.xml"], budget).decode("utf-8-sig", errors="replace")
            try:
                core_root = _safe_xml(core_xml, True)
                for elem in core_root.iter():
                    ln = _ln(elem).lower()
                    if ln in ("title", "creator", "lastmodifiedby", "created", "modified", "subject") and elem.text:
                        metadata[ln] = elem.text.strip()
            except ImportParserError:
                pass
        targets = [n for n in sorted(names) if n == "word/document.xml" or re.fullmatch(r"word/(header\d*|footer\d*|comments)\.xml", n)]
        for name in targets:
            xml_text = _safe_zip_read(zf, names[name], budget).decode("utf-8-sig", errors="replace")
            root = _safe_xml(xml_text, True)
            parts = [elem.text for elem in root.iter() if _ln(elem) == "t" and elem.text]
            if parts:
                text_chunks.append(" ".join(parts))

    meta_text = "; ".join(f"{k}={v}" for k, v in metadata.items()) if metadata else "sin metadatos core.xml"
    full_text = "\n".join(text_chunks)
    out.add(
        title=f"Inspección local DOCX: {metadata.get('title') or 'documento OOXML'}",
        asset=metadata.get("creator") or "documento-docx",
        severity="informational",
        description=f"Estructura OOXML analizada de forma segura (sin macros ni ejecución). Metadatos: {meta_text}. "
                    f"Caracteres de texto extraídos: {len(full_text)}.",
        recommendation="Revisar manualmente autoría, historial de cambios e indicadores extraídos antes de concluir.",
        source_record="local-docx-inspection", record_type="document-inspection",
        observed_at=metadata.get("modified") or metadata.get("created") or "",
    )
    if full_text.strip():
        _parse_ioc(full_text, "DOCX", out)


def _extract_pdf_text_from_stream(stream_text: str) -> str:
    chunks = []
    for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", stream_text):
        chunks.append(re.sub(r"\\([()\\])", r"\1", m.group(1)))
    for m in re.finditer(r"\[(.*?)\]\s*TJ", stream_text, re.S):
        for inner in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", m.group(1)):
            chunks.append(re.sub(r"\\([()\\])", r"\1", inner.group(1)))
    return " ".join(chunks)


def _parse_pdf(data: bytes, out: _Collector) -> None:
    if not data.startswith(b"%PDF-"):
        raise ImportParserError("El archivo no tiene una firma válida %PDF-.")
    ver_match = re.match(rb"%PDF-(\d+\.\d+)", data[:16])
    version = ver_match.group(1).decode("ascii") if ver_match else "desconocida"
    page_count = len(re.findall(rb"/Type\s*/Page(?![sA-Za-z])", data))
    raw_latin = data.decode("latin-1", errors="ignore")
    metadata = {}
    for key in ("Title", "Author", "Subject", "Creator", "Producer", "CreationDate", "ModDate"):
        m = re.search(rf"/{key}\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)", raw_latin)
        if m:
            metadata[key] = re.sub(r"\\([()\\])", r"\1", m.group(1)).strip()

    risk_tokens = ("/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/URI")
    found_tokens = [tok for tok in risk_tokens if re.search(rf"{re.escape(tok)}(?![A-Za-z])", raw_latin)]

    extracted = []
    decompressed_total = 0
    for bm in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        if decompressed_total >= MAX_STREAM_DECOMPRESSED:
            break
        blob = bm.group(1)
        try:
            inflated = zlib.decompress(blob)
            if decompressed_total + len(inflated) <= MAX_STREAM_DECOMPRESSED:
                decompressed_total += len(inflated)
                text_part = _extract_pdf_text_from_stream(inflated.decode("latin-1", errors="ignore"))
                if text_part.strip():
                    extracted.append(text_part)
        except zlib.error:
            text_part = _extract_pdf_text_from_stream(blob.decode("latin-1", errors="ignore"))
            if text_part.strip():
                extracted.append(text_part)

    full_text = "\n".join(extracted)
    meta_text = "; ".join(f"{k}={v}" for k, v in metadata.items()) if metadata else "sin metadatos Info"
    risk_text = ", ".join(found_tokens) if found_tokens else "ninguno"
    out.add(
        title=f"Inspección local PDF (v{version}): {metadata.get('Title') or 'documento PDF'}",
        asset=metadata.get("Author") or "documento-pdf",
        severity="informational",
        description=(f"PDF estático analizado sin ejecución. Páginas detectadas: {page_count}. Metadatos: {meta_text}. "
                     f"Indicadores estructurales observados: {risk_text}. Caracteres de texto extraídos: {len(full_text)}."),
        recommendation="Inspeccionar cualquier acción automática, JavaScript, URI o archivo embebido en entorno aislado autorizado.",
        source_record="local-pdf-inspection", record_type="document-inspection",
    )
    if found_tokens:
        out.add(
            title="Indicadores estructurales activos en PDF",
            asset=", ".join(found_tokens),
            severity="informational",
            description=f"Se detectaron palabras clave estructurales de interés DFIR ({risk_text}). Su presencia no confirma malicia.",
            recommendation="Validar el propósito de cada objeto activo o embebido con herramientas especializadas en sandbox.",
            source_record="local-pdf-indicators", record_type="document-inspection",
        )
    if full_text.strip():
        _parse_ioc(full_text, "PDF", out)


def _parse_forensic_image(data: bytes, path: str, out: _Collector) -> None:
    name = os.path.basename(path)
    if data.startswith(_EWF_E01_MAGIC) or data.startswith(_EWF_L01_MAGIC):
        kind = "E01/EWF" if data.startswith(_EWF_E01_MAGIC) else "L01/LEF"
        sections: list[str] = []
        meta_notes: list[str] = []
        stored_hashes: list[str] = []
        pos = 13  # EWF file header is 13 bytes
        while pos + 76 <= len(data) and len(sections) < 256:
            sec_type = data[pos:pos + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            next_off, sec_size = struct.unpack("<QQ", data[pos + 16:pos + 32])
            if not sec_type:
                break
            sections.append(sec_type)
            payload = data[pos + 76:pos + sec_size] if sec_size > 76 and pos + sec_size <= len(data) else b""
            if sec_type in ("header", "header2") and payload:
                try:
                    decoded = zlib.decompress(payload).decode("utf-16-le" if sec_type == "header2" else "latin-1", errors="ignore")
                    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]+", " ", decoded).strip()
                    if clean:
                        meta_notes.append(clean[:400])
                except zlib.error:
                    pass
            elif sec_type in ("hash", "digest") and len(payload) >= 16:
                stored_hashes.append(f"MD5={payload[:16].hex().upper()}")
                if len(payload) >= 36:
                    stored_hashes.append(f"SHA1={payload[16:36].hex().upper()}")
            if sec_type == "done" or next_off <= pos:
                break
            pos = next_off
        sec_summary = ", ".join(sections[:12]) or "ninguna"
        hash_summary = ", ".join(stored_hashes) or "no incluidos en este segmento"
        meta_summary = " | ".join(meta_notes[:2]) or "sin metadatos comprimidos accesibles"
        out.add(
            title=f"Imagen forense {kind}: {name}",
            asset=name,
            severity="informational",
            description=(f"Firma {kind} verificada ({len(data)} bytes). Secciones: {sec_summary}. "
                         f"Hashes declarados en contenedor: {hash_summary}. Metadatos: {meta_summary}."),
            recommendation="Verificar el contenedor completo y todos sus segmentos con libewf/SleuthKit/AXIOM antes de concluir; "
                           "este análisis local solo inspecciona estructura y metadatos dentro del límite de 64 MiB.",
            source_record="local-ewf-image", record_type="forensic-image",
        )
        return

    # RAW / DD / IMG inspection (MBR / GPT / filesystem signatures)
    findings = []
    if len(data) >= 512 and data[510:512] == b"\x55\xaa":
        findings.append("Firma de sector de arranque MBR (0x55AA) detectada.")
        for idx in range(4):
            entry = data[446 + idx * 16:462 + idx * 16]
            part_type = entry[4]
            if part_type == 0:
                continue
            lba_start, sector_count = struct.unpack("<II", entry[8:16])
            findings.append(f"Partición {idx + 1}: tipo 0x{part_type:02X}, LBA inicio {lba_start}, sectores {sector_count}.")
            part_off = lba_start * 512
            for sig_off, sig, fs_name in _FS_SIGS:
                if part_off + sig_off + len(sig) <= len(data):
                    if data[part_off + sig_off:part_off + sig_off + len(sig)] == sig:
                        findings.append(f"Firma de sistema de archivos {fs_name} detectada en partición {idx + 1}.")
    if len(data) >= 1024 and data[512:520] == b"EFI PART":
        findings.append("Cabecera GPT ('EFI PART') detectada en LBA 1.")
    for sig_off, sig, fs_name in _FS_SIGS:
        if len(data) >= sig_off + len(sig) and data[sig_off:sig_off + len(sig)] == sig:
            findings.append(f"Firma de sistema de archivos {fs_name} en offset {sig_off}.")
    if not findings:
        findings.append("No se detectaron tablas MBR/GPT ni firmas de sistema de archivos conocidas en los primeros bytes.")
    out.add(
        title=f"Imagen forense RAW/DD: {name}",
        asset=name,
        severity="informational",
        description=f"Tamaño leído: {len(data)} bytes. " + " ".join(findings),
        recommendation="Para carving completo, línea de tiempo y análisis de archivos borrados, usar herramientas forenses "
                       "especializadas sobre una copia de solo lectura verificada.",
        source_record="local-raw-image", record_type="forensic-image",
    )


def _parse_memory_dump(data: bytes, path: str, out: _Collector) -> None:
    name = os.path.basename(path)
    details = []
    if data[:8] in (b"PAGEDUMP", b"PAGEDU64"):
        kind = "Windows Crash Dump (64-bit)" if data[:8] == b"PAGEDU64" else "Windows Crash Dump (32-bit)"
        details.append(f"Cabecera {kind} detectada.")
        if len(data) >= 16:
            major, minor = struct.unpack("<II", data[8:16])
            details.append(f"Versión reportada: {major}.{minor}.")
    elif data[:4] == b"\x7fELF" and len(data) >= 20:
        endian = "<" if data[5] == 1 else ">"
        e_type = struct.unpack(endian + "H", data[16:18])[0]
        kind = "ELF Core Dump" if e_type == 4 else f"ELF binario (e_type={e_type})"
        details.append(f"Cabecera {kind} detectada.")
    elif data[:4] == _LIME_MAGIC and len(data) >= 32:
        version, start_addr, end_addr = struct.unpack("<IQQ", data[4:24])
        details.append(f"Cabecera LiME Linux v{version} detectada (rango físico 0x{start_addr:x}-0x{end_addr:x}).")
    else:
        details.append("Volcado de memoria sin cabecera conocida (formato raw/vmem genérico).")

    # Bounded printable ASCII scan for IoCs
    sample = data[:min(len(data), 4 * 1024 * 1024)]
    strings = re.findall(rb"[ -~]{8,128}", sample)
    joined = "\n".join(s.decode("ascii", errors="ignore") for s in strings[:5000])
    out.add(
        title=f"Inspección de cabecera de memoria RAM: {name}",
        asset=name,
        severity="informational",
        description=(f"Tamaño leído: {len(data)} bytes. " + " ".join(details) +
                     f" Cadenas ASCII inspeccionadas (muestra acotada): {min(len(strings), 5000)}."),
        recommendation="Para enumeración de procesos, conexiones, inyección de código y símbolos de kernel, ejecutar "
                       "Volatility3 con el perfil/símbolos correspondientes en entorno aislado.",
        source_record="local-memory-dump", record_type="memory-dump",
    )
    if joined:
        _parse_ioc(joined, "memoria RAM", out)


def _parse_proprietary(data: bytes, path: str, out: _Collector) -> None:
    name = os.path.basename(path)
    ext = os.path.splitext(path)[1].lower()
    if ext == ".ufdr" and zipfile.is_zipfile(io.BytesIO(data)):
        budget = [0]
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ImportParserError(f"UFDR excede el límite preventivo de {MAX_ARCHIVE_ENTRIES} entradas.")
            xml_candidates = [i for i in infos if i.filename.lower().endswith("report.xml")]
            if not xml_candidates:
                out.add(
                    title=f"Contenedor comercial UFDR (sin report.xml): {name}",
                    asset=name,
                    severity="informational",
                    description=f"Archivo ZIP/UFDR con {len(infos)} entradas internas; no se encontró report.xml sin cifrar.",
                    recommendation="Exportar el reporte en formato XML/JSON estándar desde la herramienta propietaria licenciada.",
                    source_record="local-proprietary-ufdr", record_type="forensic-container",
                )
                return
            xml_text = _safe_zip_read(zf, xml_candidates[0], budget).decode("utf-8-sig", errors="replace")
            root = _safe_xml(xml_text, True)
            elem_count = sum(1 for _ in root.iter())
            out.add(
                title=f"Contenedor comercial UFDR: {name}",
                asset=name,
                severity="informational",
                description=f"Se inspeccionó {xml_candidates[0].filename} de forma segura (etiqueta raíz: {_ln(root)}, nodos: {elem_count}).",
                recommendation="Revisar el reporte completo con la herramienta licenciada de origen.",
                source_record="local-proprietary-ufdr", record_type="forensic-container",
            )
            return
    if data.startswith(_AD1_MAGIC):
        out.add(
            title=f"Contenedor forense propietario FTK AD1: {name}",
            asset=name,
            severity="informational",
            description=f"Firma ADSEGMENTEDFILE detectada ({len(data)} bytes). El contenido propietario/comprimido no se decodifica automáticamente.",
            recommendation="Exportar artefactos a formatos abiertos (E01/RAW/XML/JSON) desde FTK Imager o herramienta licenciada.",
            source_record="local-proprietary-ad1", record_type="forensic-container",
        )
        return
    raise ImportParserError(
        f"Formato comercial propietario o cifrado no soportado de forma nativa ({ext or name}). "
        "Exporte los datos a XML/JSON/CSV/EML/PCAP/RAW sin cifrar desde la herramienta autorizada."
    )


# ---------------------------------------------------------------- detection and entry point

def _detect_format(path: str, text: str, raw_bytes: bytes | None = None) -> str:
    extension = os.path.splitext(path)[1].lower()
    if raw_bytes:
        if raw_bytes[:4] in _PCAP_MAGICS or raw_bytes[:4] == _PCAPNG_MAGIC or extension in (".pcap", ".pcapng", ".cap"):
            return "pcap"
        if raw_bytes.startswith(b"%PDF-") or extension == ".pdf":
            return "pdf"
        if extension == ".docx":
            return "docx"
        if raw_bytes.startswith(_EWF_E01_MAGIC) or raw_bytes.startswith(_EWF_L01_MAGIC) or extension in (".e01", ".l01", ".raw", ".dd", ".img"):
            return "forensic_image"
        if raw_bytes[:8] in (b"PAGEDUMP", b"PAGEDU64") or raw_bytes[:4] == _LIME_MAGIC or extension in (".mem", ".dmp", ".vmem"):
            return "memory_dump"
        if raw_bytes.startswith(_AD1_MAGIC) or extension in (".ad1", ".ufdr", ".aff", ".ex01"):
            return "proprietary"
    if extension in (".xml", ".nessus", ".xccdf", ".arf"):
        root = _safe_xml(text, True)
        name = _ln(root)
        if name == "nmaprun":
            return "nmap"
        if name == "NessusClientData_v2":
            return "nessus"
        if name == "issues":
            return "burp"
        if any(_ln(element) == "report" for element in root.iter()):
            return "openvas"
        if name in ("TestResult", "arf", "asset-report-collection", "Benchmark") or any("rule-result" in _ln(e).lower() for e in root.iter()):
            return "openscap"
        if any(_ln(e) in ("QUALYS-OPTION-CALL-OUTPUT", "ASSET_DATA_OUTPUT", "WAS_SCAN_REPORT", "WAS_FINDING_REPORT", "VULN_DATA") or "qualys" in _ln(e).lower() for e in root.iter()):
            return "qualys"
        if any("tenable" in _ln(e).lower() for e in root.iter()):
            return "tenable"
        raise ImportParserError("XML no reconocido: se esperaba Nmap, Nessus, Burp, OpenVAS/GVM, OpenSCAP, Qualys o Tenable.")
    if extension == ".csv":
        return "csv"
    if extension == ".eml":
        return "email"
    if extension == ".jsonl":
        lines = _non_blank_lines(text)
        if not lines:
            raise ImportParserError("JSONL vacío.")
        try:
            first = _load_json(lines[0])
        except ImportParserError as error:
            raise ImportParserError("JSONL: primera línea inválida.") from error
        if _wazuh_shape(first) and _has(first, "template-id"):
            raise ImportParserError("JSONL ambiguo: seleccione un formato explícito.")
        return "wazuh" if _wazuh_shape(first) else "nuclei"
    if extension in (".json", ".stix"):

        try:
            probe = _load_json(text)
        except ImportParserError as error:
            lines = _non_blank_lines(text)
            try:
                probe = _load_json(lines[0])
            except (ImportParserError, IndexError):
                raise ImportParserError("JSON inválido o JSONL no reconocido.") from error
            if not _wazuh_shape(probe):
                raise ImportParserError("JSON inválido o JSONL no identificado como Wazuh.") from error
            return "wazuh"
        if _has(probe, "schema_version"):
            return "assessment"
        if _has(probe, "runs"):
            return "sarif"
        if _has(probe, "site"):
            return "zap"
        if _wazuh_shape(probe):
            return "wazuh"
        if _has(probe, "meta") and _has(probe, "data"):
            return "bloodhound"
        if (_has(probe, "ArtifactName") or _has(probe, "ArtifactType")) and _has(probe, "Results"):
            return "trivy"
        if _ps_str(_raw(probe, "type")) == "bundle" or _has(probe, "objects"):
            return "stix"
        if _has(probe, "resources") or _has(probe, "detections") or _has(probe, "spotlight"):
            return "crowdstrike"
        data_items = _raw(probe, "data") if _has(probe, "data") and isinstance(_raw(probe, "data"), list) else []
        first_data = data_items[0] if data_items and isinstance(data_items[0], dict) else {}
        if _has(probe, "agentRealtimeInfo") or _has(probe, "threatInfo") or _has(probe, "threatName") or _has(first_data, "threatInfo") or _has(first_data, "agentRealtimeInfo") or _has(first_data, "threatName"):
            return "sentinelone"
        if _has(probe, "WAS_FINDING") or _has(probe, "QUALYS") or _has(probe, "qid_title") or _has(first_data, "qid_title") or _has(first_data, "QID"):
            return "qualys"
        vuln_items = _raw(probe, "vulnerabilities") if _has(probe, "vulnerabilities") and isinstance(_raw(probe, "vulnerabilities"), list) else []
        first_vuln = vuln_items[0] if vuln_items and isinstance(vuln_items[0], dict) else {}
        if _has(probe, "plugin_name") or _has(probe, "tenable") or _has(probe, "vulnerabilities") or _has(first_vuln, "plugin_name"):
            return "tenable"
        if _has(probe, "rule-result") or _has(probe, "xccdf"):
            return "openscap"
        return "json"

    return "ioc"


def _assessment_document(text: str, max_records: int) -> dict[str, Any]:
    document = _load_json(text)
    if not isinstance(document, dict) or _ps_str(_sget(document, "schema_version")) != "1.1":
        raise ImportParserError("El assessment de entrada debe usar schema_version 1.1.")
    findings = _sget(document, "findings")
    count = len(findings) if isinstance(findings, list) else 1
    if count > max_records:
        raise ImportParserError(f"La entrada excede el límite de {max_records} registros importables.")
    return document


def parse_input(
    path: str | os.PathLike[str],
    input_format: str = "auto",
    max_records: int = DEFAULT_MAX_RECORDS,
) -> tuple[str, Any, str]:
    """Parse one local file; returns (detected_format, records, input_sha256).

    For assessment 1.1 input, records is the unmodified document dict. Otherwise it is a list of
    record dicts with the Add-ParsedRecord keys. Raises ImportParserError on invalid input or limits.
    """
    input_format = _ps_str(input_format or "auto").lower()
    if input_format not in FORMATS:
        raise ImportParserError(f"Formato no soportado: {input_format}")
    if isinstance(max_records, bool) or not isinstance(max_records, int) or not 1 <= max_records <= 50000:
        raise ImportParserError("max_records debe ser un entero entre 1 y 50000.")
    full_path = os.path.abspath(os.fspath(path))
    if not os.path.isfile(full_path):
        raise ImportParserError(f"No existe la entrada: {full_path}")
    if os.path.getsize(full_path) > MAX_INPUT_BYTES:
        raise ImportParserError("La entrada excede el límite de 64 MiB.")
    with open(full_path, "rb") as handle:
        data = handle.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ImportParserError("La entrada excede el límite de 64 MiB.")
    digest = hashlib.sha256(data).hexdigest().upper()
    text = data.decode("utf-8-sig", errors="replace")
    detected = _detect_format(full_path, text, raw_bytes=data) if input_format == "auto" else input_format
    if detected == "assessment":
        return detected, _assessment_document(text, max_records), digest
    out = _Collector(max_records)
    if detected == "sarif":
        document = _load_json(text)
        if not _truthy(_sget(document, "runs")):
            raise ImportParserError("El JSON indicado como SARIF no contiene runs.")
        _parse_sarif(document, out)
    elif detected == "zap":
        document = _load_json(text)
        if not _truthy(_sget(document, "site")):
            raise ImportParserError("El JSON indicado como ZAP no contiene site.")
        _parse_zap(document, out)
    elif detected == "nuclei":
        _parse_nuclei(text, out)
    elif detected == "trivy":
        _parse_trivy(_load_json(text), out)
    elif detected == "wazuh":
        _parse_wazuh(text, out)
    elif detected == "bloodhound":
        _parse_bloodhound(_load_json(text), out)
    elif detected == "legion":
        _parse_legion(_load_json(text), out)
    elif detected == "json":
        document = _load_json(text)
        if _has(document, "schema_version"):
            return "json", _assessment_document(text, max_records), digest
        if _has(document, "findings"):
            for item in _as_array(_raw(document, "findings")):
                _parse_generic(item, out)
        elif _has(document, "indicators"):
            _parse_ioc("\n".join(_ps_str(item) for item in _as_array(_raw(document, "indicators"))), "JSON", out)
        else:
            raise ImportParserError("JSON no reconocido: use un objeto con findings[] o indicators[].")
    elif detected == "csv":
        _parse_csv(text, out)
    elif detected == "nmap":
        root = _safe_xml(text, True)
        if _ln(root) != "nmaprun":
            raise ImportParserError("La entrada no es Nmap XML.")
        _parse_nmap(root, out)
    elif detected == "openvas":
        _parse_openvas(_safe_xml(text, False), out)
    elif detected == "nessus":
        _parse_nessus(_safe_xml(text, False), out)
    elif detected == "burp":
        _parse_burp(_safe_xml(text, True), out)
    elif detected == "openscap":
        _parse_openscap(_safe_xml(text, False), out)
    elif detected == "tenable":
        try:
            _parse_tenable(_safe_xml(text, False), out)
        except Exception:
            _parse_tenable(_load_json(text), out)
    elif detected == "qualys":
        try:
            _parse_qualys(_safe_xml(text, False), out)
        except Exception:
            _parse_qualys(_load_json(text), out)
    elif detected == "crowdstrike":
        _parse_crowdstrike(_load_json(text), out)
    elif detected == "sentinelone":
        _parse_sentinelone(_load_json(text), out)
    elif detected == "stix":
        _parse_stix(_load_json(text), out)

    elif detected == "ioc":
        _parse_ioc(text, "texto/IoC", out)
    elif detected == "email":
        _parse_email(text, out, raw_bytes=data)
    elif detected == "pcap":
        _parse_pcap(data, out)
    elif detected == "pdf":
        _parse_pdf(data, out)
    elif detected == "docx":
        _parse_docx(data, out)
    elif detected == "forensic_image":
        _parse_forensic_image(data, full_path, out)
    elif detected == "memory_dump":
        _parse_memory_dump(data, full_path, out)
    elif detected == "proprietary":
        _parse_proprietary(data, full_path, out)
    else:
        raise ImportParserError(f"Formato no soportado: {detected}")
    if not out.records:
        raise ImportParserError(f"No se encontraron registros importables en el formato {detected}.")
    return detected, out.records, digest
