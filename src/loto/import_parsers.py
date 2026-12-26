"""Portable, offline input parsers for the assessment importer.

Python port of the parsing layer of scripts/New-SecurityAssessment.ps1
(Add-ParsedRecord, Protect-Text, format autodetection and per-format parsers).
It performs no network access and no scanning; it only reads one local file.
"""

import csv
import hashlib
import io
import json
import math
import os
import re
import xml.etree.ElementTree as ET
from xml.parsers import expat

from .cvss4 import cvss_v40_score as cvss_v40_base_score

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_XML_DEPTH = 128
DEFAULT_MAX_RECORDS = 50000
FORMATS = (
    "auto", "assessment", "json", "csv", "sarif", "nmap", "openvas", "nessus", "burp",
    "wazuh", "bloodhound", "legion", "zap", "nuclei", "trivy", "ioc", "email",
    "openscap", "tenable", "qualys", "crowdstrike", "sentinelone", "stix",
)



class ImportParserError(ValueError):
    """Raised for invalid input, unsupported formats and exceeded limits."""


# ---------------------------------------------------------------- PowerShell-like helpers

def _num_text(value):
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        if value == int(value) and abs(value) < 1e15:
            return str(int(value))
        return repr(value).replace("e", "E")
    return str(value)


def _ps_str(value):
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


def _blank(text):
    return not text.strip()


def _truthy(value):
    if value is None:
        return False
    if isinstance(value, list):
        return len(value) > 1 or (len(value) == 1 and _truthy(value[0]))
    if isinstance(value, dict):
        return True
    if isinstance(value, str):
        return value != ""
    return bool(value)


def _as_array(value):
    return list(value) if isinstance(value, list) else [value]


def _prop(obj, name):
    """Case-insensitive property lookup; returns (found, value)."""
    if isinstance(obj, dict):
        if name in obj:
            return True, obj[name]
        lowered = name.lower()
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() == lowered:
                return True, value
    return False, None


def _has(obj, name):
    return _prop(obj, name)[0]


def _raw(obj, name):
    return _prop(obj, name)[1]


def _sget(obj, name):
    """Strict-mode member access: null propagates, a missing property fails."""
    if obj is None:
        return None
    found, value = _prop(obj, name)
    if not found:
        raise ImportParserError(f"La propiedad '{name}' no se encontró en el objeto de entrada.")
    return value


def _gpv(obj, names):
    for name in names:
        found, value = _prop(obj, name)
        if found and value is not None and not _blank(_ps_str(value)):
            return value
    return None


def _gtv(obj, names, default=""):
    value = _gpv(obj, names)
    if value is None:
        return default
    if isinstance(value, list):
        return "; ".join(_ps_str(item) for item in value)
    return _ps_str(value)


_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_SPECIAL_FLOAT_RE = re.compile(r"^[+-]?(?:infinity|nan)$", re.I)


def _try_float(text):
    text = text.strip()
    if _FLOAT_RE.match(text) or _SPECIAL_FLOAT_RE.match(text):
        try:
            return float(text)
        except ValueError:
            return None
    return None


def _try_int(text):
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


def _canonical_url(value):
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


def _redact_url(match):
    canonical = _canonical_url(match.group(0).rstrip(".,;)]"))
    return "[URL_REDACTED]" if canonical is None else canonical


_AUTH_RE = re.compile(r"\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n;]+", re.I)
_SECRET_RE = re.compile(
    r"\b(password|passwd|token|secret|api[_-]?key|session(?:id)?|auth[_-]?key)\s*[:=]\s*[^\s,;&]+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)


def protect_text(value):
    if value is None:
        return ""
    if _blank(value):
        return value
    clean = _URL_RE.sub(_redact_url, value)
    clean = _AUTH_RE.sub(r"\1: [REDACTED]", clean)
    clean = _SECRET_RE.sub(r"\1=[REDACTED]", clean)
    return _EMAIL_RE.sub("[EMAIL_REDACTED]", clean)


# ---------------------------------------------------------------- severity and CVSS

def _severity_from_number(number):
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


def convert_severity(value, cvss_score):
    text = _ps_str(value).strip().lower()
    for pattern, result in _SEVERITY_WORDS:
        if re.search(pattern, text, re.I):
            return result
    number = _try_float(text)
    if number is not None:
        result = _severity_from_number(number)
        if result:
            return result
    if cvss_score is not None:
        score = _try_float(_ps_str(cvss_score))
        if score is not None:
            result = _severity_from_number(score)
            if result:
                return result
    return "not_determined"


_V31_RE = re.compile(
    r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH](?:/[A-Z]{1,3}:[A-Za-z0-9.]+)*$",
    re.I)


def cvss_v31_base_score(vector):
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


def _unique(items):
    return list(dict.fromkeys(items))


def _joined_text(value):
    if isinstance(value, list):
        return " ".join(_ps_str(item) for item in value)
    return _ps_str(value)


class _Collector:
    def __init__(self, max_records):
        self.max_records = max_records
        self.records = []

    def add(self, title="", asset="", severity="", description="", recommendation="", cve=None, cwe=None,
            cvss_score=None, cvss_version="", cvss_vector="", epss_score=None, epss_percentile=None,
            epss_date="", kev_status="", kev_date_added="", kev_due_date="", kev_checked_at="",
            kev_ransomware=None, source_record=None, record_type="vulnerability", observed_at=""):
        if len(self.records) >= self.max_records:
            raise ImportParserError(f"La entrada excede el límite de {self.max_records} registros importables.")
        title, asset, severity = _ps_str(title), _ps_str(asset), _ps_str(severity)
        description, recommendation = _ps_str(description), _ps_str(recommendation)
        cvss_version, cvss_vector = _ps_str(cvss_version), _ps_str(cvss_vector)
        cve_ids, cwe_ids = [], []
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

def _safe_xml(text, ignore_dtd):
    """Parse XML without entities or external resources and with depth <= 128.

    ignore_dtd=False rejects any DOCTYPE. ignore_dtd=True tolerates a DOCTYPE but rejects
    any entity declaration (stricter than .NET, which only fails when one is referenced).
    """
    data = text.encode("utf-8")
    parser = expat.ParserCreate("utf-8")
    state = {"depth": -1}

    def fail_depth():
        raise ImportParserError("XML excede la profundidad máxima de 128.")

    def start(_name, _attrs):
        state["depth"] += 1
        if state["depth"] > MAX_XML_DEPTH:
            fail_depth()

    def end(_name):
        state["depth"] -= 1

    def child_node(*_args):
        if state["depth"] + 1 > MAX_XML_DEPTH:
            fail_depth()

    def doctype(*_args):
        raise ImportParserError("XML con DTD no permitido.")

    def entity(*_args):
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
        return ET.fromstring(data, parser=ET.XMLParser(encoding="utf-8"))
    except (expat.ExpatError, ET.ParseError) as error:
        raise ImportParserError(f"XML inválido: {error}") from error


def _ln(element):
    tag = element.tag
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _children(element, name):
    if element is None:
        return []
    return [child for child in element if _ln(child) == name]


def _child(element, name):
    for child in _children(element, name):
        return child
    return None


def _inner(element):
    return "" if element is None else "".join(element.itertext())


def _attr(element, name):
    return "" if element is None else element.attrib.get(name, "")


def _parse_nmap(root, out):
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


def _parse_openvas(root, out):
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


def _parse_nessus(root, out):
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


def _parse_burp(root, out):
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

def _load_json(text):
    def reject_constant(name):
        raise ValueError(f"constante no válida: {name}")

    try:
        return json.loads(text, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise ImportParserError(f"JSON inválido: {error}") from error


def _non_blank_lines(text):
    return [line for line in re.split(r"\r?\n", text) if not _blank(line)]


def _parse_generic(item, out):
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


def _parse_sarif(document, out):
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


def _parse_zap(document, out):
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


def _parse_nuclei(text, out):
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


def _parse_trivy(document, out):
    found, results = _prop(document, "Results")
    if isinstance(document, list) or not found or not isinstance(results, list):
        raise ImportParserError("Trivy JSON requiere un arreglo Results.")
    for result in results:
        if result is None or isinstance(result, (str, list)):
            raise ImportParserError("Resultado Trivy inválido.")
        target = _gtv(result, ["Target"])
        if not target:
            raise ImportParserError("Cada resultado Trivy requiere Target.")
        for unsupported in ("Misconfigurations", "Secrets", "Licenses"):
            present, value = _prop(result, unsupported)
            if present and value is not None and (len(value) > 0 if isinstance(value, list) else True):
                raise ImportParserError(
                    f"Trivy contiene {unsupported}, que este importador no admite; no se omitirá silenciosamente.")
        present, vulnerabilities = _prop(result, "Vulnerabilities")
        if not present or vulnerabilities is None:
            continue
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


def _wazuh_shape(document):
    return (isinstance(document, dict) and _has(document, "rule") and _has(document, "agent")
            and _has(document, "timestamp"))


def _parse_wazuh(text, out):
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


def _parse_bloodhound(document, out):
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


def _parse_legion(document, out):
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


def _parse_ioc(text, kind, out):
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


def _parse_email(text, out):
    header = re.split(r"\r?\n\r?\n", text, maxsplit=1)[0]
    auth = re.search(r"^Authentication-Results:\s*(.+(?:\r?\n[ \t].+)*)", header, re.I | re.M)
    sender = re.search(r"^From:\s*.*?@([^>\s;]+)", header, re.I | re.M)
    domain = sender.group(1).rstrip(">") if sender else ""
    auth_text = re.sub(r"\r?\n[ \t]+", " ", auth.group(1)) if auth else ""
    description = (f"Authentication-Results preservado localmente: {auth_text}" if auth_text else
                   "No se encontró un encabezado Authentication-Results; el importador no consultó DNS ni "
                   "servicios externos.")
    out.add(title="Revisión local de autenticación de correo",
            asset=domain if domain else "Dominio remitente no determinado", severity="informational",
            description=description,
            recommendation="Verificar SPF/DKIM/DMARC con el administrador del dominio y corroborar el resultado "
                           "con el proveedor receptor.",
            source_record="local-email-header-review", record_type="email")
    _parse_ioc(text, "correo", out)


def _parse_csv(text, out):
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


def _parse_openscap(root, out):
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
            res_elem = _first_child(rr, "result")
            res_text = res_elem.text.strip() if (res_elem is not None and res_elem.text) else "unknown"
            if res_text.lower() in ("pass", "notapplicable", "not_applicable"):
                continue
            sev = rr.attrib.get("severity") or rr.attrib.get("weight") or "medium"
            ident = _first_child(rr, "ident")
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


def _parse_tenable(obj_or_root, out):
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

def _parse_qualys(obj_or_root, out):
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


def _parse_crowdstrike(document, out):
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



def _parse_sentinelone(document, out):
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


def _parse_stix(document, out):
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


# ---------------------------------------------------------------- detection and entry point

def _detect_format(path, text):
    extension = os.path.splitext(path)[1].lower()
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


def _assessment_document(text, max_records):
    document = _load_json(text)
    if not isinstance(document, dict) or _ps_str(_sget(document, "schema_version")) != "1.1":
        raise ImportParserError("El assessment de entrada debe usar schema_version 1.1.")
    findings = _sget(document, "findings")
    count = len(findings) if isinstance(findings, list) else 1
    if count > max_records:
        raise ImportParserError(f"La entrada excede el límite de {max_records} registros importables.")
    return document


def parse_input(path, input_format="auto", max_records=DEFAULT_MAX_RECORDS):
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
    detected = _detect_format(full_path, text) if input_format == "auto" else input_format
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
        _parse_email(text, out)
    else:
        raise ImportParserError(f"Formato no soportado: {detected}")
    if not out.records:
        raise ImportParserError(f"No se encontraron registros importables en el formato {detected}.")
    return detected, out.records, digest
