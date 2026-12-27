"""Construye un assessment 1.1 desde registros locales sin consultas externas."""
from __future__ import annotations

import datetime
import ipaddress
import json
import pathlib
import re
import uuid
from typing import Any
from urllib.parse import urlsplit

from .import_parsers import parse_input
from .schema import validate

SOURCE = "SRC-INPUT"


def _date(value: Any) -> bool:
    try:
        return bool(datetime.date.fromisoformat(value).isoformat() == value)
    except (TypeError, ValueError):
        return False


def _datetime(value: Any) -> bool:
    try:
        datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except (AttributeError, ValueError):
        return False


def _safe_path(value: str | pathlib.Path, must_exist: bool = True) -> pathlib.Path:
    target = pathlib.Path(value).expanduser().resolve()
    if must_exist and not target.is_file():
        raise ValueError(f"No existe el archivo de entrada: {target}")
    return target


def _asset(value: str, identifier: str, environment: str, digest: str) -> dict[str, Any]:
    kind, hostname, ip, url, component = "other", None, None, None, None
    if re.match(r"^https?://", value, re.I):
        kind = "url"
        parsed = urlsplit(value)
        if parsed.hostname:
            hostname, url = parsed.hostname, value
    elif re.match(r"^[0-9a-fA-F:.]+$", value) and ":" in value or re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", value):
        try:
            ip = str(ipaddress.ip_address(value))
            kind = "ip"
        except ValueError:
            pass
    elif re.fullmatch(r"[a-f0-9]{32,64}", value, re.I):
        pass
    elif "/" in value or "\\" in value:
        kind, component = "component", value
    elif not re.search(r"\s", value):
        kind, hostname = "host", value
    return {
        "asset_id": identifier, "asset_type": kind, "hostname": hostname, "ip": ip, "url": url,
        "repository": None, "container": None, "component": component,
        "product": "No determinado", "version": None,
        "environment": "unknown" if environment == "advisory" else environment,
        "exposure": "unknown", "criticality": "unknown", "data_categories": ["unknown"],
        "data_categories_rationale": "No se infiere criticidad ni categoría de datos desde el reporte importado.",
        "compensating_controls_status": "not_determined", "compensating_controls": [],
        "compensating_controls_rationale": "Los controles compensatorios no se verifican en el archivo importado.",
        "evidence": [f"SHA-256 de la entrada: {digest}"],
    }


def _metadata(record: dict[str, Any], now: str) -> dict[str, Any]:
    cve, cwe = record["cve_ids"], record["cwe_ids"]
    score, version, vector = record["cvss_score"], record["cvss_version"], record["cvss_vector"]
    scored = score is not None and version in ("3.1", "4.0") and re.match(r"^CVSS:(3\.1|4\.0)/", vector)
    if scored:
        pattern = (
            r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH](?:/[A-Z]{1,3}:[A-Za-z0-9.]+)*$"
            if version == "3.1"
            else r"^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN](?:/[A-Z]{1,3}:[A-Za-z0-9.]+)*$"
        )
        if not re.fullmatch(pattern, vector, re.I):
            raise ValueError("El vector CVSS está incompleto o no coincide con la versión.")
        severity = "none" if score == 0 else "low" if score < 4 else "medium" if score < 7 else "high" if score < 9 else "critical"
        rationale = (
            f"Score base CVSS v{version} calculado localmente desde el vector según la especificación oficial; el valor de origen, si estaba presente, coincide."
            if record["cvss_calculated"]
            else "Puntuación y vector importados; la fecha de evaluación y la versión no se recalcularon localmente."
        )
    else:
        severity = None
        rationale = record["cvss_error"] or "No se dispone de puntuación y vector CVSS v3.1/v4.0 completos; no se inventa el valor."
    epss_scored = record["epss_score"] is not None and record["epss_percentile"] is not None and _date(record["epss_date"])
    checked = _datetime(record["kev_checked_at"])
    kev_value = record["kev_status"].lower()
    kev_status = (
        "listed" if kev_value in ("listed", "yes", "true") and _date(record["kev_date_added"]) and checked
        else "not_listed" if kev_value in ("not_listed", "no", "false") and checked
        else "not_checked"
    )
    due = _date(record["kev_due_date"])
    return {
        "cve": {"status": "identified" if cve else "not_determined", "ids": cve, "source_refs": [SOURCE] if cve else [],
                "rationale": "Identificador importado de la fuente; requiere confirmar afectación del activo." if cve else "La entrada no proporciona un CVE y el importador no hizo una búsqueda externa."},
        "cwe": {"status": "identified" if cwe else "not_determined", "ids": cwe, "source_refs": [SOURCE] if cwe else [],
                "rationale": "Identificador importado de la fuente; requiere confirmar la debilidad raíz." if cwe else "La entrada no proporciona un CWE y no se infiere la causa raíz."},
        "owasp": {"status": "not_determined", "mappings": [], "rationale": "No se importó una clasificación OWASP validada."},
        "capec": {"status": "not_determined", "patterns": [], "source_refs": [], "rationale": "No se importó un patrón CAPEC validado."},
        "cvss": {"status": "scored" if scored else "not_determined", "version": version if scored else None,
                 "base_score": score if scored else None, "vector": vector if scored else None, "severity": severity,
                 "source_ref": SOURCE if scored else None, "assessed_at": now if scored and record["cvss_calculated"] else None,
                 "rationale": rationale},
        "epss": {"status": "scored" if epss_scored else "not_determined", "score": record["epss_score"] if epss_scored else None,
                 "percentile": record["epss_percentile"] if epss_scored else None, "as_of": record["epss_date"] if epss_scored else None,
                 "source_ref": SOURCE if epss_scored else None,
                 "rationale": "Valor EPSS, percentil y fecha importados de la fuente; no se calcularon localmente ni se verificaron externamente." if epss_scored else "EPSS requiere CVE, score, percentil y fecha de una fuente autorizada; los datos incompletos no se presentan como puntuación válida."},
        "kev": {"status": kev_status, "date_added": record["kev_date_added"] if kev_status == "listed" else None,
                "due_date": record["kev_due_date"] if kev_status == "listed" and due else None,
                "due_date_status": "not_determined" if kev_status != "listed" else "available" if due else "not_provided",
                "due_date_rationale": "La fuente importada no proporciona fecha límite válida." if kev_status == "listed" and not due else "La fecha límite solo se registra cuando la fuente la proporciona.",
                "known_ransomware_campaign_use": record["kev_ransomware"] if isinstance(record["kev_ransomware"], bool) else None,
                "checked_at": record["kev_checked_at"] if kev_status != "not_checked" else None,
                "source_ref": SOURCE if kev_status != "not_checked" else None,
                "rationale": "KEV no tiene estado y fecha de consulta completos; no se interpreta la ausencia de dato como ausencia de explotación." if kev_status == "not_checked" else "Estado KEV importado; verificar catálogo, fecha y procedencia antes de tomar decisiones."},
    }


def _finding(record: dict[str, Any], number: int, asset_ref: str, detected: str, environment: str, digest: str, now: str) -> dict[str, Any]:
    metadata = _metadata(record, now)
    cvss, epss, kev = metadata["cvss"], metadata["epss"], metadata["kev"]
    description, recommendation = record["description"], record["recommendation"]
    return {
        "finding_id": f"AUTO-{number:04d}", "title": record["title"], "status": "unverified",
        "severity": record["severity"], "confidence": "low",
        "confidence_rationale": "Resultado importado de una única entrada, sin validación independiente ni confirmación del activo.",
        "aliases": [record["source_record"]] if record["source_record"] else [],
        "facts": [description],
        "inferences": ["La entrada proporcionada describe este resultado; no se ha confirmado mediante retest independiente."],
        "recommendations": [recommendation or "Definir una recomendación después de validar el hallazgo y su contexto."],
        "source_refs": [SOURCE], "asset_refs": [asset_ref], "vulnerability_metadata": metadata,
        "reporting": {
            "ssvc": {"status": "not_determined", "framework": "SSVC", "version": None, "stakeholder": None, "decision": None, "decision_points": [], "rationale": "No se proporcionó una evaluación SSVC; no se asigna una decisión automáticamente.", "assessed_at": None, "source_refs": []},
            "attack_mapping": {"status": "not_determined", "mappings": [], "rationale": "No se importó un mapeo ATT&CK validado; no se infiere una técnica solo por el nombre del hallazgo."},
            "technical_analysis": {
                "description": description,
                "technical_impact": {"status": "not_determined", "value": None, "rationale": "El impacto requiere validar el resultado en el activo y su contexto.", "source_refs": [SOURCE]},
                "business_impact": {"status": "not_determined", "value": None, "rationale": "No se recibió criticidad de negocio ni contexto del propietario del activo.", "source_refs": []},
                "prerequisites": {"status": "not_determined", "privileges": "No determinado", "configurations": [], "conditions": [], "rationale": "El archivo importado no documenta prerrequisitos verificados."},
                "reproduction": {"status": "not_determined", "steps": [], "environment": environment, "safety_limits": "El importador no ejecutó una prueba activa; las actividades previas dependen de la evidencia de origen.", "approval_required": True},
            },
            "evidence": {"status": "available", "items": [{"evidence_id": f"EVID-{number:04d}", "type": "document", "description": f"Resultado importado localmente; SHA-256 de la fuente: {digest}.", "sanitized": True, "source_ref": SOURCE, "artifact_path": None, "sha256": None, "collected_at": None}],
                         "limitations": ["La fecha de alerta declarada figura en la descripción; no se verificó la fecha de recolección de la evidencia original." if record["observed_at"] else "La fecha original de observación no se determinó; la fecha de consulta corresponde a la importación.", "El artefacto de origen no se adjunta al informe; la ruta local se omite para reducir exposición. El SHA-256 verificable está registrado en la fuente del assessment."]},
            "exploit_intelligence": {"status": "not_determined", "public_poc": "not_checked", "automated_exploit": "not_checked", "active_campaign": "not_checked", "source_refs": [], "rationale": "El importador no consultó inteligencia externa de explotación; la entrada no aporta fuentes suficientes para determinarla."},
            "likelihood_scope": {"likelihood": "not_determined", "basis": "No se calculó probabilidad de explotación a partir de este resultado.", "affected_asset_refs": [asset_ref], "scope_statement": f"El resultado importado menciona el activo: {record['asset']}.", "false_positive_status": "not_evaluated", "alternative_explanations": [], "rationale": "Se requiere retest autorizado y revisión de falsos positivos."},
            "risk_adjustment": {"status": "not_determined", "cvss_base_score": cvss["base_score"], "epss_score": epss["score"], "kev_status": kev["status"] if kev["status"] != "not_checked" else "unknown", "inherent_severity": record["severity"], "asset_criticality": "unknown", "exposure": "unknown", "control_effect": "not_verified", "control_refs": [], "adjusted_severity": "not_determined", "residual_risk": "not_determined", "methodology": "No se proporcionó una política aprobada para ajustar riesgo por activo y controles.", "rationale": "El nivel de severidad importado no equivale por sí solo al riesgo residual del activo.", "source_refs": [SOURCE]},
            "remediation": {"status": "documented" if recommendation else "not_determined", "definitive_recommendation": recommendation or "Definir después de validar el hallazgo y consultar al propietario del activo.", "workaround": None, "workaround_status": "not_determined", "workaround_rationale": "No se importó un workaround verificado.", "effort": "not_determined", "effort_rationale": "No se proporcionó estimación del propietario.", "implementation_risk": "not_determined", "implementation_risk_rationale": "No se evaluó el riesgo del cambio.", "maintenance_window": "not_determined", "maintenance_window_rationale": "No se evaluó la necesidad de ventana.", "retest_status": "not_defined", "retest_criteria": "Debe definirse por el responsable antes de remediar.", "expected_result": "El resultado debe dejar de reproducirse tras retest autorizado."},
            "governance": {"tracking_status": "not_determined", "tracking_rationale": "No se proporcionó un flujo ITSM ni estado humano.", "owner": {"status": "unassigned", "person": None, "team": None, "rationale": "El importador no inventa propietarios."}, "sla": {"status": "not_defined", "policy_ref": None, "target_date": None, "rationale": "No se proporcionó una política SLA."}, "ticket_status": "not_created", "ticket_refs": [], "ticket_rationale": "No se recibió ticket ni integración ITSM.", "compliance_mapping_status": "not_determined", "compliance_mapping_rationale": "No se realizó mapeo normativo.", "compliance_mappings": []},
            "traceability": {"detection_method": f"Importación local formato {detected}", "tools_status": "documented", "tools": [{"name": "loto_assessment_core.py", "version": None, "purpose": "Lectura pasiva del archivo proporcionado; el importador no ejecutó el escáner."}], "tools_rationale": "La versión del importador y el producto generador no fueron determinados desde la entrada.", "methodology_refs": [SOURCE]},
        },
    }


def build_assessment(
    records: list[dict[str, Any]],
    detected: str,
    digest: str,
    classification: str = "Confidencial",
    environment: str = "advisory",
) -> dict[str, Any]:
    now = datetime.datetime.now().astimezone()
    timestamp = now.isoformat()
    assets, asset_ids, used = [], {}, set()
    for record in records:
        value = record["asset"]
        key = value.casefold()
        if key in asset_ids:
            continue
        identifier = ("ASSET-" + re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-"))[:100]
        if identifier == "ASSET-":
            identifier = "ASSET-UNKNOWN"
        base, suffix = identifier, 2
        while identifier.casefold() in used:
            identifier = f"{base}-{suffix}"
            suffix += 1
        used.add(identifier.casefold())
        asset_ids[key] = identifier
        assets.append(_asset(value, identifier, environment, digest))
    limitations = [
        "El importador no ejecutó escaneos ni peticiones; las actividades previas del caso requieren evidencia propia.",
        "CVSS v3.1 y v4.0 pueden calcularse localmente desde un vector completo; EPSS y KEV requieren valores importados o consulta confirmada a fuentes autorizadas.",
        "El importador no consultó fuentes externas; las consultas previas del caso requieren autorización y documentación propias.",
        "ATT&CK, SSVC, riesgo residual, SLA y asignación de owner requieren evidencia o política humana.",
    ]
    extra = {
        "nessus": "Nessus: se importan campos de ReportHost y ReportItem; se omiten políticas, propiedades del host y plugin_output. La exportación puede no reflejar modificaciones locales de resultados.",
        "burp": "Burp: se importan campos descriptivos de issues; se omiten solicitudes, respuestas y clasificaciones de vulnerabilidad. La DTD se ignora y no se resuelven entidades.",
        "wazuh": "Se importaron campos seleccionados de alertas Wazuh; se omitieron el log original, datos dinámicos y otros campos. El nivel de regla no se interpreta como severidad de vulnerabilidad ni confirma un incidente.",
        "bloodhound": "Solo se importan objetos users/groups/computers de versiones 5 y 6 y relaciones Aces, Members, AllowedToDelegate y AllowedToAct. Se omiten propiedades y otras relaciones, por lo que la cobertura del grafo es parcial. Las relaciones no confirman vulnerabilidad, vigencia ni ruta explotable.",
        "legion": "Solo se importan hosts, puertos abiertos, servicio y referencias CVE del JSON headless; se omiten capturas, notas, scripts, detalles de explotación y otros campos. Un host registrado o CVE referenciado no demuestra disponibilidad ni afectación.",
    }
    if detected in extra:
        limitations.append(extra[detected])
    return {
        "schema_version": "1.1", "assessment_id": "AUTO-" + now.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6],
        "title": f"Resultados de seguridad importados: {detected}", "classification": classification,
        "created_at": timestamp, "objective": "Normalizar resultados de entrada sin ejecutar escaneos ni afirmar validación independiente.",
        "scope": {"assets": [asset["asset_id"] for asset in assets], "environment": environment, "authorization_id": None, "authorization_required": True, "window": None},
        "asset_context": assets,
        "sources": [{"source_id": SOURCE, "title": f"Entrada local ({detected})", "publisher": "Archivo de entrada local", "source_type": "local", "url": "local:imported-input", "published_at": None, "updated_at": None, "consulted_at": timestamp, "sha256": digest, "confidence": "medium", "notes": "La ruta y el nombre originales se omiten; el hash identifica la entrada sin copiarla al paquete."}],
        "findings": [_finding(record, index, asset_ids[record["asset"].casefold()], detected, environment, digest, timestamp) for index, record in enumerate(records, 1)],
        "detections": [], "control_validations": [], "limitations": limitations,
        "residual_risk": "No determinado hasta validar los hallazgos, el contexto de activos, los controles y las decisiones del propietario.",
        "human_review": {"required": True, "reviewer": None, "reviewed_at": None, "pending_decisions": ["Confirmar alcance, activo y clasificación.", "Validar hallazgos y falsos positivos.", "Aprobar enriquecimiento externo de cada IoC si se solicita.", "Asignar owner, SLA y riesgo residual conforme a política."]},
    }


def records_from_findings(findings: list[Any]) -> list[dict[str, Any]]:
    """Convierte hallazgos genéricos al formato de registro esperado por ``build_assessment``."""
    records: list[dict[str, Any]] = []
    for item in findings:
        row = item if isinstance(item, dict) else {"title": str(item)}
        title = str(row.get("title") or row.get("name") or row.get("message") or "Resultado importado")
        records.append({
            "title": title,
            "severity": str(row.get("severity") or "not_determined").lower(),
            "asset": str(row.get("asset") or row.get("host") or "local-input"),
            "description": str(row.get("description") or title),
            "recommendation": str(row.get("recommendation") or "Validar el resultado y su contexto."),
            "source_record": str(row.get("finding_id") or row.get("id") or ""),
            "cve_ids": list(row.get("cve_ids") or []),
            "cwe_ids": list(row.get("cwe_ids") or []),
            "cvss_score": None,
            "cvss_version": None,
            "cvss_vector": None,
            "cvss_calculated": False,
            "cvss_error": "No se proporcionó un vector CVSS completo.",
            "epss_score": None,
            "epss_percentile": None,
            "epss_date": None,
            "kev_status": "",
            "kev_date_added": None,
            "kev_due_date": None,
            "kev_ransomware": None,
            "kev_checked_at": None,
            "observed_at": None,
        })
    return records


def import_file(
    input_path: str | pathlib.Path,
    output_path: str | pathlib.Path,
    input_format: str,
    classification: str,
    environment: str,
    max_records: int,
) -> dict[str, Any]:
    if not 1 <= max_records <= 50000:
        raise ValueError("El límite de registros debe estar entre 1 y 50000.")
    source = _safe_path(input_path)
    target = _safe_path(output_path, must_exist=False)
    root = pathlib.Path(__file__).resolve().parents[2]
    local = root / ".loto-local"
    if target.is_relative_to(root) and not target.is_relative_to(local):
        raise ValueError("La salida debe estar fuera del paquete público o dentro de .loto-local.")
    if target.exists():
        raise ValueError("El archivo de salida ya existe; no se sobrescribirá.")
    if not target.parent.is_dir():
        raise ValueError("La carpeta padre de salida no existe.")
    detected, records, digest = parse_input(source, input_format, max_records)
    if isinstance(records, dict):
        raise ValueError("La importación de assessments existentes requiere validación semántica portátil, aún no implementada.")
    assessment = build_assessment(records, detected, digest, classification, environment)
    schema_path = root / ".github" / "skills" / "defensive-validation" / "schemas" / "assessment.schema.json"
    with schema_path.open(encoding="utf-8-sig") as stream:
        schema = json.load(stream)
    errors = validate(assessment, schema)
    if errors:
        raise ValueError("Assessment incompatible con el esquema: " + ", ".join(errors))
    payload = json.dumps(assessment, ensure_ascii=False, indent=2, allow_nan=False)
    with target.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(payload + "\n")
    return {
        "status": "imported",
        "assessment": str(target),
        "finding_count": len(records),
        "schema_validation": "validated",
        "semantic_validation": "not_performed",
        "external_queries_performed": False,
        "human_review_required": True,
    }
