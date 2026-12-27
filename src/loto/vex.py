"""Importación, exportación y aplicación auditable de declaraciones OpenVEX y CSAF 2.0 (VEX)."""
from __future__ import annotations

import copy
import datetime
import json
import pathlib
import uuid
from typing import Any

VALID_VEX_STATUSES = ("not_affected", "fixed", "under_investigation", "affected")
SUPPRESSING_STATUSES = ("not_affected", "fixed")

VALID_JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
CSAF_VERSION = "2.0"


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalize_status(raw: str) -> str:
    value = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    mapping = {
        "not_affected": "not_affected",
        "notaffected": "not_affected",
        "known_not_affected": "not_affected",
        "fixed": "fixed",
        "remediated": "fixed",
        "mitigated": "fixed",
        "under_investigation": "under_investigation",
        "investigating": "under_investigation",
        "affected": "affected",
        "known_affected": "affected",
    }
    normalized = mapping.get(value, "")
    if not normalized:
        raise ValueError(f"Estado VEX no soportado: {raw!r}. Use: {', '.join(VALID_VEX_STATUSES)}.")
    return normalized


def _finding_cve_ids(finding: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    meta = finding.get("vulnerability_metadata")
    if isinstance(meta, dict):
        cve_block = meta.get("cve")
        if isinstance(cve_block, dict):
            for item in cve_block.get("ids", []):
                if isinstance(item, str) and item.strip():
                    ids.append(item.strip().upper())
    raw_cves = finding.get("cve_ids")
    if isinstance(raw_cves, list):
        for item in raw_cves:
            if isinstance(item, str) and item.strip():
                ids.append(item.strip().upper())
    single = finding.get("cve")
    if isinstance(single, str) and single.strip():
        ids.append(single.strip().upper())
    return sorted(set(ids))


def _finding_asset_tokens(finding: dict[str, Any]) -> set[str]:
    tokens: set[str] = set()
    asset = finding.get("asset")
    if isinstance(asset, str) and asset.strip():
        tokens.add(asset.strip().lower())
    elif isinstance(asset, dict):
        for key in ("asset_id", "hostname", "ip", "url", "name", "id", "purl"):
            val = asset.get(key)
            if isinstance(val, str) and val.strip():
                tokens.add(val.strip().lower())
    refs = finding.get("asset_refs")
    if isinstance(refs, list):
        for ref in refs:
            if isinstance(ref, str) and ref.strip():
                tokens.add(ref.strip().lower())
            elif isinstance(ref, dict):
                for key in ("asset_id", "hostname", "ip", "url", "id", "purl"):
                    val = ref.get(key)
                    if isinstance(val, str) and val.strip():
                        tokens.add(val.strip().lower())
    pkg = finding.get("package") or finding.get("component")
    if isinstance(pkg, str) and pkg.strip():
        tokens.add(pkg.strip().lower())
    return tokens


def _normalize_statement(raw: dict[str, Any], source_format: str) -> dict[str, Any]:
    vuln = raw.get("vulnerability")
    vuln_id = ""
    if isinstance(vuln, dict):
        vuln_id = str(vuln.get("name") or vuln.get("@id") or vuln.get("id") or "").strip().upper()
    elif isinstance(vuln, str):
        vuln_id = vuln.strip().upper()
    if not vuln_id:
        vuln_id = str(raw.get("vulnerability_id") or raw.get("cve") or "").strip().upper()
    if not vuln_id:
        raise ValueError("Declaración VEX sin identificador de vulnerabilidad.")

    status = _normalize_status(str(raw.get("status") or ""))
    justification = str(raw.get("justification") or "").strip()
    impact_statement = str(raw.get("impact_statement") or raw.get("action_statement") or raw.get("notes") or "").strip()
    if status == "not_affected" and not justification and not impact_statement:
        raise ValueError(f"Declaración VEX 'not_affected' para {vuln_id} requiere justification o impact_statement.")

    products: list[str] = []
    raw_products = raw.get("products")
    if isinstance(raw_products, list):
        for prod in raw_products:
            if isinstance(prod, str) and prod.strip():
                products.append(prod.strip())
            elif isinstance(prod, dict):
                pid = str(prod.get("@id") or prod.get("id") or prod.get("name") or "").strip()
                if pid:
                    products.append(pid)

    timestamp = str(raw.get("timestamp") or raw.get("last_updated") or _utc_now_iso()).strip()
    return {
        "vulnerability_id": vuln_id,
        "status": status,
        "justification": justification,
        "impact_statement": impact_statement,
        "products": products,
        "timestamp": timestamp,
        "source_format": source_format,
        "supplier": str(raw.get("supplier") or "").strip(),
    }


def parse_openvex(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Parsea un documento OpenVEX v0.2.0 a una lista normalizada de declaraciones."""
    if not isinstance(document, dict):
        raise ValueError("OpenVEX debe ser un objeto JSON.")
    statements_raw = document.get("statements")
    if not isinstance(statements_raw, list):
        raise ValueError("OpenVEX requiere un arreglo 'statements'.")
    out: list[dict[str, Any]] = []
    for item in statements_raw:
        if not isinstance(item, dict):
            raise ValueError("Cada entrada de OpenVEX 'statements' debe ser un objeto.")
        out.append(_normalize_statement(item, "openvex"))
    return out


def parse_csaf_vex(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Parsea un documento CSAF 2.0 (csaf_vex) a una lista normalizada de declaraciones."""
    if not isinstance(document, dict):
        raise ValueError("CSAF 2.0 debe ser un objeto JSON.")
    vulns = document.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("CSAF 2.0 requiere un arreglo 'vulnerabilities'.")
    doc_meta_raw = document.get("document")
    doc_meta: dict[str, Any] = doc_meta_raw if isinstance(doc_meta_raw, dict) else {}
    tracking_raw = doc_meta.get("tracking")
    tracking: dict[str, Any] = tracking_raw if isinstance(tracking_raw, dict) else {}
    updated = str(tracking.get("current_release_date") or _utc_now_iso())
    out: list[dict[str, Any]] = []
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        cve = str(vuln.get("cve") or "").strip().upper()
        if not cve:
            ids = vuln.get("ids")
            if isinstance(ids, list) and ids and isinstance(ids[0], dict):
                cve = str(ids[0].get("text") or "").strip().upper()
        if not cve:
            continue

        ps_raw = vuln.get("product_status")
        product_status: dict[str, Any] = ps_raw if isinstance(ps_raw, dict) else {}
        notes_raw = vuln.get("notes")
        notes: list[Any] = notes_raw if isinstance(notes_raw, list) else []
        impact = "; ".join(
            str(n.get("text") or "").strip()
            for n in notes
            if isinstance(n, dict) and str(n.get("text") or "").strip()
        )
        flags_raw = vuln.get("flags")
        flags: list[Any] = flags_raw if isinstance(flags_raw, list) else []
        flag_label = ""
        for flag in flags:
            if isinstance(flag, dict) and flag.get("label"):
                flag_label = str(flag["label"]).strip()
                break

        status_map = (
            ("known_not_affected", "not_affected"),
            ("fixed", "fixed"),
            ("under_investigation", "under_investigation"),
            ("known_affected", "affected"),
        )
        matched_any = False
        for csaf_key, norm_status in status_map:
            prods = product_status.get(csaf_key)
            if isinstance(prods, list) and prods:
                matched_any = True
                justification = flag_label if norm_status == "not_affected" else ""
                note_text = impact or (f"CSAF status: {csaf_key}" if norm_status == "not_affected" else "")
                out.append(
                    _normalize_statement(
                        {
                            "vulnerability_id": cve,
                            "status": norm_status,
                            "justification": justification,
                            "impact_statement": note_text,
                            "products": [str(p) for p in prods if str(p).strip()],
                            "timestamp": updated,
                        },
                        "csaf_2.0",
                    )
                )
        if not matched_any:
            out.append(
                _normalize_statement(
                    {
                        "vulnerability_id": cve,
                        "status": "under_investigation",
                        "impact_statement": impact or "CSAF entry without explicit product_status.",
                        "products": [],
                        "timestamp": updated,
                    },
                    "csaf_2.0",
                )
            )
    return out


def load_vex_file(path: pathlib.Path) -> list[dict[str, Any]]:
    """Detecta automáticamente OpenVEX o CSAF 2.0 y devuelve declaraciones normalizadas."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("El archivo VEX debe contener un objeto JSON.")
    if "statements" in data or str(data.get("@context", "")).startswith("https://openvex.dev"):
        return parse_openvex(data)
    if "document" in data and "vulnerabilities" in data:
        return parse_csaf_vex(data)
    raise ValueError("Formato VEX no reconocido; se esperaba OpenVEX v0.2.0 o CSAF 2.0.")


def apply_vex_statements(
    doc: dict[str, Any],
    statements: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Aplica declaraciones VEX a un assessment sin borrar el historial auditable.

    Marca cada hallazgo coincidente con `finding["vex"]` y `finding["vex_suppressed"]`
    (True cuando el estado es `not_affected` o `fixed`).
    """
    updated = copy.deepcopy(doc)
    index_by_vuln: dict[str, list[dict[str, Any]]] = {}
    for stmt in statements:
        vid = str(stmt.get("vulnerability_id") or "").strip().upper()
        if not vid:
            continue
        index_by_vuln.setdefault(vid, []).append(stmt)

    applied_count = 0
    suppressed_count = 0
    for finding in updated.get("findings", []):
        if not isinstance(finding, dict):
            continue
        candidates: list[dict[str, Any]] = []
        fid = str(finding.get("finding_id") or "").strip().upper()
        for key in _finding_cve_ids(finding) + ([fid] if fid else []):
            candidates.extend(index_by_vuln.get(key, []))
        if not candidates:
            continue

        asset_tokens = _finding_asset_tokens(finding)
        chosen: dict[str, Any] | None = None
        for stmt in candidates:
            prods = [str(p).strip().lower() for p in stmt.get("products", []) if str(p).strip()]
            if not prods:
                chosen = stmt
                break
            if any(p in asset_tokens or any(p in tok or tok in p for tok in asset_tokens) for p in prods):
                chosen = stmt
                break
        if chosen is None:
            continue

        status = str(chosen.get("status") or "")
        suppressed = status in SUPPRESSING_STATUSES
        finding["vex"] = {
            "status": status,
            "justification": chosen.get("justification", ""),
            "impact_statement": chosen.get("impact_statement", ""),
            "timestamp": chosen.get("timestamp", _utc_now_iso()),
            "source_format": chosen.get("source_format", "openvex"),
            "suppressed": suppressed,
        }
        finding["vex_suppressed"] = suppressed
        applied_count += 1
        if suppressed:
            suppressed_count += 1

    updated["vex_statements"] = list(statements)
    updated["vex_summary"] = {
        "total_statements": len(statements),
        "matched_findings": applied_count,
        "suppressed_findings": suppressed_count,
        "updated_at": _utc_now_iso(),
    }
    return updated, updated["vex_summary"]


def active_findings(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Devuelve hallazgos activos (no suprimidos por OpenVEX/CSAF)."""
    out: list[dict[str, Any]] = []
    for item in doc.get("findings", []):
        if not isinstance(item, dict):
            continue
        vex = item.get("vex")
        if item.get("vex_suppressed") is True or (isinstance(vex, dict) and vex.get("status") in SUPPRESSING_STATUSES):
            continue
        out.append(item)
    return out


def suppressed_findings(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Devuelve hallazgos marcados como `not_affected` o `fixed` por VEX."""
    out: list[dict[str, Any]] = []
    for item in doc.get("findings", []):
        if not isinstance(item, dict):
            continue
        vex = item.get("vex")
        if item.get("vex_suppressed") is True or (isinstance(vex, dict) and vex.get("status") in SUPPRESSING_STATUSES):
            out.append(item)
    return out


def _collect_export_statements(doc: dict[str, Any]) -> list[dict[str, Any]]:
    statements: list[dict[str, Any]] = []
    for raw in doc.get("vex_statements", []):
        if isinstance(raw, dict):
            try:
                statements.append(_normalize_statement(raw, str(raw.get("source_format") or "openvex")))
            except ValueError:
                continue
    seen = {(s["vulnerability_id"], tuple(sorted(s["products"])), s["status"]) for s in statements}
    for finding in doc.get("findings", []):
        if not isinstance(finding, dict):
            continue
        vex = finding.get("vex")
        if not isinstance(vex, dict) or not vex.get("status"):
            continue
        cves = _finding_cve_ids(finding)
        vid = cves[0] if cves else str(finding.get("finding_id") or "").strip().upper()
        if not vid:
            continue
        products = sorted(_finding_asset_tokens(finding))
        key = (vid, tuple(products), str(vex["status"]))
        if key in seen:
            continue
        seen.add(key)
        statements.append(
            _normalize_statement(
                {
                    "vulnerability_id": vid,
                    "status": str(vex["status"]),
                    "justification": str(vex.get("justification") or ""),
                    "impact_statement": str(vex.get("impact_statement") or ""),
                    "products": products,
                    "timestamp": str(vex.get("timestamp") or _utc_now_iso()),
                },
                "openvex",
            )
        )
    return statements


def export_openvex(doc: dict[str, Any], author: str = "Agente Ciberseguridad Loto") -> dict[str, Any]:
    """Exporta las declaraciones VEX de un assessment a formato OpenVEX v0.2.0."""
    now = _utc_now_iso()
    assessment_id = str(doc.get("assessment_id") or "LOTO-ASSESSMENT")
    statements = []
    for item in _collect_export_statements(doc):
        entry: dict[str, Any] = {
            "vulnerability": {"name": item["vulnerability_id"]},
            "products": [{"@id": prod} for prod in item["products"]],
            "status": item["status"],
            "timestamp": item["timestamp"],
        }
        if item["justification"]:
            entry["justification"] = item["justification"]
        if item["impact_statement"]:
            entry["impact_statement"] = item["impact_statement"]
        statements.append(entry)
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": f"https://loto.local/vex/{assessment_id}/{uuid.uuid4().hex[:8]}",
        "author": author,
        "role": "security-assessment-tool",
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }


def export_csaf_vex(doc: dict[str, Any], author: str = "Agente Ciberseguridad Loto") -> dict[str, Any]:
    """Exporta las declaraciones VEX de un assessment a formato CSAF 2.0 (`csaf_vex`)."""
    now = _utc_now_iso()
    assessment_id = str(doc.get("assessment_id") or "LOTO-ASSESSMENT")
    csaf_status_key = {
        "not_affected": "known_not_affected",
        "fixed": "fixed",
        "under_investigation": "under_investigation",
        "affected": "known_affected",
    }
    vulns: list[dict[str, Any]] = []
    product_ids: set[str] = set()
    for item in _collect_export_statements(doc):
        prods = item["products"] or ["assessment-scope"]
        product_ids.update(prods)
        vuln: dict[str, Any] = {
            "cve": item["vulnerability_id"],
            "product_status": {csaf_status_key[item["status"]]: prods},
        }
        if item["impact_statement"]:
            vuln["notes"] = [
                {
                    "category": "description",
                    "text": item["impact_statement"],
                }
            ]
        if item["status"] == "not_affected" and item["justification"]:
            vuln["flags"] = [
                {
                    "label": item["justification"],
                    "product_ids": prods,
                }
            ]
        vulns.append(vuln)

    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": CSAF_VERSION,
            "title": f"Loto VEX ({assessment_id})",
            "publisher": {
                "category": "coordinator",
                "name": author,
                "namespace": "https://loto.local",
            },
            "tracking": {
                "id": f"LOTO-VEX-{assessment_id}",
                "status": "final",
                "version": "1",
                "initial_release_date": now,
                "current_release_date": now,
                "revision_history": [{"date": now, "number": "1", "summary": "Exportación inicial offline desde Loto."}],
            },
        },
        "product_tree": {
            "full_product_names": [
                {"product_id": pid, "name": pid} for pid in sorted(product_ids)
            ]
        },
        "vulnerabilities": vulns,
    }


def write_vex(doc: dict[str, Any], output: pathlib.Path, fmt: str = "openvex") -> dict[str, Any]:
    """Escribe un documento OpenVEX o CSAF 2.0 en disco."""
    normalized = fmt.strip().lower()
    if normalized in ("openvex", "vex"):
        payload = export_openvex(doc)
    elif normalized in ("csaf", "csaf-vex", "csaf_vex", "csaf2"):
        payload = export_csaf_vex(doc)
    else:
        raise ValueError(f"Formato VEX de salida no soportado: {fmt!r}. Use 'openvex' o 'csaf'.")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload
