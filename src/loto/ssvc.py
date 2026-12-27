"""Motor declarativo SSVC y SLA configurable por organización (YAML/JSON, sin dependencias externas)."""
from __future__ import annotations

import copy
import datetime
import json
import pathlib
import re
from typing import Any

from .vex import SUPPRESSING_STATUSES

VALID_DECISIONS = ("Act", "Attend", "Track*", "Track")

DEFAULT_POLICY: dict[str, Any] = {
    "policy_id": "POLICY-SSVC-DEFAULT",
    "name": "Política SSVC/SLA por defecto (Loto Deployer)",
    "version": "1.0",
    "stakeholder": "deployer",
    "respect_kev_due_date": True,
    "thresholds": {
        "epss_high": 0.30,
        "epss_medium": 0.10,
        "cvss_critical": 9.0,
        "cvss_high": 7.0,
        "cvss_medium": 4.0,
    },
    "sla_days": {
        "Act": 7,
        "Attend": 30,
        "Track*": 90,
        "Track": 180,
    },
    "asset_overrides": {},
    "rules": [
        # Explotación activa (KEV listado)
        {
            "id": "kev-exposed-or-critical",
            "when": {"kev": ["listed"], "exposure_in": ["open", "external"]},
            "decision": "Act",
            "rationale": "Explotación activa confirmada (KEV) en activo expuesto.",
        },
        {
            "id": "kev-mission-critical",
            "when": {"kev": ["listed"], "criticality_in": ["mission_essential", "critical", "high"]},
            "decision": "Act",
            "rationale": "Explotación activa confirmada (KEV) en activo de criticidad alta o esencial.",
        },
        {
            "id": "kev-other",
            "when": {"kev": ["listed"]},
            "decision": "Attend",
            "rationale": "Explotación activa confirmada (KEV); requiere atención prioritaria.",
        },
        # EPSS alto + exposición o criticidad
        {
            "id": "epss-high-exposed-cvss-high",
            "when": {"epss_min": 0.30, "cvss_min": 7.0, "exposure_in": ["open", "external"]},
            "decision": "Act",
            "rationale": "EPSS alto y CVSS alto/crítico en activo expuesto.",
        },
        {
            "id": "epss-high-critical-asset",
            "when": {"epss_min": 0.30, "criticality_in": ["mission_essential", "critical", "high"]},
            "decision": "Attend",
            "rationale": "EPSS alto en activo de criticidad alta o esencial.",
        },
        # CVSS crítico en activo expuesto
        {
            "id": "cvss-critical-exposed",
            "when": {"cvss_min": 9.0, "exposure_in": ["open", "external"]},
            "decision": "Act",
            "rationale": "CVSS crítico en activo expuesto a Internet o red externa.",
        },
        {
            "id": "cvss-high-exposed",
            "when": {"cvss_min": 7.0, "exposure_in": ["open", "external"]},
            "decision": "Attend",
            "rationale": "CVSS alto en activo expuesto.",
        },
        {
            "id": "cvss-high-internal-critical",
            "when": {"cvss_min": 7.0, "criticality_in": ["mission_essential", "critical", "high"]},
            "decision": "Attend",
            "rationale": "CVSS alto en activo de criticidad alta o esencial.",
        },
        {
            "id": "epss-medium-or-cvss-high",
            "when": {"epss_min": 0.10},
            "decision": "Track*",
            "rationale": "Probabilidad de explotación (EPSS) moderada; seguimiento reforzado.",
        },
        {
            "id": "cvss-high-default",
            "when": {"cvss_min": 7.0},
            "decision": "Track*",
            "rationale": "CVSS alto sin confirmación de explotación ni exposición externa declarada.",
        },
        {
            "id": "cvss-medium-default",
            "when": {"cvss_min": 4.0},
            "decision": "Track",
            "rationale": "Severidad media; seguimiento estándar dentro del ciclo regular.",
        },
    ],
    "default_decision": "Track",
}


def _parse_yaml_scalar(value: str) -> Any:
    raw = value.strip()
    if raw == "" or raw.lower() in {"null", "~", "none"}:
        return None
    if raw.lower() == "true":
        return True
    if raw.lower() == "false":
        return False
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        return raw[1:-1]
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return float(raw)
    return raw


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_simple_yaml(text: str) -> Any:
    """Parser YAML minimalista (stdlib) para políticas declarativas offline."""
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        yaml = None
    if yaml is not None:
        return yaml.safe_load(text)

    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))

    if not tokens:
        return {}

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(tokens):
            return {}, index
        indent, content = tokens[index]
        if content.startswith("- "):
            items: list[Any] = []
            while index < len(tokens):
                cur_indent, cur_content = tokens[index]
                if cur_indent < min_indent or cur_indent != indent or not cur_content.startswith("- "):
                    break
                rest = cur_content[2:].strip()
                if not rest:
                    child, index = parse_block(index + 1, cur_indent + 1)
                    items.append(child)
                elif ":" in rest and not rest.startswith(('"', "'")):
                    key, _, val = rest.partition(":")
                    entry: dict[str, Any] = {}
                    val = val.strip()
                    if val == "":
                        child, index = parse_block(index + 1, cur_indent + 1)
                        entry[key.strip()] = child
                    else:
                        entry[key.strip()] = _parse_yaml_scalar(val)
                        index += 1
                    # Parse sibling keys belonging to the same list-item dict
                    while index < len(tokens):
                        sib_indent, sib_content = tokens[index]
                        if sib_indent <= cur_indent or sib_content.startswith("- "):
                            break
                        if ":" not in sib_content:
                            break
                        skey, _, sval = sib_content.partition(":")
                        sval = sval.strip()
                        if sval == "":
                            child, index = parse_block(index + 1, sib_indent + 1)
                            entry[skey.strip()] = child
                        else:
                            entry[skey.strip()] = _parse_yaml_scalar(sval)
                            index += 1
                    items.append(entry)
                else:
                    items.append(_parse_yaml_scalar(rest))
                    index += 1
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(tokens):
            cur_indent, cur_content = tokens[index]
            if cur_indent < min_indent or cur_indent != indent or cur_content.startswith("- "):
                break
            if ":" not in cur_content:
                raise ValueError(f"Línea YAML no reconocida: {cur_content}")
            key, _, val = cur_content.partition(":")
            key = key.strip()
            val = val.strip()
            if val == "":
                if index + 1 < len(tokens) and tokens[index + 1][0] > cur_indent:
                    child, index = parse_block(index + 1, tokens[index + 1][0])
                    mapping[key] = child
                else:
                    mapping[key] = {}
                    index += 1
            else:
                mapping[key] = _parse_yaml_scalar(val)
                index += 1
        return mapping, index

    parsed, _ = parse_block(0, tokens[0][0])
    return parsed


def load_policy(path: pathlib.Path | str | None = None) -> dict[str, Any]:
    """Carga y valida una política SSVC/SLA desde JSON o YAML, o devuelve la política por defecto."""
    base = copy.deepcopy(DEFAULT_POLICY)
    if path is None:
        return base
    target = pathlib.Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"No existe el archivo de política SSVC/SLA: {target}")
    raw = target.read_text(encoding="utf-8-sig")
    if target.suffix.lower() in {".yaml", ".yml"}:
        loaded = _parse_simple_yaml(raw)
    else:
        loaded = json.loads(raw)
    if not isinstance(loaded, dict):
        raise ValueError("La política SSVC/SLA debe ser un objeto JSON/YAML.")

    for key in ("policy_id", "name", "version", "stakeholder", "respect_kev_due_date", "default_decision"):
        if key in loaded and loaded[key] is not None:
            base[key] = loaded[key]
    if base["default_decision"] not in VALID_DECISIONS:
        raise ValueError(f"default_decision inválida: {base['default_decision']}")
    if isinstance(loaded.get("thresholds"), dict):
        base["thresholds"].update(loaded["thresholds"])
    if isinstance(loaded.get("sla_days"), dict):
        for decision, days in loaded["sla_days"].items():
            if decision not in VALID_DECISIONS:
                raise ValueError(f"Decisión SSVC inválida en sla_days: {decision}")
            base["sla_days"][decision] = max(0, int(days))
    if isinstance(loaded.get("asset_overrides"), dict):
        base["asset_overrides"] = dict(loaded["asset_overrides"])
    if isinstance(loaded.get("rules"), list):
        for rule in loaded["rules"]:
            if not isinstance(rule, dict) or rule.get("decision") not in VALID_DECISIONS:
                raise ValueError(f"Regla SSVC inválida: {rule}")
        base["rules"] = loaded["rules"]
    return base


def _norm_exposure(value: Any) -> str:
    val = str(value or "unknown").strip().lower()
    mapping = {
        "internet": "open",
        "internet-facing": "open",
        "public": "open",
        "open": "open",
        "external": "external",
        "dmz": "external",
        "controlled": "controlled",
        "internal": "controlled",
        "private": "controlled",
        "small": "small",
        "isolated": "small",
        "airgapped": "small",
        "air-gapped": "small",
    }
    return mapping.get(val, "unknown")


def _norm_criticality(value: Any) -> str:
    val = str(value or "unknown").strip().lower()
    mapping = {
        "mission_essential": "mission_essential",
        "mission-essential": "mission_essential",
        "critical": "critical",
        "tier0": "mission_essential",
        "tier1": "critical",
        "high": "high",
        "medium": "medium",
        "moderate": "medium",
        "low": "low",
    }
    return mapping.get(val, "unknown")


def _extract_signals(finding: dict[str, Any], asset: dict[str, Any] | None, policy: dict[str, Any]) -> dict[str, Any]:
    meta_raw = finding.get("vulnerability_metadata")
    meta: dict[str, Any] = meta_raw if isinstance(meta_raw, dict) else {}
    kev_raw = meta.get("kev")
    kev: dict[str, Any] = kev_raw if isinstance(kev_raw, dict) else {}
    epss_raw = meta.get("epss")
    epss: dict[str, Any] = epss_raw if isinstance(epss_raw, dict) else {}
    cvss_raw = meta.get("cvss")
    cvss: dict[str, Any] = cvss_raw if isinstance(cvss_raw, dict) else {}

    overrides = policy.get("asset_overrides") or {}
    override: dict[str, Any] = {}
    if asset and isinstance(overrides, dict):
        for candidate_key in (asset.get("asset_id"), asset.get("hostname"), asset.get("ip")):
            if candidate_key and str(candidate_key) in overrides and isinstance(overrides[str(candidate_key)], dict):
                override = overrides[str(candidate_key)]
                break

    raw_exposure = override.get("exposure") or (asset.get("exposure") if asset else None)
    raw_criticality = override.get("criticality") or (asset.get("criticality") if asset else None)
    exposure = _norm_exposure(raw_exposure)
    criticality = _norm_criticality(raw_criticality)

    kev_status = str(kev.get("status") or "not_checked").lower()
    kev_due_date = kev.get("due_date") if kev_status == "listed" else None
    epss_score = float(epss["score"]) if epss.get("status") == "scored" and isinstance(epss.get("score"), (int, float)) else None
    cvss_score = float(cvss["base_score"]) if cvss.get("status") == "scored" and isinstance(cvss.get("base_score"), (int, float)) else None

    # Fallback conservative mapping from severity only if CVSS numeric score is absent
    severity = str(finding.get("severity") or cvss.get("severity") or "not_determined").lower()
    if cvss_score is None:
        severity_floor = {"critical": 9.0, "high": 7.0, "medium": 4.0, "low": 1.0}
        cvss_effective = severity_floor.get(severity)
    else:
        cvss_effective = cvss_score

    thresholds = policy.get("thresholds") or DEFAULT_POLICY["thresholds"]
    if kev_status == "listed":
        exploitation = "active"
    elif epss_score is not None and epss_score >= float(thresholds.get("epss_high", 0.30)):
        exploitation = "poc"
    else:
        exploitation = "none"

    return {
        "kev_status": kev_status,
        "kev_due_date": kev_due_date,
        "epss_score": epss_score,
        "cvss_score": cvss_score,
        "cvss_effective": cvss_effective,
        "severity": severity,
        "exposure": exposure,
        "criticality": criticality,
        "exploitation": exploitation,
        "override_applied": bool(override),
    }


def _matches_rule(when: dict[str, Any], signals: dict[str, Any]) -> bool:
    if not isinstance(when, dict):
        return False
    if "kev" in when:
        allowed = [str(v).lower() for v in (when["kev"] if isinstance(when["kev"], list) else [when["kev"]])]
        if signals["kev_status"] not in allowed:
            return False
    if "exposure_in" in when:
        allowed = [_norm_exposure(v) for v in when["exposure_in"]]
        if signals["exposure"] not in allowed:
            return False
    if "criticality_in" in when:
        allowed = [_norm_criticality(v) for v in when["criticality_in"]]
        if signals["criticality"] not in allowed:
            return False
    if "severity_in" in when:
        allowed = [str(v).lower() for v in when["severity_in"]]
        if signals["severity"] not in allowed:
            return False
    if "epss_min" in when:
        if signals["epss_score"] is None or signals["epss_score"] < float(when["epss_min"]):
            return False
    if "cvss_min" in when:
        if signals["cvss_effective"] is None or signals["cvss_effective"] < float(when["cvss_min"]):
            return False
    return True


def _vex_suppression(finding: dict[str, Any]) -> dict[str, str] | None:
    """Devuelve metadatos VEX si el hallazgo está suprimido (`not_affected` o `fixed`)."""
    vex = finding.get("vex")
    if isinstance(vex, dict):
        status = str(vex.get("status") or "").strip().lower()
        if status in SUPPRESSING_STATUSES or vex.get("suppressed") is True:
            return {
                "status": status or "not_affected",
                "justification": str(vex.get("justification") or "").strip(),
                "impact_statement": str(vex.get("impact_statement") or "").strip(),
                "source_format": str(vex.get("source_format") or "vex").strip(),
            }
    if finding.get("vex_suppressed") is True:
        return {
            "status": "not_affected",
            "justification": "",
            "impact_statement": "Marcado como suprimido por VEX.",
            "source_format": "vex",
        }
    return None


def evaluate_finding_ssvc(
    finding: dict[str, Any],
    asset: dict[str, Any] | None,
    policy: dict[str, Any],
    *,
    as_of: datetime.date | None = None,
) -> dict[str, Any]:
    """Evalúa un hallazgo y devuelve propuesta SSVC y SLA conforme al schema 1.1."""
    today = as_of or datetime.date.today()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    policy_id = str(policy.get("policy_id") or "POLICY-SSVC-DEFAULT")
    signals = _extract_signals(finding, asset, policy)

    vex_sup = _vex_suppression(finding)
    if vex_sup is not None:
        vex_status = vex_sup["status"]
        detail = vex_sup["justification"] or vex_sup["impact_statement"] or vex_status
        decision = "Track"
        matched_rule_id = f"vex-{vex_status}"
        rationale = f"Supresión auditable por VEX ({vex_status}): {detail}. No se escala SLA activo."
        decision_points = [
            {"name": "vex_status", "value": vex_status, "source_refs": [policy_id]},
            {"name": "exploitation", "value": signals["exploitation"], "source_refs": [policy_id]},
            {"name": "exposure", "value": signals["exposure"], "source_refs": [policy_id]},
            {"name": "asset_criticality", "value": signals["criticality"], "source_refs": [policy_id]},
        ]
        ssvc_obj: dict[str, Any] = {
            "status": "decided",
            "framework": "SSVC",
            "version": str(policy.get("version") or "1.0"),
            "stakeholder": str(policy.get("stakeholder") or "deployer"),
            "decision": decision,
            "decision_points": decision_points,
            "rationale": f"{rationale} [Regla: {matched_rule_id}]",
            "assessed_at": now_iso,
            "source_refs": [policy_id],
        }
        sla_obj: dict[str, Any] = {
            "status": "not_applicable",
            "policy_ref": policy_id,
            "target_date": None,
            "rationale": rationale,
        }
        return {
            "decision": decision,
            "rule_id": matched_rule_id,
            "sla_days": 0,
            "target_date": None,
            "vex_suppressed": True,
            "vex_status": vex_status,
            "ssvc": ssvc_obj,
            "sla": sla_obj,
            "signals": signals,
        }

    decision = str(policy.get("default_decision") or "Track")
    matched_rule_id = "default"
    rationale = "Ninguna regla específica coincidió; se aplica decisión por defecto de la política."

    for rule in policy.get("rules") or []:
        if _matches_rule(rule.get("when") or {}, signals):
            decision = str(rule["decision"])
            matched_rule_id = str(rule.get("id") or "rule")
            rationale = str(rule.get("rationale") or f"Regla {matched_rule_id} aplicada.")
            break

    sla_days_map = policy.get("sla_days") or DEFAULT_POLICY["sla_days"]
    days = int(sla_days_map.get(decision, 90))
    target = today + datetime.timedelta(days=days)
    target_iso = target.isoformat()
    sla_note = f"SLA propuesto por política {policy_id}: {days} días para decisión SSVC '{decision}' (regla: {matched_rule_id})."

    if policy.get("respect_kev_due_date", True) and signals["kev_due_date"]:
        try:
            kev_due = datetime.date.fromisoformat(str(signals["kev_due_date"]))
            if kev_due < target:
                target_iso = kev_due.isoformat()
                sla_note += f" Ajustado al due_date de CISA KEV ({target_iso})."
        except ValueError:
            pass

    decision_points = [
        {"name": "exploitation", "value": signals["exploitation"], "source_refs": [policy_id]},
        {"name": "exposure", "value": signals["exposure"], "source_refs": [policy_id]},
        {"name": "asset_criticality", "value": signals["criticality"], "source_refs": [policy_id]},
        {
            "name": "epss",
            "value": f"{signals['epss_score']:.5f}" if signals["epss_score"] is not None else "not_determined",
            "source_refs": [policy_id],
        },
        {
            "name": "cvss_base_score",
            "value": f"{signals['cvss_effective']:.1f}" if signals["cvss_effective"] is not None else "not_determined",
            "source_refs": [policy_id],
        },
    ]

    ssvc_obj = {
        "status": "decided",
        "framework": "SSVC",
        "version": str(policy.get("version") or "1.0"),
        "stakeholder": str(policy.get("stakeholder") or "deployer"),
        "decision": decision,
        "decision_points": decision_points,
        "rationale": f"{rationale} [Regla: {matched_rule_id}]",
        "assessed_at": now_iso,
        "source_refs": [policy_id],
    }

    sla_obj = {
        "status": "defined",
        "policy_ref": policy_id,
        "target_date": target_iso,
        "rationale": sla_note,
    }

    return {
        "decision": decision,
        "rule_id": matched_rule_id,
        "sla_days": days,
        "target_date": target_iso,
        "vex_suppressed": False,
        "ssvc": ssvc_obj,
        "sla": sla_obj,
        "signals": signals,
    }


def apply_ssvc_policy(
    doc: dict[str, Any],
    policy: dict[str, Any],
    *,
    overwrite: bool = False,
    as_of: datetime.date | None = None,
) -> dict[str, Any]:
    """Aplica la política SSVC/SLA a un assessment 1.1 in-place y devuelve resumen."""
    policy_id = str(policy.get("policy_id") or "POLICY-SSVC-DEFAULT")
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    assets_by_id: dict[str, dict[str, Any]] = {}
    for asset in doc.get("asset_context") or []:
        if isinstance(asset, dict) and asset.get("asset_id"):
            assets_by_id[str(asset["asset_id"])] = asset

    counts: dict[str, int] = {d: 0 for d in VALID_DECISIONS}
    evaluated = 0
    skipped = 0
    suppressed_by_vex = 0

    for finding in doc.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        reporting = finding.setdefault("reporting", {})
        cur_ssvc = reporting.get("ssvc") if isinstance(reporting.get("ssvc"), dict) else {}
        if not overwrite and cur_ssvc.get("status") == "decided":
            skipped += 1
            continue
        refs = finding.get("asset_refs") or []
        asset = assets_by_id.get(str(refs[0])) if refs else None
        result = evaluate_finding_ssvc(finding, asset, policy, as_of=as_of)

        reporting["ssvc"] = result["ssvc"]
        gov = reporting.setdefault("governance", {})
        cur_sla = gov.get("sla") if isinstance(gov.get("sla"), dict) else {}
        if overwrite or cur_sla.get("status") != "defined" or result.get("vex_suppressed"):
            gov["sla"] = result["sla"]

        if result.get("vex_suppressed"):
            suppressed_by_vex += 1
        else:
            risk_adj = reporting.get("risk_adjustment")
            if isinstance(risk_adj, dict):
                sigs = result["signals"]
                schema_crit = {"mission_essential": "critical"}.get(sigs["criticality"], sigs["criticality"])
                if schema_crit in {"critical", "high", "medium", "low"}:
                    risk_adj["asset_criticality"] = schema_crit
                schema_exp = {"open": "internet", "controlled": "internal", "small": "isolated"}.get(sigs["exposure"], sigs["exposure"])
                if schema_exp in {"external", "internet", "partner", "internal", "vpn", "isolated"}:
                    risk_adj["exposure"] = schema_exp
                if sigs["cvss_score"] is not None:
                    risk_adj["cvss_base_score"] = sigs["cvss_score"]
                if sigs["epss_score"] is not None:
                    risk_adj["epss_score"] = sigs["epss_score"]
                if sigs["kev_status"] in {"listed", "not_listed"}:
                    risk_adj["kev_status"] = sigs["kev_status"]

        counts[result["decision"]] = counts.get(result["decision"], 0) + 1
        evaluated += 1

    # Registrar fuente de política en doc["sources"] para mantener validez schema 1.1
    sources = doc.setdefault("sources", [])
    if isinstance(sources, list) and not any(isinstance(s, dict) and s.get("source_id") == policy_id for s in sources):
        sources.append({
            "source_id": policy_id,
            "title": str(policy.get("name") or "Política SSVC/SLA local"),
            "publisher": "Organización local",
            "source_type": "local",
            "url": f"local:policy/{policy_id}",
            "published_at": None,
            "updated_at": None,
            "consulted_at": now_iso,
            "sha256": None,
            "confidence": "high",
            "notes": "Política declarativa SSVC y SLA aplicada automáticamente; requiere revisión humana final.",
        })

    return {
        "status": "applied",
        "policy_id": policy_id,
        "evaluated": evaluated,
        "skipped": skipped,
        "suppressed_by_vex": suppressed_by_vex,
        "decisions": counts,
        "network_used": False,
    }
