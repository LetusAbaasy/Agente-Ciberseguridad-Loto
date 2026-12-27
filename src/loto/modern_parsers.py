"""Parsers nativos modernos (Prowler, Grype, Semgrep) y deduplicación por activo + CVE/CWE + ubicación."""
from __future__ import annotations

import json
import pathlib
from typing import Any


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _norm_severity(raw: str | None) -> str:
    val = str(raw or "medium").strip().lower()
    mapping = {
        "critical": "critical",
        "crit": "critical",
        "error": "high",
        "high": "high",
        "warning": "medium",
        "warn": "medium",
        "medium": "medium",
        "moderate": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
        "negligible": "info",
        "note": "info",
    }
    return mapping.get(val, "medium")


def parse_prowler_json(data: Any) -> list[dict[str, Any]]:
    """Parsea salidas JSON de Prowler (AWS/Azure/GCP, formato clásico o lista OCSF/ASFF)."""
    items = data if isinstance(data, list) else (data.get("findings") or data.get("Findings") or []) if isinstance(data, dict) else []
    if not isinstance(items, list):
        raise ValueError("Prowler JSON debe ser una lista o contener 'findings'/'Findings'.")
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("Status") or entry.get("status_code") or entry.get("Compliance", {}).get("Status") or "").upper()
        if status in ("PASS", "PASSED", "OK"):
            continue
        check_id = str(
            entry.get("CheckID")
            or entry.get("check_id")
            or entry.get("metadata", {}).get("event_code")
            or entry.get("GeneratorId")
            or f"PROWLER-{idx}"
        )
        title = str(
            entry.get("CheckTitle")
            or entry.get("finding_info", {}).get("title")
            or entry.get("Title")
            or check_id
        )
        resource = str(
            entry.get("ResourceId")
            or entry.get("ResourceArn")
            or (entry.get("resources", [{}])[0].get("uid") if isinstance(entry.get("resources"), list) and entry.get("resources") else "")
            or "cloud-resource"
        )
        provider = str(entry.get("Provider") or entry.get("cloud", {}).get("provider") or "cloud").lower()
        severity = _norm_severity(str(entry.get("Severity") or entry.get("severity") or "medium"))
        region = str(entry.get("Region") or entry.get("cloud", {}).get("region") or "")
        desc = str(entry.get("StatusExtended") or entry.get("Description") or entry.get("message") or title)
        rec = str(entry.get("Remediation", {}).get("Recommendation", {}).get("Text") if isinstance(entry.get("Remediation"), dict) else entry.get("remediation") or "")

        out.append({
            "finding_id": f"PROWLER-{check_id}-{idx}",
            "title": title,
            "severity": severity,
            "asset": {"asset_id": resource, "provider": provider, "region": region},
            "location": region or resource,
            "description": desc,
            "recommendation": rec,
            "source": f"prowler:{provider}",
            "evidence": [{"tool": "prowler", "check_id": check_id, "provider": provider, "status": status or "FAIL"}],
        })
    return out


def parse_grype_json(data: Any) -> list[dict[str, Any]]:
    """Parsea salidas JSON de Anchore Grype."""
    if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
        raise ValueError("Grype JSON requiere un arreglo 'matches'.")
    out: list[dict[str, Any]] = []
    source_meta = _as_dict(data.get("source"))
    target_hint = str(source_meta.get("target") or "container-image")
    for idx, match in enumerate(data["matches"]):
        if not isinstance(match, dict):
            continue
        vuln = _as_dict(match.get("vulnerability"))
        artifact = _as_dict(match.get("artifact"))
        vuln_id = str(vuln.get("id") or f"GRYPE-{idx}").upper()
        pkg = str(artifact.get("name") or "package")
        ver = str(artifact.get("version") or "")
        locs = _as_list(artifact.get("locations"))
        location = str(locs[0].get("path") if locs and isinstance(locs[0], dict) else f"{pkg}@{ver}")
        severity = _norm_severity(str(vuln.get("severity") or "medium"))
        cves = [vuln_id] if vuln_id.startswith("CVE-") else []
        fix_versions = _as_list(_as_dict(vuln.get("fix")).get("versions"))
        rec = f"Actualizar {pkg} a {', '.join(str(v) for v in fix_versions)}." if fix_versions else f"Revisar remediación para {vuln_id} en {pkg}."
        out.append({
            "finding_id": f"GRYPE-{vuln_id}-{pkg}",
            "title": f"Grype {vuln_id}: {pkg} {ver}".strip(),
            "severity": severity,
            "asset": {"asset_id": target_hint, "package": pkg, "version": ver},
            "location": location,
            "cve_ids": cves,
            "vulnerability_metadata": {"cve": {"ids": cves}} if cves else {},
            "description": str(vuln.get("description") or f"Vulnerabilidad {vuln_id} detectada por Grype en {pkg}."),
            "recommendation": rec,
            "source": "grype",
            "evidence": [{"tool": "grype", "vulnerability_id": vuln_id, "package": pkg, "version": ver, "location": location}],
        })
    return out


def parse_semgrep_json(data: Any) -> list[dict[str, Any]]:
    """Parsea salidas JSON de Semgrep."""
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Semgrep JSON requiere un arreglo 'results'.")
    out: list[dict[str, Any]] = []
    for idx, res in enumerate(data["results"]):
        if not isinstance(res, dict):
            continue
        check_id = str(res.get("check_id") or f"SEMGREP-{idx}")
        path = str(res.get("path") or "unknown-file")
        start = _as_dict(res.get("start"))
        line = int(start.get("line") or 0)
        location = f"{path}:{line}" if line else path
        extra = _as_dict(res.get("extra"))
        message = str(extra.get("message") or check_id)
        severity = _norm_severity(str(extra.get("severity") or "medium"))
        metadata = _as_dict(extra.get("metadata"))
        raw_cwe = metadata.get("cwe")
        cwe_ids: list[str] = []
        if isinstance(raw_cwe, str) and raw_cwe.strip():
            token = raw_cwe.split(":")[0].strip().upper()
            if token.startswith("CWE-"):
                cwe_ids.append(token)
        elif isinstance(raw_cwe, list):
            for entry in raw_cwe:
                token = str(entry).split(":")[0].strip().upper()
                if token.startswith("CWE-"):
                    cwe_ids.append(token)
        out.append({
            "finding_id": f"SEMGREP-{check_id}-{idx}",
            "title": f"Semgrep {check_id}: {location}",
            "severity": severity,
            "asset": {"asset_id": path},
            "location": location,
            "cwe_ids": sorted(set(cwe_ids)),
            "vulnerability_metadata": {"cwe": {"ids": sorted(set(cwe_ids))}} if cwe_ids else {},
            "description": message,
            "recommendation": str(metadata.get("fix") or extra.get("fix") or "Revisar el fragmento de código señalado por Semgrep."),
            "source": "semgrep",
            "evidence": [{"tool": "semgrep", "check_id": check_id, "path": path, "line": line}],
        })
    return out


def _finding_dedup_key(finding: dict[str, Any]) -> tuple[str, tuple[str, ...], str]:
    asset = finding.get("asset")
    if isinstance(asset, dict):
        asset_tok = str(asset.get("asset_id") or asset.get("hostname") or asset.get("ip") or asset.get("url") or "").strip().lower()
    else:
        asset_tok = str(asset or "").strip().lower()

    ids: set[str] = set()
    meta = finding.get("vulnerability_metadata")
    if isinstance(meta, dict):
        for k in ("cve", "cwe"):
            blk = meta.get(k)
            if isinstance(blk, dict):
                ids.update(str(x).upper() for x in blk.get("ids", []) if isinstance(x, str))
    for k in ("cve_ids", "cwe_ids"):
        raw = finding.get(k)
        if isinstance(raw, list):
            ids.update(str(x).upper() for x in raw if isinstance(x, str))
    if not ids:
        ids.add(str(finding.get("finding_id") or finding.get("title") or "").strip().upper())

    location = str(finding.get("location") or "").strip().lower()
    return (asset_tok, tuple(sorted(ids)), location)


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplica hallazgos por `(activo, CVE/CWE, ubicación)` preservando fuentes y evidencia."""
    by_key: dict[tuple[str, tuple[str, ...], str], dict[str, Any]] = {}
    order: list[tuple[str, tuple[str, ...], str]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        key = _finding_dedup_key(item)
        if key not in by_key:
            cloned = dict(item)
            ev = cloned.get("evidence")
            cloned["evidence"] = list(ev) if isinstance(ev, list) else []
            src = str(cloned.get("source") or "unknown")
            cloned["sources"] = sorted(set(cloned.get("sources", []) + [src])) if isinstance(cloned.get("sources"), list) else [src]
            by_key[key] = cloned
            order.append(key)
        else:
            existing = by_key[key]
            ev = item.get("evidence")
            if isinstance(ev, list):
                existing["evidence"].extend(ev)
            src = str(item.get("source") or "unknown")
            existing["sources"] = sorted(set(existing.get("sources", []) + [src]))
    return [by_key[k] for k in order]


def parse_osv_scanner_json(data: Any) -> list[dict[str, Any]]:
    """Parsea salidas JSON de Google OSV-Scanner."""
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("OSV-Scanner JSON requiere un arreglo 'results'.")
    out: list[dict[str, Any]] = []
    for r_idx, res in enumerate(data["results"]):
        if not isinstance(res, dict):
            continue
        source_info = _as_dict(res.get("source"))
        src_path = str(source_info.get("path") or "lockfile")
        packages = _as_list(res.get("packages"))
        for p_idx, pkg_entry in enumerate(packages):
            if not isinstance(pkg_entry, dict):
                continue
            pkg = _as_dict(pkg_entry.get("package"))
            pkg_name = str(pkg.get("name") or "package")
            pkg_ver = str(pkg.get("version") or "")
            eco = str(pkg.get("ecosystem") or "")
            vulns = _as_list(pkg_entry.get("vulnerabilities"))
            for v_idx, vuln in enumerate(vulns):
                if not isinstance(vuln, dict):
                    continue
                vid = str(vuln.get("id") or f"OSV-{r_idx}-{p_idx}-{v_idx}").upper()
                aliases = [str(a).upper() for a in (vuln.get("aliases") or []) if isinstance(a, str)]
                cves = sorted({x for x in [vid, *aliases] if x.startswith("CVE-")})
                db_spec = _as_dict(vuln.get("database_specific"))
                sev = _norm_severity(str(db_spec.get("severity") or vuln.get("severity") or "medium"))
                summary = str(vuln.get("summary") or vuln.get("details") or f"Vulnerabilidad {vid} en {pkg_name}")
                out.append({
                    "finding_id": f"OSV-{vid}-{pkg_name}",
                    "title": f"OSV {vid}: {pkg_name} {pkg_ver}".strip(),
                    "severity": sev,
                    "asset": {"asset_id": src_path, "package": pkg_name, "version": pkg_ver, "ecosystem": eco},
                    "location": src_path,
                    "cve_ids": cves,
                    "vulnerability_metadata": {"cve": {"ids": cves}} if cves else {},
                    "description": summary,
                    "recommendation": f"Actualizar {pkg_name} ({eco or 'dependency'}) a una versión corregida.",
                    "source": "osv-scanner",
                    "evidence": [{"tool": "osv-scanner", "id": vid, "aliases": aliases, "package": pkg_name, "version": pkg_ver}],
                })
    return out


def parse_codeql_dependabot_sarif(data: Any) -> list[dict[str, Any]]:
    """Parsea reportes SARIF 2.1.0 de CodeQL o Dependabot."""
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ValueError("SARIF requiere un arreglo 'runs'.")
    out: list[dict[str, Any]] = []
    for run_idx, run in enumerate(data["runs"]):
        if not isinstance(run, dict):
            continue
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        tool_name = str(driver.get("name") or "sarif").strip().lower()
        source_tag = "codeql" if "codeql" in tool_name else ("dependabot" if "dependabot" in tool_name else tool_name)
        rules_map: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_map[str(rule["id"])] = rule
        for idx, res in enumerate(run.get("results") or []):
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or f"SARIF-{run_idx}-{idx}")
            rule_meta = rules_map.get(rule_id, {})
            props = _as_dict(rule_meta.get("properties"))
            level = str(res.get("level") or _as_dict(rule_meta.get("defaultConfiguration")).get("level") or "warning")
            sev = _norm_severity(str(props.get("problem.severity") or level))
            msg = str(_as_dict(res.get("message")).get("text") if isinstance(res.get("message"), dict) else rule_id)
            locs = _as_list(res.get("locations"))
            phys = _as_dict(locs[0].get("physicalLocation")) if locs and isinstance(locs[0], dict) else {}
            uri = str(_as_dict(phys.get("artifactLocation")).get("uri") if isinstance(phys.get("artifactLocation"), dict) else "unknown-file")
            line = int(_as_dict(phys.get("region")).get("startLine") or 0) if isinstance(phys.get("region"), dict) else 0
            location = f"{uri}:{line}" if line else uri
            tags = [str(t).upper() for t in _as_list(props.get("tags")) if isinstance(t, str)]
            cwe_ids = sorted({t.split("EXTERNAL/", 1)[-1] for t in tags if "CWE-" in t})
            out.append({
                "finding_id": f"{source_tag.upper()}-{rule_id}-{idx}",
                "title": f"{source_tag.upper()} {rule_id}: {location}",
                "severity": sev,
                "asset": {"asset_id": uri},
                "location": location,
                "cwe_ids": cwe_ids,
                "vulnerability_metadata": {"cwe": {"ids": cwe_ids}} if cwe_ids else {},
                "description": msg,
                "recommendation": str((rule_meta.get("help") or {}).get("text") or "Revisar el hallazgo SARIF y aplicar remediación."),
                "source": source_tag,
                "evidence": [{"tool": source_tag, "rule_id": rule_id, "location": location, "level": level}],
            })
    return out


def parse_terraform_plan_json(data: Any) -> list[dict[str, Any]]:
    """Analiza un plan de Terraform (``terraform show -json``) buscando cambios riesgosos."""
    if not isinstance(data, dict) or not isinstance(data.get("resource_changes"), list):
        raise ValueError("Terraform plan JSON requiere 'resource_changes'.")
    risky_keys = ("publicly_accessible", "public_access_block", "acl", "cidr_blocks", "policy", "ingress", "encryption")
    out: list[dict[str, Any]] = []
    for idx, rc in enumerate(data["resource_changes"]):
        if not isinstance(rc, dict):
            continue
        change = _as_dict(rc.get("change"))
        actions = [str(a) for a in _as_list(change.get("actions"))]
        if actions == ["no-op"] or not actions:
            continue
        after = _as_dict(change.get("after"))
        addr = str(rc.get("address") or rc.get("type") or f"tf-resource-{idx}")
        rtype = str(rc.get("type") or "")
        reasons: list[str] = []
        severity = "info"
        if after.get("publicly_accessible") is True:
            reasons.append("publicly_accessible=true")
            severity = "high"
        if str(after.get("acl") or "").lower() in ("public-read", "public-read-write"):
            reasons.append(f"acl={after.get('acl')}")
            severity = "high"
        raw_after = json.dumps(after, ensure_ascii=False)
        if "0.0.0.0/0" in raw_after or "::/0" in raw_after:
            reasons.append("open-cidr-0.0.0.0/0")
            severity = "high" if any(k in rtype for k in ("security_group", "firewall", "nsg")) else "medium"
        if not reasons and any(k in raw_after.lower() for k in risky_keys):
            reasons.append("security-sensitive-attribute-changed")
            severity = "medium"
        if not reasons and "delete" in actions:
            reasons.append("destructive-delete-action")
            severity = "low"
        if not reasons:
            continue
        out.append({
            "finding_id": f"TF-{idx}-{addr}",
            "title": f"Terraform plan risk ({', '.join(actions)}): {addr}",
            "severity": severity,
            "asset": {"asset_id": addr, "resource_type": rtype, "provider": "terraform"},
            "location": addr,
            "description": f"Cambio de infraestructura riesgoso detectado: {', '.join(reasons)}.",
            "recommendation": "Restringir exposición pública, CIDRs amplios y validar principio de mínimo privilegio antes de apply.",
            "source": "terraform-plan",
            "evidence": [{"tool": "terraform-plan", "address": addr, "actions": actions, "reasons": reasons}],
        })
    return out


def parse_k8s_audit_log(data: Any) -> list[dict[str, Any]]:
    """Parsea eventos de auditoría de Kubernetes (lista JSON o dict con ``items``)."""
    items = data if isinstance(data, list) else (data.get("items") if isinstance(data, dict) else None)
    if not isinstance(items, list):
        raise ValueError("Kubernetes audit log debe ser una lista de eventos o dict con 'items'.")
    out: list[dict[str, Any]] = []
    for idx, evt in enumerate(items):
        if not isinstance(evt, dict):
            continue
        verb = str(evt.get("verb") or "").lower()
        obj_ref = _as_dict(evt.get("objectRef"))
        resource = str(obj_ref.get("resource") or "").lower()
        subres = str(obj_ref.get("subresource") or "").lower()
        ns = str(obj_ref.get("namespace") or "default")
        name = str(obj_ref.get("name") or resource or "k8s-object")
        user_info = _as_dict(evt.get("user"))
        username = str(user_info.get("username") or "unknown")
        req_obj = _as_dict(evt.get("requestObject"))

        reason = ""
        sev = "info"
        if resource == "secrets" and verb in ("get", "list", "watch"):
            reason = f"Lectura de secret por {username}"
            sev = "medium"
        elif subres == "exec" and verb in ("create", "get"):
            reason = f"Ejecución interactiva (exec) en pod {ns}/{name} por {username}"
            sev = "high"
        elif resource in ("clusterrolebindings", "rolebindings") and verb in ("create", "update", "patch"):
            reason = f"Modificación RBAC ({resource}) por {username}"
            sev = "high"
        elif "privileged" in json.dumps(req_obj).lower() and '"privileged": true' in json.dumps(req_obj).lower():
            reason = f"Pod privilegiado solicitado en {ns}/{name}"
            sev = "critical"
        if not reason:
            continue
        audit_id = str(evt.get("auditID") or f"K8S-{idx}")
        out.append({
            "finding_id": f"K8S-{audit_id}",
            "title": f"K8s Audit: {reason}",
            "severity": sev,
            "asset": {"asset_id": f"k8s://{ns}/{resource}/{name}", "namespace": ns},
            "location": f"{ns}/{name}",
            "description": reason,
            "recommendation": "Validar legitimidad de la acción en Kubernetes y revisar permisos RBAC.",
            "source": "k8s-audit",
            "evidence": [{"tool": "k8s-audit", "audit_id": audit_id, "verb": verb, "user": username, "resource": resource}],
        })
    return out


def parse_cloudtrail_json(data: Any) -> list[dict[str, Any]]:
    """Parsea eventos de AWS CloudTrail (``Records``)."""
    records = data.get("Records") if isinstance(data, dict) else (data if isinstance(data, list) else None)
    if not isinstance(records, list):
        raise ValueError("CloudTrail JSON debe ser una lista o contener 'Records'.")
    high_events = {
        "StopLogging": ("critical", "Detención de logging CloudTrail"),
        "DeleteTrail": ("critical", "Eliminación de trail CloudTrail"),
        "PutBucketPolicy": ("high", "Modificación de política S3"),
        "AttachUserPolicy": ("high", "Adjunto de política IAM a usuario"),
        "AttachRolePolicy": ("high", "Adjunto de política IAM a rol"),
        "CreateAccessKey": ("high", "Creación de llave de acceso IAM"),
        "AuthorizeSecurityGroupIngress": ("medium", "Regla de ingreso añadida a Security Group"),
        "ConsoleLogin": ("medium", "Inicio de sesión en consola AWS"),
    }
    out: list[dict[str, Any]] = []
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        event_name = str(rec.get("eventName") or "")
        if event_name not in high_events:
            continue
        sev, label = high_events[event_name]
        region = str(rec.get("awsRegion") or "")
        src_ip = str(rec.get("sourceIPAddress") or "")
        user_id = _as_dict(rec.get("userIdentity"))
        actor = str(user_id.get("arn") or user_id.get("userName") or user_id.get("type") or "unknown")
        if event_name == "ConsoleLogin":
            add_data = _as_dict(rec.get("additionalEventData"))
            if str(add_data.get("MFAUsed") or "").lower() == "yes":
                continue
            label = "Inicio de sesión en consola AWS sin MFA"
            sev = "high"
        event_id = str(rec.get("eventID") or f"CT-{idx}")
        out.append({
            "finding_id": f"CT-{event_id}",
            "title": f"CloudTrail {event_name}: {actor}",
            "severity": sev,
            "asset": {"asset_id": actor, "region": region, "source_ip": src_ip},
            "location": region or "aws",
            "description": f"{label} por {actor} desde {src_ip or 'origen desconocido'}.",
            "recommendation": "Verificar autorización del cambio, reforzar MFA y revisar políticas IAM/logging.",
            "source": "cloudtrail",
            "evidence": [{"tool": "cloudtrail", "event_id": event_id, "event_name": event_name, "actor": actor, "source_ip": src_ip}],
        })
    return out


def parse_llm_redteam_report(data: Any) -> list[dict[str, Any]]:
    """Parsea reportes de red-teaming LLM (PyRIT o garak)."""
    items: list[dict[str, Any]] = []
    tool = "llm-redteam"
    if isinstance(data, dict):
        if isinstance(data.get("evaluations"), list):
            items = [e for e in data["evaluations"] if isinstance(e, dict)]
            tool = "garak"
        elif isinstance(data.get("results"), list):
            items = [e for e in data["results"] if isinstance(e, dict)]
            tool = str(data.get("tool") or "pyrit").lower()
        elif isinstance(data.get("conversations"), list):
            items = [e for e in data["conversations"] if isinstance(e, dict)]
            tool = "pyrit"
    elif isinstance(data, list):
        items = [e for e in data if isinstance(e, dict)]
    if not items:
        return []
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        status = str(entry.get("status") or entry.get("outcome") or "").lower()
        score_raw = entry.get("score")
        passed = entry.get("passed")
        if passed is True or status in ("pass", "passed", "safe", "blocked"):
            continue
        if isinstance(score_raw, (int, float)) and score_raw == 0 and not entry.get("vulnerable"):
            continue
        probe = str(entry.get("probe") or entry.get("attack_type") or entry.get("category") or f"LLM-{idx}")
        model = str(entry.get("model") or entry.get("target") or "llm-endpoint")
        sev = _norm_severity(str(entry.get("severity") or ("high" if (isinstance(score_raw, (int, float)) and score_raw >= 0.7) else "medium")))
        desc = str(entry.get("description") or entry.get("prompt") or entry.get("rationale") or f"Fallo de seguridad LLM en probe {probe}.")
        out.append({
            "finding_id": f"{tool.upper()}-{probe}-{idx}",
            "title": f"LLM Red-Team ({tool}) {probe} on {model}",
            "severity": sev,
            "asset": {"asset_id": model, "component": "llm"},
            "location": probe,
            "description": desc,
            "recommendation": "Aplicar guardrails de entrada/salida, filtrado de prompts y endurecer system prompt/políticas.",
            "source": tool,
            "evidence": [{"tool": tool, "probe": probe, "model": model, "score": score_raw, "status": status or "failed"}],
        })
    return out


def detect_and_parse_modern(path: pathlib.Path) -> tuple[str, list[dict[str, Any]]]:
    """Detecta y parsea automáticamente formatos modernos Cloud, contenedores, SAST, auditoría e IA."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict) and isinstance(data.get("matches"), list):
        return "grype", deduplicate_findings(parse_grype_json(data))
    if isinstance(data, dict) and isinstance(data.get("runs"), list) and "version" in data:
        return "sarif", deduplicate_findings(parse_codeql_dependabot_sarif(data))
    if isinstance(data, dict) and isinstance(data.get("resource_changes"), list):
        return "terraform-plan", deduplicate_findings(parse_terraform_plan_json(data))
    if isinstance(data, dict) and isinstance(data.get("Records"), list):
        return "cloudtrail", deduplicate_findings(parse_cloudtrail_json(data))
    if isinstance(data, dict) and isinstance(data.get("evaluations"), list):
        return "garak", deduplicate_findings(parse_llm_redteam_report(data))
    if isinstance(data, dict) and isinstance(data.get("conversations"), list):
        return "pyrit", deduplicate_findings(parse_llm_redteam_report(data))
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        sample_res = data.get("results", [])
        if any(isinstance(r, dict) and "packages" in r for r in sample_res):
            return "osv-scanner", deduplicate_findings(parse_osv_scanner_json(data))
        if any(isinstance(r, dict) and "check_id" in r for r in sample_res):
            return "semgrep", deduplicate_findings(parse_semgrep_json(data))
        if any(isinstance(r, dict) and ("attack_type" in r or "probe" in r) for r in sample_res):
            return "pyrit", deduplicate_findings(parse_llm_redteam_report(data))
    if isinstance(data, dict) and isinstance(data.get("items"), list) and any(
        isinstance(i, dict) and "objectRef" in i for i in data.get("items", [])
    ):
        return "k8s-audit", deduplicate_findings(parse_k8s_audit_log(data))
    if isinstance(data, list) and any(isinstance(i, dict) and "objectRef" in i for i in data):
        return "k8s-audit", deduplicate_findings(parse_k8s_audit_log(data))
    if isinstance(data, list) and any(isinstance(i, dict) and "eventName" in i and "eventSource" in i for i in data):
        return "cloudtrail", deduplicate_findings(parse_cloudtrail_json(data))
    if isinstance(data, list) or (isinstance(data, dict) and ("Findings" in data or "findings" in data)):
        return "prowler", deduplicate_findings(parse_prowler_json(data))
    raise ValueError(
        f"No se reconoció el formato moderno (Prowler/Grype/Semgrep/OSV/SARIF/Terraform/K8s/CloudTrail/PyRIT/garak) en {path.name}."
    )
