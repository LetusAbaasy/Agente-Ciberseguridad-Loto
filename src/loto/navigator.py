"""Generador de capas MITRE ATT&CK Navigator (JSON v4.5) cruzando hallazgos vs. reglas locales."""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any

_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _extract_techniques_from_finding(finding: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    for field in ("mitre_attack", "attack", "techniques", "attack_techniques"):
        val = finding.get(field)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    found.update(m.upper() for m in _TECH_RE.findall(item))
                elif isinstance(item, dict):
                    tid = str(item.get("id") or item.get("technique_id") or "")
                    found.update(m.upper() for m in _TECH_RE.findall(tid))
        elif isinstance(val, str):
            found.update(m.upper() for m in _TECH_RE.findall(val))
    tags = finding.get("tags")
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, str):
                found.update(m.upper() for m in _TECH_RE.findall(tag))
    return found


def scan_rules_for_techniques(rules_dir: pathlib.Path | None) -> dict[str, list[str]]:
    """Escanea archivos de reglas (.yml/.yaml/.yar/.yara/.rules) y mapea técnica -> archivos."""
    coverage: dict[str, list[str]] = {}
    if not rules_dir or not rules_dir.is_dir():
        return coverage
    allowed = {".yml", ".yaml", ".yar", ".yara", ".rules", ".rule"}
    for path in sorted(rules_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in allowed:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        matches = {m.upper() for m in _TECH_RE.findall(text)}
        for tech in matches:
            coverage.setdefault(tech, []).append(path.name)
    return coverage


def build_navigator_layer(
    doc: dict[str, Any],
    *,
    name: str = "Agente Loto - ATT&CK Coverage",
    domain: str = "enterprise-attack",
    rules_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Construye una capa JSON compatible con MITRE ATT&CK Navigator (v4.5)."""
    exposed: dict[str, list[str]] = {}
    for finding in doc.get("findings", []):
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("finding_id") or finding.get("title") or "finding")
        for tech in _extract_techniques_from_finding(finding):
            exposed.setdefault(tech, []).append(fid)

    covered = scan_rules_for_techniques(rules_dir)
    all_techs = sorted(set(exposed) | set(covered))

    techniques: list[dict[str, Any]] = []
    for tech in all_techs:
        exp_list = exposed.get(tech, [])
        cov_list = covered.get(tech, [])
        if exp_list and cov_list:
            color, score, status = "#f59e0b", 2, "exposed_and_covered"
        elif exp_list:
            color, score, status = "#ef4444", 3, "exposed_uncovered"
        else:
            color, score, status = "#3b82f6", 1, "covered_only"
        comment_parts: list[str] = [f"status={status}"]
        if exp_list:
            comment_parts.append(f"findings={', '.join(exp_list[:10])}")
        if cov_list:
            comment_parts.append(f"rules={', '.join(cov_list[:10])}")
        techniques.append({
            "techniqueID": tech,
            "color": color,
            "score": score,
            "comment": "; ".join(comment_parts),
            "enabled": True,
            "showSubtechniques": "." in tech,
        })

    return {
        "name": name,
        "versions": {"attack": "16", "navigator": "4.9.5", "layer": "4.5"},
        "domain": domain,
        "description": "Capa generada offline por Agente Ciberseguridad Loto (hallazgos vs. reglas locales).",
        "legendItems": [
            {"label": "Expuesta sin cobertura de regla", "color": "#ef4444"},
            {"label": "Expuesta con cobertura de regla", "color": "#f59e0b"},
            {"label": "Cubierta por reglas locales", "color": "#3b82f6"},
        ],
        "techniques": techniques,
        "metadata": [
            {"name": "exposed_count", "value": str(len(exposed))},
            {"name": "covered_count", "value": str(len(covered))},
            {"name": "exposed_uncovered_count", "value": str(len(set(exposed) - set(covered)))},
        ],
    }


def export_navigator_layer(
    doc: dict[str, Any],
    output: pathlib.Path,
    *,
    name: str = "Agente Loto - ATT&CK Coverage",
    domain: str = "enterprise-attack",
    rules_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Escribe la capa ATT&CK Navigator en disco y devuelve métricas resumen."""
    layer = build_navigator_layer(doc, name=name, domain=domain, rules_dir=rules_dir)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(layer, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "format": "attack-navigator-4.5",
        "output": output.as_posix(),
        "technique_count": len(layer["techniques"]),
        "metadata": layer["metadata"],
    }
