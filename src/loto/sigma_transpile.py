"""Transpilación offline de reglas Sigma (KQL, SPL, YARA-L, EQL) y evaluación de precisión."""
from __future__ import annotations

import re
from typing import Any

from .rules import _eval_boolean_expr, _eval_sigma_selection, parse_sigma_yaml

TRANSPILE_TARGETS: tuple[str, ...] = ("kql", "spl", "yara-l", "eql")


def _escape_sq(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _parse_field_key(raw_key: str) -> tuple[str, str | None]:
    if "|" in raw_key:
        field, mod = raw_key.split("|", 1)
        return field.strip(), mod.strip().lower()
    return raw_key.strip(), None


def _render_predicate(field: str, mod: str | None, value: Any, target: str) -> str:
    if isinstance(value, list):
        parts = [_render_predicate(field, mod, item, target) for item in value]
        sep = " OR " if target in ("spl", "yara-l") else " or "
        return "(" + sep.join(parts) + ")" if len(parts) > 1 else parts[0]

    sval = _escape_sq(str(value))
    if target == "kql":
        if mod == "contains":
            return f'{field} contains "{sval}"'
        if mod == "startswith":
            return f'{field} startswith "{sval}"'
        if mod == "endswith":
            return f'{field} endswith "{sval}"'
        if mod == "re":
            return f'{field} matches regex "{sval}"'
        return f'{field} == "{sval}"'

    if target == "spl":
        if mod == "contains":
            return f'{field}="*{sval}*"'
        if mod == "startswith":
            return f'{field}="{sval}*"'
        if mod == "endswith":
            return f'{field}="*{sval}"'
        if mod == "re":
            return f'match({field}, "{sval}")'
        return f'{field}="{sval}"'

    if target == "eql":
        if mod == "contains":
            return f'{field} : "*{sval}*"'
        if mod == "startswith":
            return f'{field} : "{sval}*"'
        if mod == "endswith":
            return f'{field} : "*{sval}"'
        if mod == "re":
            return f'{field} regex "{sval}"'
        return f'{field} == "{sval}"'

    # yara-l
    if mod == "contains":
        return f'$e.{field} = /.*{sval}.*/ nocase'
    if mod == "startswith":
        return f'$e.{field} = /^{sval}/ nocase'
    if mod == "endswith":
        return f'$e.{field} = /{sval}$/ nocase'
    if mod == "re":
        return f'$e.{field} = /{sval}/'
    return f'$e.{field} = "{sval}"'


def _render_selection(selection: Any, target: str) -> str:
    if isinstance(selection, list):
        parts = [_render_selection(item, target) for item in selection]
        sep = " OR " if target in ("spl", "yara-l") else " or "
        return "(" + sep.join(parts) + ")" if len(parts) > 1 else parts[0]
    if not isinstance(selection, dict):
        return "true"
    preds: list[str] = []
    for raw_key, val in selection.items():
        field, mod = _parse_field_key(str(raw_key))
        preds.append(_render_predicate(field, mod, val, target))
    if not preds:
        return "true"
    sep = " AND " if target in ("spl", "yara-l") else " and "
    return "(" + sep.join(preds) + ")" if len(preds) > 1 else preds[0]


def transpile_sigma(text: str, target: str = "kql") -> dict[str, Any]:
    """Transpila una regla Sigma YAML a KQL, SPL, YARA-L o EQL sin dependencias externas."""
    fmt = target.strip().lower()
    if fmt not in TRANSPILE_TARGETS:
        raise ValueError(f"Destino de transpilación no soportado: {target}. Opciones: {', '.join(TRANSPILE_TARGETS)}")
    rule = parse_sigma_yaml(text)
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("La regla Sigma carece de un bloque 'detection' válido.")
    condition = str(detection.get("condition") or "").strip()
    if not condition:
        raise ValueError("La regla Sigma carece de 'detection.condition'.")

    rendered_selections: dict[str, str] = {}
    for key, val in detection.items():
        if key in ("condition", "timeframe"):
            continue
        rendered_selections[str(key)] = _render_selection(val, fmt)

    expr = condition
    for sel_name in sorted(rendered_selections.keys(), key=len, reverse=True):
        expr = re.sub(rf"\b{re.escape(sel_name)}\b", rendered_selections[sel_name], expr)

    title = str(rule.get("title") or "loto_sigma_rule")
    safe_rule_name = re.sub(r"[^a-zA-Z0-9_]", "_", title).strip("_") or "loto_sigma_rule"

    if fmt == "kql":
        logsource_raw = rule.get("logsource")
        logsource: dict[str, Any] = logsource_raw if isinstance(logsource_raw, dict) else {}
        table = "SecurityEvent"
        cat = str(logsource.get("category") or "").lower()
        if "process" in cat:
            table = "DeviceProcessEvents"
        elif "network" in cat:
            table = "DeviceNetworkEvents"
        query = f"{table}\n| where {expr}"
    elif fmt == "spl":
        query = f"search {expr}"
    elif fmt == "eql":
        query = f"any where {expr}"
    else:
        events_clause = expr.replace(" and ", "\n    and ").replace(" or ", "\n    or ")
        query = (
            f"rule {safe_rule_name} {{\n"
            f"  meta:\n"
            f'    description = "{_escape_sq(title)}"\n'
            f"  events:\n"
            f"    {events_clause}\n"
            f"  condition:\n"
            f"    $e\n"
            f"}}"
        )

    return {
        "status": "transpiled",
        "target": fmt,
        "title": title,
        "selections_count": len(rendered_selections),
        "query": query,
    }


def evaluate_sigma_logs(
    sigma_text: str,
    *,
    malicious_logs: list[dict[str, Any]],
    benign_logs: list[dict[str, Any]],
) -> dict[str, Any]:
    """Ejecuta una regla Sigma contra logs sintéticos y reporta precisión y falsos positivos."""
    rule = parse_sigma_yaml(sigma_text)
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("La regla Sigma carece de un bloque 'detection' válido.")
    condition = str(detection.get("condition") or "").strip()
    if not condition:
        raise ValueError("La regla Sigma carece de 'detection.condition'.")

    def _matches(event: dict[str, Any]) -> bool:
        values: dict[str, bool] = {}
        for key, sel in detection.items():
            if key in ("condition", "timeframe"):
                continue
            values[str(key)] = _eval_sigma_selection(sel, event)
        return _eval_boolean_expr(condition, values)

    tp = sum(1 for evt in malicious_logs if _matches(evt))
    fn = len(malicious_logs) - tp
    fp = sum(1 for evt in benign_logs if _matches(evt))
    tn = len(benign_logs) - fp

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0

    return {
        "title": str(rule.get("title") or "loto_sigma_rule"),
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "true_negatives": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
    }
