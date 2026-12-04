"""Conservative, offline comparison of two assessment 1.1 documents."""

import datetime
import hashlib
import html
import json
import pathlib
import re

from loto_assessment_schema import validate
from loto_offline_intelligence import read_file, safe_path


ROOT = pathlib.Path(__file__).absolute().parent.parent
CLASSIFICATIONS = ("Pública", "Interna", "Confidencial", "Restringida")


def _read_assessment(path):
    source = safe_path(path)
    raw = read_file(source)
    document = json.loads(raw.decode("utf-8-sig"))
    schema_path = ROOT / ".github" / "skills" / "defensive-validation" / "schemas" / "assessment.schema.json"
    with schema_path.open(encoding="utf-8-sig") as stream:
        errors = validate(document, json.load(stream))
    if errors:
        raise ValueError("Assessment incompatible con el esquema: " + ", ".join(errors[:20]))
    for collection, name in (("asset_context", "asset_id"), ("findings", "finding_id"), ("sources", "source_id")):
        values = [item[name] for item in document[collection]]
        if any(not value.strip() for value in values) or len({value.casefold() for value in values}) != len(values):
            raise ValueError(f"Identificadores vacíos o duplicados en {collection}.")
    asset_ids = {item["asset_id"].casefold() for item in document["asset_context"]}
    source_ids = {item["source_id"].casefold() for item in document["sources"]}
    for finding in document["findings"]:
        if any(ref.casefold() not in asset_ids for ref in finding["asset_refs"]):
            raise ValueError("Referencia de activo desconocida.")
        if any(ref.casefold() not in source_ids for ref in finding["source_refs"]):
            raise ValueError("Referencia de fuente desconocida.")
    created = datetime.datetime.fromisoformat(document["created_at"].replace("Z", "+00:00"))
    if created.tzinfo is None:
        raise ValueError("La fecha de assessment requiere zona horaria.")
    if read_file(source) != raw:
        raise ValueError("El assessment cambió durante la lectura.")
    return document, hashlib.sha256(raw).hexdigest().upper(), created


def _asset_key(asset):
    kind = asset["asset_type"]
    field = {"host": "hostname", "ip": "ip", "url": "url"}.get(kind)
    value = asset.get(field) if field else None
    if not value or not value.strip():
        return None
    if kind != "url":
        value = value.strip().lower()
    return kind, value


def _identity_hash(identity):
    (kind, value), method, alias = identity
    asset_hash = hashlib.sha256(f"{kind}\n{value}".encode("utf-8")).hexdigest().upper()
    return hashlib.sha256(f"{asset_hash}\n{method}\n{alias}".encode("utf-8")).hexdigest().upper()


def _index(document):
    by_id = {}
    assets = {}
    for asset in document["asset_context"]:
        key = _asset_key(asset)
        by_id[asset["asset_id"].casefold()] = key
        if key:
            assets.setdefault(key, []).append(asset["asset_id"])
    findings, pending = {}, []
    for finding in document["findings"]:
        refs = finding["asset_refs"]
        aliases = {}
        for alias in finding.get("aliases", []):
            if alias.strip():
                aliases.setdefault(alias.casefold(), alias)
        method = finding["reporting"]["traceability"]["detection_method"]
        key = by_id.get(refs[0].casefold()) if len(refs) == 1 else None
        if (not key or len(assets[key]) != 1 or len(aliases) != 1 or not method.strip()
                or re.match(r"^(local-|unknown|not[_ -]determined)", next(iter(aliases.values()), ""), re.I)):
            pending.append({"finding_id": finding["finding_id"], "reason": "identidad insuficiente o activo ambiguo"})
            continue
        identity = (key, method, next(iter(aliases.values())))
        findings.setdefault(identity, []).append(finding)
    scope_keys = set()
    scope_complete = True
    for ref in document["scope"]["assets"]:
        key = by_id.get(ref.casefold())
        if not key or len(assets[key]) != 1:
            scope_complete = False
        else:
            scope_keys.add(key)
    methods = {finding["reporting"]["traceability"]["detection_method"].casefold() for finding in document["findings"]}
    return assets, findings, pending, scope_keys, scope_complete, methods


def compare(previous_path, current_path):
    old, old_hash, old_date = _read_assessment(previous_path)
    new, new_hash, new_date = _read_assessment(current_path)
    if old_date > new_date:
        raise ValueError("El assessment anterior tiene una fecha posterior al actual.")
    old_assets, old_findings, old_pending, old_scope, old_complete, old_methods = _index(old)
    new_assets, new_findings, new_pending, new_scope, new_complete, new_methods = _index(new)
    persistent, new_items, missing, ambiguous = [], [], [], []
    for key in sorted(old_findings.keys() | new_findings.keys(), key=_identity_hash):
        before, after = old_findings.get(key, []), new_findings.get(key, [])
        if len(before) > 1 or len(after) > 1:
            ambiguous.append({"previous_ids": [f["finding_id"] for f in before],
                              "current_ids": [f["finding_id"] for f in after], "reason": "clave duplicada"})
        elif before and after:
            a, b = before[0], after[0]
            persistent.append({"previous_id": a["finding_id"], "current_id": b["finding_id"],
                               "previous_severity": a["severity"], "current_severity": b["severity"],
                               "previous_status": a["status"], "current_status": b["status"],
                               "current_tracking_status": b["reporting"]["governance"]["tracking_status"]})
        elif before:
            missing.append({"previous_id": before[0]["finding_id"]})
        else:
            new_items.append({"current_id": after[0]["finding_id"]})
    return {
        "version": "1.0",
        "classification": max((old["classification"], new["classification"]), key=CLASSIFICATIONS.index),
        "previous": {"assessment_id": old["assessment_id"], "created_at": old["created_at"], "sha256": old_hash},
        "current": {"assessment_id": new["assessment_id"], "created_at": new["created_at"], "sha256": new_hash},
        "scope_environment_changed": old["scope"]["environment"] != new["scope"]["environment"],
        "scope_identifiers_complete": old_complete and new_complete,
        "scope_identifiers_changed": old_scope != new_scope,
        "detection_methods_changed": old_methods != new_methods,
        "persistent_candidates": persistent, "new_observations": new_items, "not_observed": missing,
        "ambiguous": ambiguous, "previous_pending": old_pending, "current_pending": new_pending,
        "declared_closures": [{"current_id": finding["finding_id"]} for finding in new["findings"]
                              if finding["reporting"]["governance"]["tracking_status"] == "closed"],
        "possible_new_assets": [{"current_asset_id": values[0]} for key, values in new_assets.items()
                                if key not in old_assets and len(values) == 1],
        "limitations": [
            "Las coincidencias son candidatas y no prueban identidad ni persistencia real.",
            "Una observación nueva no demuestra una vulnerabilidad nueva.",
            "No observado no significa cerrado; un cierre declarado requiere revisar evidencia y cobertura.",
            "La validación comprende el esquema y referencias básicas, no toda la semántica de Test-Assessment.ps1.",
        ],
    }


def write_dashboard(result, output, previous_path, current_path):
    target = safe_path(output, must_exist=False)
    inputs = [safe_path(previous_path), safe_path(current_path)]
    if not target.parent.is_dir():
        raise ValueError("La carpeta de salida no existe.")
    if target in inputs:
        raise ValueError("La salida no puede sobrescribir un assessment de entrada.")
    esc = lambda value: html.escape(str(value), quote=True)
    sections = (
        ("Coincidencias candidatas persistentes", "persistent_candidates"),
        ("Nuevas observaciones", "new_observations"),
        ("No observados — cierre no demostrado", "not_observed"),
        ("Cierres declarados — revisión pendiente", "declared_closures"),
        ("Ambiguos", "ambiguous"),
        ("Identidad pendiente anterior", "previous_pending"),
        ("Identidad pendiente actual", "current_pending"),
        ("Posibles activos nuevos", "possible_new_assets"),
    )
    parts = ['<!doctype html><html lang="es"><meta charset="utf-8"><title>Comparación histórica</title>',
             '<style>body{font:16px system-ui;margin:2rem;max-width:70rem}section{border:1px solid #ccc;padding:1rem;margin:1rem 0}li{margin:.4rem 0}code{overflow-wrap:anywhere}progress{width:100%;height:1.2rem}</style>',
             '<h1>Comparación histórica</h1>',
             f'<p>Clasificación: <strong>{esc(result["classification"])}</strong></p>']
    for name in ("previous", "current"):
        item = result[name]
        parts.append(f'<p>{esc(name)}: {esc(item["assessment_id"])} · {esc(item["created_at"])} · SHA-256 <code>{esc(item["sha256"])}</code></p>')
    maximum = max([len(result[key]) for _, key in sections] + [1])
    for title, key in sections:
        items = result[key]
        parts.append(f'<section><h2>{esc(title)}: {len(items)}</h2><progress value="{len(items)}" max="{maximum}" aria-label="{esc(title)}"></progress><ul>')
        parts.extend(f'<li><code>{esc(json.dumps(item, ensure_ascii=False))}</code></li>' for item in items)
        parts.append('</ul></section>')
    parts.append('<h2>Contexto y limitaciones</h2><ul>')
    for key in ("scope_environment_changed", "scope_identifiers_complete", "scope_identifiers_changed", "detection_methods_changed"):
        parts.append(f'<li>{esc(key)}: {esc(result[key])}</li>')
    parts.extend(f'<li>{esc(item)}</li>' for item in result["limitations"])
    parts.append('</ul></html>')
    with target.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(parts) + "\n")
