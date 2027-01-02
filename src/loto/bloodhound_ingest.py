"""Ingesta directa offline de paquetes BloodHound CE / SharpHound (.zip o carpeta)."""
from __future__ import annotations

import json
import pathlib
import zipfile
from typing import Any

MAX_ZIP_FILES = 256
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_ZIP_COMPRESSION_RATIO = 100.0

KNOWN_BH_TYPES = ("users", "groups", "computers", "domains", "gpos", "ous", "containers")


def _safe_decode_json(raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8-sig", errors="replace")
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("El archivo BloodHound/SharpHound debe contener un objeto JSON.")
    return parsed


def _is_safe_zip_member(name: str) -> bool:
    if not name or name.startswith(("/", "\\")):
        return False
    parts = pathlib.PurePosixPath(name.replace("\\", "/")).parts
    if any(p in ("..", "") for p in parts):
        return False
    if ":" in parts[0]:
        return False
    return True


def _infer_bh_kind(filename: str, payload: dict[str, Any]) -> str:
    meta = payload.get("meta")
    if isinstance(meta, dict):
        raw_type = str(meta.get("type") or "").strip().lower()
        if raw_type in KNOWN_BH_TYPES:
            return raw_type
    lower = filename.lower()
    for kind in KNOWN_BH_TYPES:
        if kind in lower:
            return kind
    return "generic"


def _load_from_zip(zip_path: pathlib.Path) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    total_uncompressed = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_FILES:
            raise ValueError(f"ZIP excede el máximo de archivos permitidos ({MAX_ZIP_FILES}).")
        for info in infos:
            if info.is_dir():
                continue
            if not _is_safe_zip_member(info.filename):
                raise ValueError(f"Ruta no segura dentro del ZIP: {info.filename!r}")
            if not info.filename.lower().endswith(".json"):
                continue
            if info.file_size < 0 or info.compress_size < 0:
                raise ValueError(f"Metadatos de tamaño inválidos en ZIP: {info.filename!r}")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise ValueError("ZIP excede el límite descomprimido seguro (posible ZIP bomb).")
            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_COMPRESSION_RATIO:
                raise ValueError(f"Ratio de compresión excesivo en ZIP (posible ZIP bomb): {info.filename!r}")
            with zf.open(info, "r") as fh:
                raw = fh.read(MAX_ZIP_UNCOMPRESSED_BYTES + 1)
                if len(raw) > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise ValueError("Archivo interno excede el límite descomprimido seguro.")
            payload = _safe_decode_json(raw)
            if isinstance(payload.get("data"), list):
                entries.append((pathlib.PurePosixPath(info.filename.replace("\\", "/")).name, payload))
    return entries


def _load_from_dir(folder: pathlib.Path) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    for item in sorted(folder.rglob("*.json")):
        if not item.is_file():
            continue
        if item.stat().st_size > MAX_ZIP_UNCOMPRESSED_BYTES:
            raise ValueError(f"Archivo JSON demasiado grande: {item.name}")
        payload = _safe_decode_json(item.read_bytes())
        if isinstance(payload.get("data"), list):
            entries.append((item.name, payload))
    return entries


def load_bloodhound_bundle(path: pathlib.Path) -> dict[str, Any]:
    """Carga un `.zip` o carpeta de BloodHound CE / SharpHound y consolida en estructura `doc['bloodhound']`."""
    if not path.exists():
        raise FileNotFoundError(f"No existe el paquete BloodHound: {path}")
    if path.is_file() and path.suffix.lower() == ".zip":
        loaded = _load_from_zip(path)
    elif path.is_dir():
        loaded = _load_from_dir(path)
    elif path.is_file() and path.suffix.lower() == ".json":
        payload = _safe_decode_json(path.read_bytes())
        loaded = [(path.name, payload)] if isinstance(payload.get("data"), list) else []
    else:
        raise ValueError(f"Entrada BloodHound no soportada: {path}")

    merged_data: list[dict[str, Any]] = []
    counts_by_type: dict[str, int] = {}
    sources: list[str] = []
    version = 6
    for filename, payload in loaded:
        kind = _infer_bh_kind(filename, payload)
        meta = payload.get("meta")
        if isinstance(meta, dict) and isinstance(meta.get("version"), int):
            version = max(version, int(meta["version"]))
        items = payload.get("data", [])
        if not isinstance(items, list):
            continue
        sources.append(filename)
        counts_by_type[kind] = counts_by_type.get(kind, 0) + len(items)
        for obj in items:
            if isinstance(obj, dict):
                normalized = dict(obj)
                normalized.setdefault("_bh_type", kind)
                merged_data.append(normalized)

    return {
        "meta": {
            "type": "bundle",
            "version": version,
            "sources": sorted(set(sources)),
            "counts_by_type": counts_by_type,
        },
        "data": merged_data,
    }


def ingest_bloodhound_into_assessment(path: pathlib.Path, doc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Incorpora un paquete BloodHound CE/SharpHound directamente en `doc['bloodhound']`."""
    bundle = load_bloodhound_bundle(path)
    base: dict[str, Any] = dict(doc) if isinstance(doc, dict) else {
        "schema_version": "1.1",
        "assessment_id": f"LOTO-BH-{path.stem.upper()[:24]}",
        "title": f"BloodHound Bundle ({path.name})",
        "findings": [],
    }
    existing = base.get("bloodhound")
    if isinstance(existing, dict) and isinstance(existing.get("data"), list):
        combined_data = list(existing["data"]) + list(bundle["data"])
        bundle["data"] = combined_data
    base["bloodhound"] = bundle

    findings = list(base.get("findings") or [])
    for kind, count in sorted(bundle["meta"]["counts_by_type"].items()):
        findings.append(
            {
                "finding_id": f"BH-BUNDLE-{kind.upper()}",
                "title": f"BloodHound {kind} objects ingested ({count})",
                "severity": "info",
                "asset": {"asset_id": f"ad-bundle:{kind}", "name": f"AD {kind}"},
                "description": f"Se ingirieron {count} objetos '{kind}' desde {path.name}.",
                "evidence": [{"source": path.name, "type": kind, "count": count}],
                "source": "bloodhound-bundle",
            }
        )
    base["findings"] = findings
    return base
