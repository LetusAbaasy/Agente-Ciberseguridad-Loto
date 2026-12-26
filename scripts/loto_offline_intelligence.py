"""Consult local CISA KEV and EPSS snapshots without network access."""

import argparse
import contextlib
import csv
import datetime
import gzip
import hashlib
import io
import json
import math
import os
import pathlib
import re
import sqlite3
import sys
import tempfile


MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_ROWS = 2_000_000
CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")


def _is_junction(path):
    if hasattr(path, "is_junction") and path.is_junction():
        return True
    if sys.platform != "win32":
        return False
    try:
        attributes = path.lstat().st_file_attributes
    except (FileNotFoundError, AttributeError, OSError):
        return False
    return bool(attributes & 0x400)


def safe_path(value, must_exist=True):
    path = pathlib.Path(os.path.abspath(value))
    if path.is_symlink() or _is_junction(path):
        raise ValueError("No se permiten enlaces ni puntos de unión en las rutas.")
    if must_exist and not path.is_file():
        raise ValueError("El archivo local indicado no existe.")
    return path


def read_file(path):
    with path.open("rb") as stream:
        content = stream.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        raise ValueError("La entrada excede 128 MiB.")
    return content


def source_metadata(content):
    return {"sha256": hashlib.sha256(content).hexdigest(), "size_bytes": len(content)}


def parse_date(value):
    return datetime.date.fromisoformat(value)


def load_assessment(content):
    document = json.loads(content)
    if not isinstance(document, dict) or document.get("schema_version") != "1.1":
        raise ValueError("Se requiere un assessment JSON 1.1.")
    if document.get("classification") not in ("Pública", "Interna", "Confidencial", "Restringida"):
        raise ValueError("Clasificación de assessment inválida.")
    findings = document.get("findings")
    if not isinstance(findings, list):
        raise ValueError("El assessment requiere findings[].")
    ids = set()
    result = []
    for finding in findings:
        if not isinstance(finding, dict) or not isinstance(finding.get("vulnerability_metadata"), dict):
            raise ValueError("Hallazgo o metadatos de vulnerabilidad inválidos.")
        identifier = finding.get("finding_id")
        if not isinstance(identifier, str) or not identifier or identifier in ids:
            raise ValueError("Los hallazgos requieren identificadores únicos.")
        ids.add(identifier)
        cve_metadata = finding["vulnerability_metadata"].get("cve")
        if not isinstance(cve_metadata, dict):
            raise ValueError("Los metadatos CVE no están disponibles.")
        cve = cve_metadata.get("ids", [])
        if not isinstance(cve, list) or any(not isinstance(item, str) or not CVE_PATTERN.fullmatch(item) for item in cve):
            raise ValueError("Identificador CVE inválido en assessment.")
        result.append({"finding_id": identifier, "cves": cve})
    return document, result


def load_kev(content, wanted):
    catalog = json.loads(content)
    if not isinstance(catalog, dict) or not isinstance(catalog.get("vulnerabilities"), list):
        raise ValueError("Catálogo KEV inválido.")
    rows = catalog["vulnerabilities"]
    if len(rows) > MAX_ROWS or type(catalog.get("count")) is not int or catalog["count"] != len(rows) or not catalog.get("catalogVersion"):
        raise ValueError("El conteo o versión del catálogo KEV no es válido.")
    released = datetime.datetime.fromisoformat(catalog["dateReleased"].replace("Z", "+00:00"))
    if released.tzinfo is None:
        raise ValueError("KEV requiere fecha de publicación con zona horaria.")
    seen = set()
    matches = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Entrada KEV inválida.")
        identifier = row.get("cveID")
        if not isinstance(identifier, str) or not CVE_PATTERN.fullmatch(identifier) or identifier in seen:
            raise ValueError("CVE duplicado o inválido en KEV.")
        seen.add(identifier)
        added = parse_date(row["dateAdded"])
        due = parse_date(row["dueDate"])
        if added > released.date() or due < added:
            raise ValueError("Fechas incoherentes en KEV.")
        if identifier in wanted:
            matches[identifier] = {"date_added": added.isoformat(), "due_date": due.isoformat()}
    return released.date(), str(catalog["catalogVersion"]), matches


def load_epss(content, wanted):
    if content[:2] == b"\x1f\x8b":
        stream = gzip.GzipFile(fileobj=io.BytesIO(content))
    else:
        stream = io.BytesIO(content)
    with stream:
        first = stream.readline(4097)
        if len(first) > 4096 or not first.startswith(b"#"):
            raise ValueError("EPSS requiere cabecera con fecha de publicación.")
        header = first.decode("utf-8-sig").strip()
        match = re.search(r"score_date\s*:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", header)
        if not match:
            raise ValueError("La cabecera EPSS no contiene score_date.")
        date = parse_date(match.group(1))
        column_line = stream.readline(4097)
        if len(column_line) > 4096 or column_line.decode("utf-8-sig").strip().split(",") != ["cve", "epss", "percentile"]:
            raise ValueError("Columnas EPSS no reconocidas.")
        total_bytes = len(first) + len(column_line)
        seen = set()
        matches = {}
        count = 0
        while True:
            raw = stream.readline(4097)
            if not raw:
                break
            count += 1
            total_bytes += len(raw)
            if count > MAX_ROWS or len(raw) > 4096 or total_bytes > 256 * 1024 * 1024:
                raise ValueError("EPSS excede los límites de procesamiento.")
            values = next(csv.reader([raw.decode("utf-8").strip()]), None)
            if values is None or len(values) != 3 or not CVE_PATTERN.fullmatch(values[0]) or values[0] in seen:
                raise ValueError("Fila EPSS inválida o duplicada.")
            seen.add(values[0])
            score, percentile = float(values[1]), float(values[2])
            if not (math.isfinite(score) and math.isfinite(percentile) and 0 <= score <= 1 and 0 <= percentile <= 1):
                raise ValueError("Puntuación EPSS fuera de rango.")
            if values[0] in wanted:
                matches[values[0]] = {"score": score, "percentile": percentile}
        if not seen:
            raise ValueError("El catálogo EPSS está vacío.")
    return date, header, matches


def load_nvd(content, wanted):
    if content.startswith(b"SQLite format 3\x00"):
        return load_nvd_database(content, wanted)
    page = json.loads(content)
    if not isinstance(page, dict) or page.get("format") != "NVD_CVE" or page.get("version") != "2.0":
        raise ValueError("Se requiere una página NVD CVE API 2.0.")
    rows = page.get("vulnerabilities")
    start, total, page_size = page.get("startIndex"), page.get("totalResults"), page.get("resultsPerPage")
    if not isinstance(rows, list) or any(type(value) is not int or value < 0 for value in (start, total, page_size)):
        raise ValueError("Paginación NVD inválida.")
    if len(rows) > page_size or start + len(rows) > total or len(rows) > MAX_ROWS:
        raise ValueError("Cantidad de registros NVD inconsistente.")
    as_of = datetime.datetime.fromisoformat(page["timestamp"].replace("Z", "+00:00")).date()
    seen = set()
    matches = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("cve"), dict):
            raise ValueError("Registro NVD inválido.")
        cve = row["cve"]
        identifier = cve.get("id")
        if not isinstance(identifier, str) or not CVE_PATTERN.fullmatch(identifier) or identifier in seen:
            raise ValueError("Identificador NVD inválido o duplicado.")
        seen.add(identifier)
        if identifier in wanted:
            matches[identifier] = {
                "published": cve.get("published"), "last_modified": cve.get("lastModified"),
                "vulnerability_status": cve.get("vulnStatus"),
            }
    return as_of, start == 0 and len(rows) == total, matches


def load_nvd_database(content, wanted):
    temporary = tempfile.NamedTemporaryFile(prefix="loto-nvd-", suffix=".sqlite", delete=False)
    temporary_path = pathlib.Path(temporary.name)
    try:
        temporary.write(content)
        temporary.close()
        with contextlib.closing(sqlite3.connect(str(temporary_path))) as database:
            database.execute("PRAGMA trusted_schema=OFF")
            database.execute("PRAGMA query_only=ON")
            if database.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("La base NVD no superó la comprobación de integridad.")
            types = dict(database.execute("SELECT name, type FROM sqlite_schema WHERE name IN ('metadata','cves')"))
            if types != {"metadata": "table", "cves": "table"}:
                raise ValueError("La base NVD no contiene las tablas esperadas.")
            metadata = dict(database.execute("SELECT name, value FROM metadata"))
            total = int(metadata["total"])
            if total < 0 or total > MAX_ROWS or database.execute("SELECT COUNT(*) FROM cves").fetchone()[0] != total:
                raise ValueError("El conteo de la base NVD no coincide.")
            matches = {}
            identifiers = sorted(wanted)
            for offset in range(0, len(identifiers), 400):
                batch = identifiers[offset:offset + 400]
                placeholders = ",".join("?" for _ in batch)
                for identifier, published, modified, status in database.execute(
                        "SELECT id, published, modified, status FROM cves WHERE id IN (" + placeholders + ")", batch):
                    matches[identifier] = {"published": published, "last_modified": modified, "vulnerability_status": status}
            return parse_date(metadata["as_of"]), True, matches
    finally:
        temporary_path.unlink(missing_ok=True)


def build_result(assessment, kev_content=None, epss_content=None, max_age_days=7, nvd_content=None):
    document, findings = load_assessment(assessment)
    wanted = {cve for finding in findings for cve in finding["cves"]}
    today = datetime.datetime.now(datetime.timezone.utc).date()
    sources = {}
    matches = {}
    if kev_content is not None:
        date, version, values = load_kev(kev_content, wanted)
        sources["kev"] = dict(source_metadata(kev_content), as_of=date.isoformat(), version=version)
        matches["kev"] = values
    if epss_content is not None:
        date, header, values = load_epss(epss_content, wanted)
        sources["epss"] = dict(source_metadata(epss_content), as_of=date.isoformat(), header=header)
        matches["epss"] = values
    if nvd_content is not None:
        date, complete, values = load_nvd(nvd_content, wanted)
        sources["nvd"] = dict(source_metadata(nvd_content), as_of=date.isoformat(), complete=complete)
        matches["nvd"] = values
    for source in sources.values():
        age = (today - parse_date(source["as_of"])).days
        source["age_days"] = age
        source["fresh"] = 0 <= age <= max_age_days
    results = []
    for finding in findings:
        entries = []
        for cve in finding["cves"]:
            kev = {"status": "not_checked"}
            epss = {"status": "not_determined"}
            nvd = {"status": "not_determined"}
            if sources.get("kev", {}).get("fresh") and cve in matches["kev"]:
                kev = dict(matches["kev"][cve], status="present_in_local_snapshot")
            if sources.get("epss", {}).get("fresh") and cve in matches["epss"]:
                epss = dict(matches["epss"][cve], status="present_in_local_snapshot")
            if sources.get("nvd", {}).get("fresh") and cve in matches["nvd"]:
                nvd = dict(matches["nvd"][cve], status="present_in_local_snapshot")
            entries.append({"cve": cve, "kev": kev, "epss": epss, "nvd": nvd})
        results.append({"finding_id": finding["finding_id"], "entries": entries})
    return {
        "version": "1.0", "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "classification": document["classification"], "assessment_id": document.get("assessment_id"),
        "assessment_sha256": source_metadata(assessment)["sha256"], "sources": sources, "findings": results,
        "limitations": [
            "Archivos locales aportados por el operador: su hash detecta cambios, pero no autentica al proveedor.",
            "Las entradas presentes solo indican coincidencia en la copia; la ausencia o caducidad permanece sin determinar.",
            "EPSS no es probabilidad de compromiso del activo; KEV no demuestra afectación de ese activo.",
            "Este complemento no modifica el assessment ni verifica su esquema completo o procedencia.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessment", required=True)
    parser.add_argument("--kev")
    parser.add_argument("--epss")
    parser.add_argument("--nvd")
    parser.add_argument("--output", required=True)
    parser.add_argument("--max-age-days", type=int, default=7)
    args = parser.parse_args(argv)
    if not args.kev and not args.epss and not args.nvd:
        parser.error("Se requiere al menos una copia local de KEV, EPSS o NVD.")
    if not 0 <= args.max_age_days <= 365:
        parser.error("max-age-days debe estar entre 0 y 365.")
    paths = [safe_path(value) for value in (args.assessment, args.kev, args.epss, args.nvd) if value]
    output = safe_path(args.output, must_exist=False)
    if not output.parent.is_dir() or output.exists() or any(output.is_relative_to(path.parent) for path in paths):
        raise ValueError("La salida debe ser nueva, con carpeta existente y separada de las entradas.")
    contents = [read_file(path) for path in paths]
    content_by_path = dict(zip(paths, contents))
    kev = content_by_path[safe_path(args.kev)] if args.kev else None
    epss = content_by_path[safe_path(args.epss)] if args.epss else None
    nvd = content_by_path[safe_path(args.nvd)] if args.nvd else None
    result = build_result(contents[0], kev, epss, args.max_age_days, nvd)
    payload = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(output, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        output.unlink()
        raise
    print(json.dumps({"status": "generated", "output": str(output), "sha256": hashlib.sha256(payload).hexdigest()}, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
