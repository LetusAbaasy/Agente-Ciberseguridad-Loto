"""Download explicitly approved public catalog snapshots into a local directory."""

import argparse
import datetime
import hashlib
import importlib.util
import ipaddress
import json
import os
import pathlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).absolute().parent
SPEC = importlib.util.spec_from_file_location("offline_intelligence", HERE / "loto_offline_intelligence.py")
OFFLINE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OFFLINE)
ENDPOINTS = {
    "kev": ("www.cisa.gov", "/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    "epss": ("epss.empiricalsecurity.com", "/epss_scores-current.csv.gz"),
    "nvd": ("services.nvd.nist.gov", "/rest/json/cves/2.0"),
}
PAGE_SIZE = 2000
MAX_DOWNLOAD = 128 * 1024 * 1024


def sources():
    data = json.loads((HERE / "loto-feed-sources.json").read_text(encoding="utf-8-sig"))
    if set(data) != set(ENDPOINTS):
        raise ValueError("Configuración de fuentes inválida.")
    for name, value in data.items():
        uri = urllib.parse.urlsplit(value)
        if (uri.scheme != "https" or uri.hostname != ENDPOINTS[name][0] or uri.path != ENDPOINTS[name][1]
                or uri.port not in (None, 443) or uri.query or uri.fragment or uri.username or uri.password):
            raise ValueError("La fuente configurada no coincide con el origen oficial permitido.")
    return data


def public_url(url):
    uri = urllib.parse.urlsplit(url)
    if (uri.scheme != "https" or not uri.hostname or uri.port not in (None, 443)
            or uri.username or uri.password or uri.fragment):
        raise ValueError("El destino debe ser HTTPS público sin credenciales ni fragmento.")
    addresses = socket.getaddrinfo(uri.hostname, 443, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("El destino no tiene direcciones DNS.")
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise ValueError("El destino resolvió a una dirección no pública.")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download(url, approved_redirects):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    current = url
    for _ in range(3):
        public_url(current)
        request = urllib.request.Request(current, headers={"Accept-Encoding": "identity", "User-Agent": "Loto-Feed-Update/1.0"})
        try:
            response = opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            if error.code not in (301, 302, 303, 307, 308):
                error.close()
                raise ValueError(f"La fuente respondió HTTP {error.code}.") from error
            location = error.headers.get("Location")
            error.close()
            if not location:
                raise ValueError("La redirección no indica destino.")
            destination = urllib.parse.urljoin(current, location)
            parts = urllib.parse.urlsplit(destination)
            if parts.query or destination not in approved_redirects:
                raise ValueError("Redirección no aprobada; consulte el destino antes de reintentar: " + destination.split("?")[0])
            current = destination
            continue
        with response:
            if response.status != 200:
                raise ValueError(f"La fuente respondió HTTP {response.status}.")
            declared = response.headers.get("Content-Length")
            if declared and int(declared) > MAX_DOWNLOAD:
                raise ValueError("El archivo excede el límite de descarga.")
            start = time.monotonic()
            data = bytearray()
            while True:
                block = response.read(65536)
                if not block:
                    break
                data.extend(block)
                if len(data) > MAX_DOWNLOAD or time.monotonic() - start > 120:
                    raise ValueError("La descarga excede el límite de tamaño o tiempo.")
            return bytes(data), current
    raise ValueError("Demasiadas redirecciones.")


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def nvd_database(path, url, redirects, fetch, pause):
    database = sqlite3.connect(str(path))
    pages = []
    try:
        database.execute("CREATE TABLE cves (id TEXT PRIMARY KEY, published TEXT, modified TEXT, status TEXT)")
        database.execute("CREATE TABLE metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        total = None
        index = 0
        while True:
            query = urllib.parse.urlencode({"startIndex": index, "resultsPerPage": PAGE_SIZE})
            raw, final_url = fetch(url + "?" + query, redirects)
            page = json.loads(raw)
            as_of, _, _ = OFFLINE.load_nvd(raw, set())
            expected_total = page["totalResults"]
            if total is None:
                total = expected_total
                if total <= 0 or total > OFFLINE.MAX_ROWS:
                    raise ValueError("El total NVD está vacío o supera el límite admitido.")
            if total != expected_total or page["startIndex"] != index:
                raise ValueError("La paginación NVD cambió durante la descarga.")
            rows = page["vulnerabilities"]
            if len(rows) != min(PAGE_SIZE, total - index):
                raise ValueError("La página NVD está incompleta.")
            for entry in rows:
                cve = entry["cve"]
                database.execute("INSERT INTO cves VALUES (?, ?, ?, ?)", (
                    cve["id"], cve.get("published"), cve.get("lastModified"), cve.get("vulnStatus")))
            pages.append({"start": index, "count": len(rows), "sha256": hashlib.sha256(raw).hexdigest(),
                          "as_of": as_of.isoformat(), "destination": final_url.split("?")[0]})
            index += len(rows)
            if index >= total:
                break
            pause(7)
        database.execute("INSERT INTO metadata VALUES ('as_of', ?)", (min(page["as_of"] for page in pages),))
        database.execute("INSERT INTO metadata VALUES ('total', ?)", (str(total),))
        database.commit()
        if database.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("La base NVD no superó la comprobación de integridad.")
        return pages
    finally:
        database.close()


def validate_output(output):
    output = OFFLINE.safe_path(output, must_exist=False)
    if not output.is_dir():
        raise ValueError("La ubicación de catálogos debe ser una carpeta existente.")
    package = HERE.parent
    if output.is_relative_to(package) and not output.is_relative_to(package / ".loto-local"):
        raise ValueError("Los catálogos deben estar fuera del paquete o dentro de .loto-local.")
    return output


def update(output, selected, redirects, fetch=download, pause=time.sleep):
    output = validate_output(output)
    locations = sources()
    lock = output / ".loto-feed-update.lock"
    lock.mkdir()
    staging = output / (".loto-feed-" + uuid.uuid4().hex)
    final = output / ("snapshot-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    created = False
    try:
        staging.mkdir(mode=0o700)
        created = True
        records = {}
        for name in selected:
            if name == "nvd":
                path = staging / "nvd.sqlite"
                pages = nvd_database(path, locations[name], redirects, fetch, pause)
                metadata = OFFLINE.source_metadata(OFFLINE.read_file(path))
                records[name] = dict(metadata, source=locations[name], pages=pages, complete=True)
                dates = [datetime.date.fromisoformat(page["as_of"]) for page in pages]
            else:
                raw, final_url = fetch(locations[name], redirects)
                if name == "kev":
                    date, version, _ = OFFLINE.load_kev(raw, set())
                    if json.loads(raw)["count"] == 0:
                        raise ValueError("El catálogo KEV está vacío.")
                    file_name = "kev.json"
                else:
                    date, version, _ = OFFLINE.load_epss(raw, set())
                    file_name = "epss.csv.gz"
                write_new(staging / file_name, raw)
                records[name] = dict(OFFLINE.source_metadata(raw), source=locations[name], destination=final_url,
                                     as_of=date.isoformat(), version=version)
                dates = [date]
            today = datetime.datetime.now(datetime.timezone.utc).date()
            if any(not 0 <= (today - date).days <= 7 for date in dates):
                raise ValueError("El catálogo está caducado o tiene fecha futura; no se publica la instantánea.")
        manifest = {"version": "1.0", "downloaded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "sources": records, "limitations": ["El hash local no autentica al proveedor.",
                    "La paginación NVD puede cambiar entre solicitudes aun cuando el total coincida."]}
        write_new(staging / "snapshot.json", (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode())
        os.rename(staging, final)
        created = False
        return final
    finally:
        if created and staging.parent == output and staging.name.startswith(".loto-feed-"):
            shutil.rmtree(staging)
        lock.rmdir()


SNAPSHOT_NAME = re.compile(r"snapshot-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
RETENTION_DAYS = {"epss": 30, "nvd": 30, "kev": 90}


def _assert_no_links(path):
    for entry in path.iterdir():
        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
            raise ValueError("No se permiten enlaces ni puntos de unión en la biblioteca.")
        if entry.is_dir():
            _assert_no_links(entry)


def _snapshot_entries(output):
    for entry in output.iterdir():
        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
            raise ValueError("No se permiten enlaces ni puntos de unión en la biblioteca.")
        if entry.name.startswith("snapshot-") and not SNAPSHOT_NAME.fullmatch(entry.name):
            raise ValueError("Nombre de instantánea inseguro o malformado.")
        if SNAPSHOT_NAME.fullmatch(entry.name):
            if not entry.is_dir():
                raise ValueError("La instantánea no es una carpeta segura.")
            _assert_no_links(entry)
            yield entry


def _valid_snapshot(path):
    manifest = path / "snapshot.json"
    if manifest.is_symlink() or (hasattr(manifest, "is_junction") and manifest.is_junction()) or not manifest.is_file():
        return None
    try:
        document = json.loads(manifest.read_text(encoding="utf-8-sig"))
        source_rows = document.get("sources")
        if document.get("version") != "1.0" or not isinstance(source_rows, dict) or not source_rows:
            return None
        sources_present = set(source_rows)
        if not sources_present <= set(RETENTION_DAYS):
            return None
        for child in path.iterdir():
            if child.is_symlink() or (hasattr(child, "is_junction") and child.is_junction()):
                raise ValueError("La instantánea contiene un enlace o punto de unión.")
        timestamp = datetime.datetime.fromtimestamp(path.stat().st_mtime, datetime.timezone.utc)
        return {"path": path, "sources": sources_present, "mtime": timestamp, "manifest": document}
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, AttributeError):
        return None


def purge(output, retention_days=None, approve_delete=False, now=None):
    output = validate_output(output)
    retention_days = dict(RETENTION_DAYS, **(retention_days or {}))
    if set(retention_days) != set(RETENTION_DAYS) or any(type(value) is not int or value < 1 for value in retention_days.values()):
        raise ValueError("Los días de retención deben ser enteros positivos para epss, nvd y kev.")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    snapshots = []
    for path in _snapshot_entries(output):
        valid = _valid_snapshot(path)
        if valid:
            snapshots.append(valid)
    snapshots.sort(key=lambda item: (item["mtime"], item["path"].name), reverse=True)
    protected = {item["path"] for item in snapshots[:1]}
    for source in RETENTION_DAYS:
        for item in snapshots:
            if source in item["sources"]:
                protected.add(item["path"])
                break
    candidates = []
    for item in snapshots:
        age_days = max(0, (now - item["mtime"]).total_seconds() / 86400)
        thresholds = [retention_days[source] for source in item["sources"]]
        if item["path"] not in protected and age_days > min(thresholds):
            candidates.append({"path": str(item["path"]), "age_days": round(age_days, 3),
                               "sources": sorted(item["sources"]), "action": "would_delete"})
    if approve_delete:
        for candidate in candidates:
            path = pathlib.Path(candidate["path"])
            if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
                raise ValueError("La instantánea candidata dejó de ser una carpeta segura.")
            shutil.rmtree(path)
            candidate["action"] = "deleted"
    return {"status": "purged" if approve_delete else "dry_run", "approved": approve_delete,
            "retention_days": retention_days, "protected": sorted(str(path) for path in protected),
            "candidates": candidates}


def create_windows_schedule(output, selected, redirects, name, start_time):
    output = validate_output(output)
    if not re.fullmatch(r"Loto-[A-Za-z0-9._-]{1,48}", name):
        raise ValueError("El nombre de tarea debe comenzar con Loto- y contener solo letras, números, punto, guion o guion bajo.")
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", start_time):
        raise ValueError("La hora de inicio debe tener formato HH:MM.")
    task_args = [str(HERE / "loto_feed_update.py"), "update", "--output", str(output),
                 "--sources", *selected, "--approve-download"]
    for redirect in redirects:
        task_args.extend(("--approve-redirect", redirect))
    for value in (sys.executable, *task_args):
        if any(character in value for character in ('"', '%', '&', '|', '<', '>', '^', '!', '\r', '\n')):
            raise ValueError("La ruta o argumento contiene caracteres no admitidos en la tarea programada.")
    action = subprocess.list2cmdline([sys.executable, *task_args])
    existing = subprocess.run(["schtasks.exe", "/Query", "/TN", name], capture_output=True, check=False)
    if existing.returncode == 0:
        raise ValueError("La tarea ya existe; no se sobrescribe.")
    created = subprocess.run(["schtasks.exe", "/Create", "/SC", "DAILY", "/ST", start_time,
                              "/TN", name, "/TR", action], input=b"N\r\n", capture_output=True, check=False)
    if created.returncode != 0:
        raise ValueError("No se pudo crear la tarea programada; revise permisos y conflictos.")
    try:
        verified = subprocess.run(["schtasks.exe", "/Query", "/TN", name, "/XML"], capture_output=True, check=False)
        if verified.returncode != 0:
            raise ValueError("No se pudo consultar la configuración.")
        task = parse_task_xml(verified.stdout)
        if (not task["command"] or pathlib.Path(task["command"].strip('"')) != pathlib.Path(sys.executable)
                or task["arguments"] != subprocess.list2cmdline(task_args) or not task["enabled"]
                or task["days_interval"] != "1" or task["start_time"] != start_time):
            raise ValueError("La acción registrada no coincide con la solicitada.")
    except (OSError, UnicodeError, xml.etree.ElementTree.ParseError, ValueError) as error:
        try:
            stopped = subprocess.run(["schtasks.exe", "/Change", "/TN", name, "/DISABLE"], capture_output=True, check=False)
            suffix = "Se solicitó deshabilitarla; confirme su estado." if stopped.returncode == 0 else "No se pudo deshabilitar; intervenga de inmediato."
        except OSError:
            suffix = "No se pudo deshabilitar; intervenga de inmediato."
        raise ValueError("La tarea fue creada, pero no pudo verificarse. " + suffix) from error
    return name


def parse_task_xml(raw):
    encoding = "mbcs" if sys.platform == "win32" else "utf-8"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    elif raw.startswith(b"<\x00"):
        text = raw.decode("utf-16-le")
    else:
        text = raw.decode(encoding)
    root = xml.etree.ElementTree.fromstring(text)
    namespace = {"task": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    actions = root.findall("./task:Actions/*", namespace)
    triggers = root.findall("./task:Triggers/*", namespace)
    if len(actions) != 1 or len(triggers) != 1 or not actions[0].tag.endswith("}Exec") or not triggers[0].tag.endswith("}CalendarTrigger"):
        raise ValueError("La tarea contiene acciones o disparadores no reconocidos.")
    boundary = root.findtext(".//task:Triggers/task:CalendarTrigger/task:StartBoundary", namespaces=namespace) or ""
    parsed = datetime.datetime.fromisoformat(boundary)
    enabled = root.findtext(".//task:Settings/task:Enabled", namespaces=namespace)
    if enabled not in ("true", "false"):
        raise ValueError("La tarea no tiene estado habilitado verificable.")
    return {
        "command": root.findtext(".//task:Actions/task:Exec/task:Command", namespaces=namespace),
        "arguments": root.findtext(".//task:Actions/task:Exec/task:Arguments", namespaces=namespace) or "",
        "enabled": enabled == "true", "start_time": parsed.strftime("%H:%M"),
        "days_interval": root.findtext(".//task:Triggers/task:CalendarTrigger/task:ScheduleByDay/task:DaysInterval", namespaces=namespace),
    }


def task_status(name):
    if not name or not re.fullmatch(r"Loto-[A-Za-z0-9._-]{1,48}", name):
        raise ValueError("El nombre de tarea Loto no es válido.")
    result = subprocess.run(["schtasks.exe", "/Query", "/TN", name, "/XML"], capture_output=True, check=False)
    if result.returncode != 0:
        raise ValueError("No se pudo consultar la tarea; puede no existir o faltar permiso.")
    return parse_task_xml(result.stdout)


def is_loto_feed_task(task):
    script = subprocess.list2cmdline([str(HERE / "loto_feed_update.py")])
    return (task["command"] and pathlib.Path(task["command"].strip('"')) == pathlib.Path(sys.executable)
            and task["arguments"].startswith(script + " update "))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "update", "purge", "schedule", "status", "disable"))
    parser.add_argument("--output")
    parser.add_argument("--retention-days", action="append", default=[], metavar="SOURCE=DAYS")
    parser.add_argument("--approve-delete", action="store_true")
    parser.add_argument("--sources", nargs="+", choices=("kev", "epss", "nvd"))
    parser.add_argument("--approve-download", action="store_true")
    parser.add_argument("--approve-redirect", action="append", default=[])
    parser.add_argument("--approve-recurring", action="store_true")
    parser.add_argument("--approve-disable", action="store_true")
    parser.add_argument("--task-name")
    parser.add_argument("--start-time")
    args = parser.parse_args(argv)
    if args.mode in ("status", "disable"):
        if sys.platform != "win32":
            raise ValueError("La gestión de tareas solo está disponible en Windows.")
        if args.mode == "disable":
            if not args.approve_disable:
                raise ValueError("Se requiere aprobación explícita para deshabilitar la tarea.")
            existing = task_status(args.task_name)
            if not is_loto_feed_task(existing):
                raise ValueError("La acción no coincide con el actualizador local; no se modificó la tarea.")
            changed = subprocess.run(["schtasks.exe", "/Change", "/TN", args.task_name, "/DISABLE"], capture_output=True, check=False)
            if changed.returncode != 0 or task_status(args.task_name)["enabled"]:
                raise ValueError("No se pudo verificar la deshabilitación de la tarea.")
            print(json.dumps({"status": "disabled", "task_name": args.task_name}, ensure_ascii=False))
            return
        print(json.dumps({"status": "queried", "task_name": args.task_name, "task": task_status(args.task_name)}, ensure_ascii=False))
        return
    if not args.output:
        parser.error("Se requiere salida explícita.")
    if args.mode == "purge":
        if args.sources or args.approve_download or args.approve_redirect:
            parser.error("purge no acepta fuentes ni aprobación de descarga.")
        overrides = {}
        for value in args.retention_days:
            if "=" not in value:
                parser.error("--retention-days requiere SOURCE=DAYS.")
            source, days = value.split("=", 1)
            if source in overrides or source not in RETENTION_DAYS:
                parser.error("La fuente de retención debe ser epss, nvd o kev y no repetirse.")
            try:
                overrides[source] = int(days)
            except ValueError:
                parser.error("Los días de retención deben ser enteros positivos.")
        print(json.dumps(purge(args.output, overrides, args.approve_delete), ensure_ascii=False))
        return
    if not args.sources:
        parser.error("Se requieren salida y fuentes explícitas.")
    if len(set(args.sources)) != len(args.sources):
        parser.error("No repita fuentes.")
    locations = sources()
    if args.mode == "prepare":
        print(json.dumps({"status": "requires_approval", "sources": {name: locations[name] for name in args.sources},
                          "output": str(validate_output(args.output)), "approved_redirects_requested": args.approve_redirect,
                          "purpose": "Actualizar copias locales de catálogos públicos.",
                          "transmitted": "Solicitud GET de catálogo; no se envían indicadores ni expedientes. El proveedor observa la IP del cliente.",
                          "recurring": False, "schedule": {"frequency": "DAILY", "task_name": args.task_name,
                          "start_time": args.start_time} if args.task_name or args.start_time else None}, ensure_ascii=False))
        return
    if args.mode == "schedule":
        if sys.platform != "win32":
            raise ValueError("La programación automática solo está disponible en Windows.")
        if not args.approve_recurring or not args.task_name or not args.start_time:
            raise ValueError("La programación requiere aprobación recurrente, nombre y hora explícitos.")
        name = create_windows_schedule(args.output, args.sources, args.approve_redirect, args.task_name, args.start_time)
        print(json.dumps({"status": "scheduled", "task_name": name, "frequency": "DAILY"}, ensure_ascii=False))
        return
    if not args.approve_download:
        raise ValueError("Se requiere aprobación explícita para las fuentes y el destino indicados.")
    result = update(args.output, args.sources, args.approve_redirect)
    print(json.dumps({"status": "downloaded", "snapshot": str(result)}, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, xml.etree.ElementTree.ParseError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
