"""Fail-closed case inspection and verified, interactive age backup."""

import datetime
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

import loto_cline_sync as manifest


ROOT = pathlib.Path(__file__).absolute().parent.parent
TEXT_EXTENSIONS = {".txt", ".md", ".json", ".jsonl", ".csv", ".xml", ".html", ".htm", ".yaml", ".yml", ".log"}
MAX_REPORT_BYTES = 16 * 1024 * 1024
SECRET = re.compile(
    r"(?i)(?:\b(?:password|passwd|token|secret|api[_-]?key|client[_-]?secret|authorization|cookie)"
    r"\b[\"']?\s*[:=]\s*[\"']?[^\s,;\"'}]{3,}|-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----)"
)
BACKSLASH = re.escape(chr(92))
LOCAL_PATH = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?:[A-Z]:(?:/|{BACKSLASH})|{BACKSLASH}{BACKSLASH}[^\s{BACKSLASH}]+{BACKSLASH}|"
    r"/(?:home|users|root|tmp|var|etc|mnt|opt|private|srv|workspace|volumes)/)"
)


def _inspect_case(root):
    files, _ = manifest._tree(root)
    if not files:
        raise ValueError("El caso no contiene archivos.")
    if any(path.relative_to(root).parts[0] in (".git", ".loto-local") for path in files):
        raise ValueError("El caso contiene directorios excluidos por el generador de manifiestos.")
    entries = []
    classifications = []
    for path in files:
        relative = path.relative_to(root).as_posix()
        if path.suffix.casefold() not in TEXT_EXTENSIONS:
            raise ValueError(f"Archivo no inspeccionable: {relative}")
        if path.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError(f"Archivo demasiado grande para inspeccionar: {relative}")
        raw = path.read_bytes()
        if len(raw) > MAX_REPORT_BYTES or b"\0" in raw:
            raise ValueError(f"Archivo no inspeccionable: {relative}")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError(f"Codificación no inspeccionable: {relative}") from error
        if SECRET.search(text) or LOCAL_PATH.search(text):
            raise ValueError(f"Posible secreto o ruta local en: {relative}")
        if path.suffix.casefold() == ".json":
            try:
                document = json.loads(text)
            except json.JSONDecodeError as error:
                raise ValueError(f"JSON inválido: {relative}") from error
            if isinstance(document, dict) and document.get("schema_version") == "1.1":
                classification = document.get("classification")
                if classification not in manifest.CLASSIFICATIONS:
                    raise ValueError(f"Clasificación de assessment inválida: {relative}")
                classifications.append(classification)
        entries.append({"path": relative, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest().upper()})
    return sorted(entries, key=lambda entry: entry["path"]), classifications


def seal_case(case, output=None, classification=None):
    if sys.platform != "win32":
        raise ValueError("El respaldo cifrado existente requiere Windows y PowerShell.")
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("El respaldo age requiere una consola interactiva.")
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    age = shutil.which("age.exe")
    if not powershell or not age:
        raise ValueError("Se requieren PowerShell y age.exe disponibles localmente.")
    root = manifest._absolute(pathlib.Path(case))
    manifest._require_directory(root)
    if root == pathlib.Path(root.anchor):
        raise ValueError("No se admite la raíz completa de una unidad.")
    target = manifest._absolute(pathlib.Path(output)) if output else root.parent / (root.name + ".age")
    manifest._check_existing_ancestors(target.parent)
    if not target.parent.is_dir() or target.is_relative_to(root):
        raise ValueError("El respaldo requiere una carpeta padre existente fuera del caso.")
    if target.exists() or target.is_symlink():
        raise ValueError("El destino del respaldo ya existe.")
    if target.is_relative_to(ROOT) and not target.is_relative_to(ROOT / ".loto-local"):
        raise ValueError("El respaldo debe estar fuera del paquete o dentro de .loto-local.")
    manifest_path = root / "MANIFEST.sha256.json"
    if manifest_path.exists() or manifest_path.is_symlink():
        raise ValueError("El manifiesto ya existe; no se sobrescribirá.")
    entries, found_classifications = _inspect_case(root)
    if classification is not None and classification not in manifest.CLASSIFICATIONS:
        raise ValueError("Clasificación inválida.")
    if not found_classifications and classification is None:
        raise ValueError("Indique --classification: no hay un assessment que declare clasificación.")
    classification = max(found_classifications + ([classification] if classification else []),
                         key=manifest.CLASSIFICATIONS.index)
    if manifest.manifest_entries(root, manifest_path) != entries:
        raise ValueError("El caso cambió durante la inspección.")
    payload = {
        "manifest_version": "1.0", "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "classification": classification, "root_name": root.name, "hash_algorithm": "SHA-256",
        "file_count": len(entries), "files": entries, "human_review_required_before_distribution": True,
    }
    with manifest_path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    if manifest.verify_manifest(root)["status"] != "verified":
        raise ValueError("El manifiesto no pasó la verificación; se conserva para revisión.")
    script = ROOT / "scripts" / "Invoke-LotoWorkspaceBackup.ps1"
    completed = subprocess.run([powershell, "-NoProfile", "-File", str(script), "-Mode", "Backup",
                                "-Source", str(root), "-Destination", str(target), "-AgePath", age],
                               stdout=sys.stderr, check=False)
    if completed.returncode:
        raise ValueError("El respaldo falló; revise el manifiesto y cualquier archivo parcial conservado.")
    verified = manifest.verify_manifest(root)
    if verified["status"] != "verified":
        raise ValueError("El caso cambió durante el respaldo; el archivo se conserva sin declarar éxito.")
    current_files, _ = manifest._tree(root)
    expected = {entry["path"] for entry in entries} | {manifest_path.name}
    if {path.relative_to(root).as_posix() for path in current_files} != expected:
        raise ValueError("El inventario cambió durante el respaldo; el archivo se conserva sin declarar éxito.")
    if not target.is_file():
        raise ValueError("El respaldo no se creó; revise el manifiesto.")
    return {"status": "sealed", "classification": classification, "manifest": str(manifest_path),
            "backup": str(target), "backup_sha256": manifest._sha256(target), "file_count": len(entries),
            "human_review_required_before_distribution": True,
            "limitations": ["La inspección es heurística; no garantiza ausencia de secretos.",
                            "Los originales no se cifran; el respaldo requiere contraseña y recuperación seguras."]}
