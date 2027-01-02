"""Almacén local SQLite + FTS5 para inventario y catálogos de inteligencia offline.

Soporta:
- Índice local del inventario (sustituye el índice JSON plano con búsqueda FTS5).
- CISA KEV (JSON).
- EPSS (CSV o CSV.GZ en streaming, bajo consumo de memoria).
- NVD CVE API 2.0 (JSON o snapshot SQLite ``nvd.sqlite`` de ``loto_feed_update.py``).
- OSV (JSON individual, lista, o directorio de advisories JSON).
- MITRE ATT&CK STIX 2.1 (grupos, aliases, técnicas/subtécnicas, software y relaciones ``uses``).
- Cifrado en reposo opcional usando ``loto.crypto_store`` (formato ``LOTOENC1``).

Solo biblioteca estándar de Python. Sin acceso a red.
"""
from __future__ import annotations

import contextlib
import csv
import gzip
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import tempfile
from datetime import datetime, timezone
from typing import Any

from ..crypto_store import (
    DEFAULT_ITERATIONS,
    EncryptionError,
    atomic_write_bytes,
    decrypt_bytes,
    encrypt_bytes,
    is_encrypted_file,
    resolve_passphrase,
)

SCHEMA_VERSION = "1.0"
DEFAULT_DB_PATH = pathlib.Path(".loto-local") / "intel" / "loto-intel.sqlite"
DEFAULT_INVENTORY_EXTENSIONS = (
    ".txt",
    ".log",
    ".csv",
    ".json",
    ".xml",
    ".eml",
    ".md",
    ".yaml",
    ".yml",
    ".gz",
    ".sqlite",
    ".db",
)
DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_BINARY_FILE_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 10_000
_AAD = b"loto-intel-sqlite-v1"

CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,19})\b", re.IGNORECASE)
ATTACK_ID_RE = re.compile(r"\b([GST]\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
OSV_ID_RE = re.compile(r"\b((?:GHSA|OSV|PYSEC|RUSTSEC|GO)-[A-Za-z0-9_-]{4,})\b", re.IGNORECASE)
CPE_RE = re.compile(r"^cpe:(?:2\.3:|/)", re.IGNORECASE)


def has_fts5() -> bool:
    """Comprueba si la compilación local de SQLite incluye FTS5."""
    try:
        with contextlib.closing(sqlite3.connect(":memory:")) as conn:
            conn.execute("CREATE VIRTUAL TABLE _fts_check USING fts5(content)")
            return True
    except sqlite3.OperationalError:
        return False


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def _sanitize_fts_query(query: str) -> str:
    """Convierte una consulta de usuario en una expresión FTS5 segura."""
    tokens = re.findall(r"[A-Za-z0-9_.:/-]+", query)
    if not tokens:
        raise ValueError("La consulta no contiene términos buscables.")
    return " ".join('"' + token.replace('"', '""') + '"' for token in tokens)


def _init_schema(conn: sqlite3.Connection) -> None:
    if not has_fts5():
        raise RuntimeError("Esta instalación de Python/SQLite no incluye soporte FTS5.")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sources (
            source_id TEXT PRIMARY KEY,
            source_type TEXT NOT NULL,
            path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            as_of TEXT,
            version TEXT,
            record_count INTEGER NOT NULL DEFAULT 0,
            indexed_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS inventory_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            relative_path TEXT UNIQUE NOT NULL,
            absolute_path TEXT NOT NULL,
            modified_utc TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            content_text TEXT NOT NULL,
            indexed_at TEXT NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS inventory_fts USING fts5(
            relative_path,
            content_text,
            content='inventory_items',
            content_rowid='id',
            tokenize='unicode61'
        );

        CREATE TRIGGER IF NOT EXISTS inventory_items_ai AFTER INSERT ON inventory_items BEGIN
            INSERT INTO inventory_fts(rowid, relative_path, content_text)
            VALUES (new.id, new.relative_path, new.content_text);
        END;
        CREATE TRIGGER IF NOT EXISTS inventory_items_ad AFTER DELETE ON inventory_items BEGIN
            INSERT INTO inventory_fts(inventory_fts, rowid, relative_path, content_text)
            VALUES ('delete', old.id, old.relative_path, old.content_text);
        END;
        CREATE TRIGGER IF NOT EXISTS inventory_items_au AFTER UPDATE ON inventory_items BEGIN
            INSERT INTO inventory_fts(inventory_fts, rowid, relative_path, content_text)
            VALUES ('delete', old.id, old.relative_path, old.content_text);
            INSERT INTO inventory_fts(rowid, relative_path, content_text)
            VALUES (new.id, new.relative_path, new.content_text);
        END;

        CREATE TABLE IF NOT EXISTS kev_entries (
            cve_id TEXT PRIMARY KEY,
            vendor_project TEXT,
            product TEXT,
            vulnerability_name TEXT,
            date_added TEXT,
            short_description TEXT,
            required_action TEXT,
            due_date TEXT,
            known_ransomware TEXT,
            source_id TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS epss_entries (
            cve_id TEXT PRIMARY KEY,
            epss_score REAL NOT NULL,
            epss_percentile REAL NOT NULL,
            score_date TEXT,
            source_id TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS nvd_entries (
            cve_id TEXT PRIMARY KEY,
            published TEXT,
            last_modified TEXT,
            vuln_status TEXT,
            description TEXT,
            cpe_list_json TEXT NOT NULL DEFAULT '[]',
            cwe_list_json TEXT NOT NULL DEFAULT '[]',
            cvss_score REAL,
            cvss_vector TEXT,
            source_id TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS osv_entries (
            osv_id TEXT PRIMARY KEY,
            aliases_json TEXT NOT NULL DEFAULT '[]',
            summary TEXT,
            details TEXT,
            ecosystems_json TEXT NOT NULL DEFAULT '[]',
            packages_json TEXT NOT NULL DEFAULT '[]',
            severity_json TEXT NOT NULL DEFAULT '[]',
            modified TEXT,
            source_id TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS osv_cve_map (
            cve_id TEXT NOT NULL,
            osv_id TEXT NOT NULL,
            PRIMARY KEY (cve_id, osv_id)
        );
        CREATE INDEX IF NOT EXISTS idx_osv_cve_map_cve ON osv_cve_map(cve_id);

        CREATE TABLE IF NOT EXISTS attack_objects (
            stix_id TEXT PRIMARY KEY,
            object_type TEXT NOT NULL,
            external_id TEXT,
            name TEXT NOT NULL,
            description TEXT,
            aliases_json TEXT NOT NULL DEFAULT '[]',
            tactics_json TEXT NOT NULL DEFAULT '[]',
            revoked INTEGER NOT NULL DEFAULT 0,
            deprecated INTEGER NOT NULL DEFAULT 0,
            bundle_sha256 TEXT NOT NULL,
            source_id TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_attack_external ON attack_objects(external_id);
        CREATE INDEX IF NOT EXISTS idx_attack_type ON attack_objects(object_type);

        CREATE TABLE IF NOT EXISTS attack_relations (
            source_ref TEXT NOT NULL,
            target_ref TEXT NOT NULL,
            relationship_type TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (source_ref, target_ref, relationship_type)
        );
        CREATE INDEX IF NOT EXISTS idx_attack_rel_src ON attack_relations(source_ref);
        CREATE INDEX IF NOT EXISTS idx_attack_rel_dst ON attack_relations(target_ref);

        CREATE VIRTUAL TABLE IF NOT EXISTS intel_fts USING fts5(
            entity_type,
            entity_id,
            title,
            body,
            tags,
            tokenize='unicode61'
        );
        """
    )
    conn.execute(
        "INSERT OR REPLACE INTO metadata(key, value) VALUES ('schema_version', ?)",
        (SCHEMA_VERSION,),
    )
    now = _utc_now()
    conn.execute(
        "INSERT OR IGNORE INTO metadata(key, value) VALUES ('created_at', ?)",
        (now,),
    )
    conn.execute(
        "INSERT OR REPLACE INTO metadata(key, value) VALUES ('updated_at', ?)",
        (now,),
    )
    conn.commit()


def _upsert_intel_fts(
    conn: sqlite3.Connection,
    entity_type: str,
    entity_id: str,
    title: str,
    body: str,
    tags: str,
) -> None:
    conn.execute(
        "DELETE FROM intel_fts WHERE entity_type = ? AND entity_id = ?",
        (entity_type, entity_id),
    )
    conn.execute(
        "INSERT INTO intel_fts(entity_type, entity_id, title, body, tags) VALUES (?, ?, ?, ?, ?)",
        (entity_type, entity_id, title, body, tags),
    )


def _record_source(
    conn: sqlite3.Connection,
    source_id: str,
    source_type: str,
    path: str,
    sha256: str,
    size_bytes: int,
    record_count: int,
    as_of: str | None = None,
    version: str | None = None,
) -> None:
    now = _utc_now()
    conn.execute(
        """
        INSERT OR REPLACE INTO sources(
            source_id, source_type, path, sha256, size_bytes, as_of, version, record_count, indexed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (source_id, source_type, path, sha256, size_bytes, as_of, version, record_count, now),
    )
    conn.execute(
        "INSERT OR REPLACE INTO metadata(key, value) VALUES ('updated_at', ?)",
        (now,),
    )


class IntelStore:
    """Conexión gestionada a la base local SQLite + FTS5 (plana o cifrada)."""

    def __init__(
        self,
        path: pathlib.Path,
        *,
        passphrase: str | None = None,
        read_only: bool = False,
        encrypt_on_save: bool = False,
        iterations: int = DEFAULT_ITERATIONS,
    ) -> None:
        self.path = path
        self.passphrase = resolve_passphrase(passphrase)
        self.read_only = read_only
        self.encrypt_on_save = encrypt_on_save
        self.iterations = iterations
        self._was_encrypted = False
        self._temp_file: pathlib.Path | None = None
        self.conn: sqlite3.Connection | None = None

    def __enter__(self) -> IntelStore:
        self.open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close(save=exc_type is None)

    def open(self) -> sqlite3.Connection:
        if self.path.exists() and self.path.is_symlink():
            raise ValueError("No se admiten enlaces simbólicos para la base de inteligencia.")
        if self.path.is_file() and is_encrypted_file(self.path):
            if not self.passphrase:
                raise EncryptionError(
                    "La base SQLite está cifrada en reposo; proporciona la frase de paso o LOTO_ENCRYPTION_KEY."
                )
            self._was_encrypted = True
            raw = decrypt_bytes(self.path.read_bytes(), self.passphrase, aad=_AAD)
            tmp_dir: pathlib.Path | None = None if self.read_only else self.path.parent
            fd, tmp_name = tempfile.mkstemp(prefix=".loto-intel-", suffix=".sqlite", dir=tmp_dir)
            self._temp_file = pathlib.Path(tmp_name)
            try:
                os.chmod(self._temp_file, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
            self.conn = sqlite3.connect(str(self._temp_file))
        else:
            if not self.read_only:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.conn = sqlite3.connect(str(self.path))
            elif not self.path.is_file():
                raise FileNotFoundError(f"No existe la base de inteligencia: {self.path}")
            else:
                try:
                    self.conn = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
                except sqlite3.OperationalError:
                    self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        if self.read_only:
            self.conn.execute("PRAGMA query_only=ON")
        else:
            _init_schema(self.conn)
        return self.conn

    def close(self, *, save: bool = True) -> None:
        if self.conn is None:
            return
        try:
            if save and not self.read_only:
                self.conn.commit()
            if self._temp_file is not None and save and not self.read_only and self.passphrase:
                # Re-cifrar de forma atómica al cerrar una base cifrada abierta para escritura.
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self.conn.close()
                self.conn = None
                raw = self._temp_file.read_bytes()
                encrypted = encrypt_bytes(raw, self.passphrase, aad=_AAD, iterations=self.iterations)
                atomic_write_bytes(self.path, encrypted)
            else:
                self.conn.close()
                self.conn = None
                if save and not self.read_only and self.encrypt_on_save and self.passphrase:
                    raw = self.path.read_bytes()
                    encrypted = encrypt_bytes(raw, self.passphrase, aad=_AAD, iterations=self.iterations)
                    atomic_write_bytes(self.path, encrypted)
        finally:
            if self.conn is not None:
                self.conn.close()
                self.conn = None
            if self._temp_file is not None:
                for suffix in ("", "-wal", "-shm"):
                    candidate = pathlib.Path(str(self._temp_file) + suffix)
                    if candidate.exists():
                        candidate.unlink(missing_ok=True)
                self._temp_file = None


def encrypt_database_file(
    db_path: pathlib.Path,
    output_path: pathlib.Path,
    passphrase: str,
    *,
    iterations: int = DEFAULT_ITERATIONS,
) -> dict[str, Any]:
    """Cifra un archivo SQLite plano en reposo con formato ``LOTOENC1``."""
    if not db_path.is_file():
        raise FileNotFoundError(f"No existe la base SQLite: {db_path}")
    if db_path.is_symlink():
        raise ValueError("No se admiten enlaces simbólicos.")
    if is_encrypted_file(db_path):
        raise EncryptionError("La base de entrada ya está cifrada.")
    raw = db_path.read_bytes()
    encrypted = encrypt_bytes(raw, passphrase, aad=_AAD, iterations=iterations)
    atomic_write_bytes(output_path, encrypted)
    return {
        "status": "encrypted",
        "source": db_path.as_posix(),
        "output": output_path.as_posix(),
        "plain_bytes": len(raw),
        "encrypted_bytes": len(encrypted),
        "format": "LOTOENC1",
    }


def decrypt_database_file(
    encrypted_path: pathlib.Path,
    output_path: pathlib.Path,
    passphrase: str,
) -> dict[str, Any]:
    """Descifra una base SQLite ``LOTOENC1`` a un archivo plano."""
    if not encrypted_path.is_file():
        raise FileNotFoundError(f"No existe el archivo cifrado: {encrypted_path}")
    raw = decrypt_bytes(encrypted_path.read_bytes(), passphrase, aad=_AAD)
    if not raw.startswith(b"SQLite format 3\x00"):
        raise EncryptionError("El contenido descifrado no es una base SQLite válida.")
    atomic_write_bytes(output_path, raw)
    return {
        "status": "decrypted",
        "source": encrypted_path.as_posix(),
        "output": output_path.as_posix(),
        "bytes": len(raw),
    }


def _require_conn(store: IntelStore) -> sqlite3.Connection:
    if store.conn is None:
        raise RuntimeError("IntelStore no está abierto.")
    return store.conn


def _connect_ro(fpath: pathlib.Path) -> sqlite3.Connection:
    """Abre un archivo SQLite en modo solo lectura compatible con montajes read-only (Docker/POSIX)."""
    try:
        conn = sqlite3.connect(f"{fpath.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    except sqlite3.OperationalError:
        conn = sqlite3.connect(str(fpath))
    conn.execute("PRAGMA query_only=ON")
    return conn


def _extract_inventory_text(fpath: pathlib.Path, max_text_bytes: int) -> str:
    """Extrae texto indexable de archivos planos, .gz o bases SQLite (.sqlite/.db)."""
    suffix = fpath.suffix.lower()
    if suffix in {".sqlite", ".db"}:
        with contextlib.closing(_connect_ro(fpath)) as db:
            tables = [
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            parts = [f"sqlite_file={fpath.name}", f"tables={', '.join(tables)}"]
            for table in tables[:20]:
                try:
                    safe_table = '"' + table.replace('"', '""') + '"'
                    count = db.execute(f"SELECT COUNT(*) FROM {safe_table}").fetchone()[0]
                    parts.append(f"{table}:{count}")
                except sqlite3.Error:
                    continue
            if "metadata" in tables:
                try:
                    for key, value in db.execute("SELECT * FROM metadata LIMIT 50"):
                        parts.append(f"{key}={value}")
                except sqlite3.Error:
                    pass
            return "\n".join(parts)
    if suffix == ".gz":
        with gzip.open(fpath, "rb") as stream:
            data = stream.read(max_text_bytes + 1)
        if len(data) > max_text_bytes:
            data = data[:max_text_bytes]
        return data.decode("utf-8-sig", errors="replace")
    return fpath.read_bytes().decode("utf-8-sig")


def ingest_inventory(
    store: IntelStore,
    inventory_dir: pathlib.Path,
    *,
    extensions: tuple[str, ...] = DEFAULT_INVENTORY_EXTENSIONS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_binary_file_bytes: int = DEFAULT_MAX_BINARY_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> dict[str, Any]:
    """Indexa archivos del inventario (.txt, .json, .gz, .sqlite, etc.) en SQLite + FTS5 con SHA-256."""
    conn = _require_conn(store)
    root = inventory_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"La carpeta de inventario no existe: {root}")
    ext_set = {ext.lower() for ext in extensions}
    binary_exts = {".gz", ".sqlite", ".db"}
    issues: list[str] = []
    indexed = 0
    total_bytes = 0
    now = _utc_now()
    seen_rel: set[str] = set()

    with conn:
        for current_root, dirs, files in os.walk(root):
            # Omitir carpeta de índice interno y enlaces simbólicos
            dirs[:] = sorted(d for d in dirs if d != ".loto-index" and not (pathlib.Path(current_root) / d).is_symlink())
            for filename in sorted(files):
                fpath = pathlib.Path(current_root) / filename
                if fpath.is_symlink():
                    issues.append(f"Enlace simbólico omitido: {fpath}")
                    continue
                suffix = fpath.suffix.lower()
                if suffix not in ext_set:
                    issues.append(f"Formato no indexado: {fpath}")
                    continue
                try:
                    stat = fpath.stat()
                except OSError as exc:
                    issues.append(f"No se pudo leer {fpath}: {exc}")
                    continue
                size_limit = max_binary_file_bytes if suffix in binary_exts else max_file_bytes
                if stat.st_size > size_limit or indexed >= max_files or (total_bytes + stat.st_size) > max_total_bytes:
                    issues.append(f"Límite de indexación: {fpath}")
                    continue
                try:
                    before = _sha256_file(fpath)
                    text = _extract_inventory_text(fpath, max_file_bytes)
                    after = _sha256_file(fpath)
                    if before != after:
                        raise ValueError("La fuente cambió durante la lectura.")
                except (OSError, UnicodeDecodeError, ValueError, sqlite3.Error, gzip.BadGzipFile) as exc:
                    issues.append(f"No se pudo indexar {fpath}: {exc}")
                    continue

                rel = fpath.relative_to(root).as_posix()
                seen_rel.add(rel)
                modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
                conn.execute(
                    """
                    INSERT INTO inventory_items(
                        relative_path, absolute_path, modified_utc, sha256, size_bytes, content_text, indexed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(relative_path) DO UPDATE SET
                        absolute_path=excluded.absolute_path,
                        modified_utc=excluded.modified_utc,
                        sha256=excluded.sha256,
                        size_bytes=excluded.size_bytes,
                        content_text=excluded.content_text,
                        indexed_at=excluded.indexed_at
                    """,
                    (rel, str(fpath), modified, before, stat.st_size, text, now),
                )
                indexed += 1
                total_bytes += stat.st_size

        # Eliminar registros antiguos que ya no existen en el inventario
        existing = [row["relative_path"] for row in conn.execute("SELECT relative_path FROM inventory_items")]
        for old_rel in existing:
            if old_rel not in seen_rel:
                conn.execute("DELETE FROM inventory_items WHERE relative_path = ?", (old_rel,))

        _record_source(
            conn,
            source_id=f"inventory:{root.as_posix()}",
            source_type="inventory",
            path=str(root),
            sha256=_sha256_bytes(json.dumps(sorted(seen_rel)).encode("utf-8")),
            size_bytes=total_bytes,
            record_count=indexed,
            as_of=now,
        )

    return {
        "status": "partial" if issues else "indexed",
        "inventory": str(root),
        "indexed": indexed,
        "total_bytes": total_bytes,
        "issues": issues,
        "engine": "sqlite-fts5",
    }


def search_inventory(
    store: IntelStore,
    query: str,
    *,
    verify_sources: bool = True,
    limit: int = 50,
) -> dict[str, Any]:
    """Busca en el inventario con FTS5 y verifica el estado SHA-256 de la fuente."""
    conn = _require_conn(store)
    fts_query = _sanitize_fts_query(query)
    rows = conn.execute(
        """
        SELECT i.relative_path, i.absolute_path, i.modified_utc, i.indexed_at,
               i.sha256, i.content_text
        FROM inventory_fts f
        JOIN inventory_items i ON i.id = f.rowid
        WHERE inventory_fts MATCH ?
        ORDER BY bm25(inventory_fts)
        LIMIT ?
        """,
        (fts_query, limit),
    ).fetchall()

    matches: list[dict[str, Any]] = []
    q_lower = query.lower()
    for row in rows:
        fpath = pathlib.Path(row["absolute_path"])
        state = "unchecked"
        if verify_sources:
            if not fpath.is_file():
                state = "missing"
            else:
                try:
                    live_hash = _sha256_file(fpath)
                    state = "current" if live_hash == row["sha256"] else "stale"
                except OSError:
                    state = "missing"
        excerpt: str | None = None
        if state in {"current", "unchecked"}:
            text = row["content_text"]
            pos = text.lower().find(q_lower)
            if pos < 0:
                excerpt = text[:240]
            else:
                start = max(0, pos - 80)
                excerpt = text[start : min(len(text), start + 240)]
        matches.append(
            {
                "relative_path": row["relative_path"],
                "path": row["absolute_path"],
                "modified_utc": row["modified_utc"],
                "indexed_utc": row["indexed_at"],
                "sha256": row["sha256"],
                "source_state": state,
                "excerpt": excerpt,
            }
        )
    return {"status": "searched", "query": query, "count": len(matches), "matches": matches, "engine": "sqlite-fts5"}


def _source_already_ingested(conn: sqlite3.Connection, source_type: str, sha256: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM sources WHERE source_type = ? AND sha256 = ? LIMIT 1",
        (source_type, sha256),
    ).fetchone()
    return dict(row) if row else None


def ingest_kev(store: IntelStore, path: pathlib.Path, *, incremental: bool = True) -> dict[str, Any]:
    """Ingiere un catálogo CISA KEV JSON de forma completa o incremental."""
    conn = _require_conn(store)
    raw = path.read_bytes()
    digest = _sha256_bytes(raw)
    source_id = f"kev:{digest[:12]}"
    if incremental:
        existing_src = _source_already_ingested(conn, "kev", digest)
        if existing_src:
            return {
                "status": "unchanged",
                "source_type": "kev",
                "source_id": existing_src["source_id"],
                "records": existing_src["record_count"],
                "added": 0,
                "updated": 0,
                "unchanged": existing_src["record_count"],
                "incremental": True,
                "sha256": digest,
            }
    data = json.loads(raw.decode("utf-8-sig"))
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Catálogo KEV inválido: falta vulnerabilities[].")
    existing_rows = (
        {
            r["cve_id"]: (
                r["vendor_project"],
                r["product"],
                r["vulnerability_name"],
                r["date_added"],
                r["short_description"],
                r["required_action"],
                r["due_date"],
                r["known_ransomware"],
            )
            for r in conn.execute(
                "SELECT cve_id, vendor_project, product, vulnerability_name, date_added, short_description, required_action, due_date, known_ransomware FROM kev_entries"
            ).fetchall()
        }
        if incremental
        else {}
    )
    count = 0
    added = 0
    updated = 0
    unchanged = 0
    with conn:
        for row in vulns:
            if not isinstance(row, dict) or not row.get("cveID"):
                continue
            cve_id = str(row["cveID"]).upper()
            vendor = str(row.get("vendorProject") or "")
            product = str(row.get("product") or "")
            name = str(row.get("vulnerabilityName") or "")
            desc = str(row.get("shortDescription") or "")
            action = str(row.get("requiredAction") or "")
            date_added = row.get("dateAdded")
            due_date = row.get("dueDate")
            ransomware = row.get("knownRansomwareCampaignUse")
            tuple_val = (vendor, product, name, date_added, desc, action, due_date, ransomware)
            count += 1
            if incremental and cve_id in existing_rows:
                if existing_rows[cve_id] == tuple_val:
                    unchanged += 1
                    continue
                updated += 1
            elif incremental:
                added += 1
            conn.execute(
                """
                INSERT OR REPLACE INTO kev_entries(
                    cve_id, vendor_project, product, vulnerability_name,
                    date_added, short_description, required_action,
                    due_date, known_ransomware, source_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cve_id, vendor, product, name, date_added, desc, action, due_date, ransomware, source_id),
            )
            _upsert_intel_fts(
                conn,
                "kev",
                cve_id,
                f"{cve_id} {name}".strip(),
                f"{vendor} {product} {desc} {action}".strip(),
                f"kev cisa {vendor} {product}".strip(),
            )
        _record_source(
            conn,
            source_id=source_id,
            source_type="kev",
            path=str(path),
            sha256=digest,
            size_bytes=len(raw),
            record_count=count,
            as_of=data.get("dateReleased"),
            version=str(data.get("catalogVersion") or ""),
        )
    return {
        "status": "ingested",
        "source_type": "kev",
        "source_id": source_id,
        "records": count,
        "added": added if incremental else count,
        "updated": updated,
        "unchanged": unchanged,
        "incremental": incremental,
        "sha256": digest,
    }


def ingest_epss(
    store: IntelStore,
    path: pathlib.Path,
    *,
    batch_size: int = 2000,
    incremental: bool = True,
) -> dict[str, Any]:
    """Ingiere un catálogo EPSS CSV o CSV.GZ en streaming (completo o incremental)."""
    conn = _require_conn(store)
    digest = _sha256_file(path)
    size_bytes = path.stat().st_size
    source_id = f"epss:{digest[:12]}"
    if incremental:
        existing_src = _source_already_ingested(conn, "epss", digest)
        if existing_src:
            return {
                "status": "unchanged",
                "source_type": "epss",
                "source_id": existing_src["source_id"],
                "records": existing_src["record_count"],
                "added": 0,
                "updated": 0,
                "unchanged": existing_src["record_count"],
                "incremental": True,
                "score_date": existing_src.get("as_of"),
                "sha256": digest,
            }
    score_date: str | None = None
    version: str | None = None
    count = 0
    added = 0
    updated = 0
    unchanged = 0
    batch: list[tuple[str, float, float, str | None, str]] = []

    def flush_epss_batch() -> None:
        nonlocal added, updated, unchanged
        if not batch:
            return
        if incremental:
            cves = [item[0] for item in batch]
            placeholders = ",".join("?" for _ in cves)
            existing = {
                r["cve_id"]: (float(r["epss_score"]), float(r["epss_percentile"]), r["score_date"])
                for r in conn.execute(
                    f"SELECT cve_id, epss_score, epss_percentile, score_date FROM epss_entries WHERE cve_id IN ({placeholders})",
                    cves,
                ).fetchall()
            }
            to_write: list[tuple[str, float, float, str | None, str]] = []
            for item in batch:
                cve_id, score, pct, sdate, _sid = item
                cur = existing.get(cve_id)
                if cur is None:
                    added += 1
                    to_write.append(item)
                elif cur == (score, pct, sdate):
                    unchanged += 1
                else:
                    updated += 1
                    to_write.append(item)
        else:
            to_write = list(batch)
            added += len(batch)
        if to_write:
            conn.executemany(
                """
                INSERT OR REPLACE INTO epss_entries(
                    cve_id, epss_score, epss_percentile, score_date, source_id
                ) VALUES (?, ?, ?, ?, ?)
                """,
                to_write,
            )
        batch.clear()

    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rt", encoding="utf-8-sig", newline="") as stream:
        first = stream.readline()
        if first.startswith("#"):
            version = first.strip()
            match = re.search(r"score_date\s*:\s*(\d{4}-\d{2}-\d{2})", version)
            if match:
                score_date = match.group(1)
            header = stream.readline().strip().split(",")
        else:
            header = first.strip().split(",")
        if header != ["cve", "epss", "percentile"]:
            raise ValueError("Columnas EPSS no reconocidas; se esperaba cve,epss,percentile.")
        reader = csv.reader(stream)
        with conn:
            for row in reader:
                if len(row) != 3:
                    continue
                cve_id = row[0].strip().upper()
                try:
                    score = float(row[1])
                    percentile = float(row[2])
                except ValueError:
                    continue
                batch.append((cve_id, score, percentile, score_date, source_id))
                count += 1
                if len(batch) >= batch_size:
                    flush_epss_batch()
            flush_epss_batch()
            _record_source(
                conn,
                source_id=source_id,
                source_type="epss",
                path=str(path),
                sha256=digest,
                size_bytes=size_bytes,
                record_count=count,
                as_of=score_date,
                version=version,
            )
    return {
        "status": "ingested",
        "source_type": "epss",
        "source_id": source_id,
        "records": count,
        "added": added,
        "updated": updated,
        "unchanged": unchanged,
        "incremental": incremental,
        "score_date": score_date,
        "sha256": digest,
    }


def _extract_nvd_cpes(cve_obj: dict[str, Any]) -> list[str]:
    cpes: list[str] = []
    for cfg in cve_obj.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                uri = match.get("criteria") or match.get("cpe23Uri")
                if uri and uri not in cpes:
                    cpes.append(str(uri))
    return cpes


def _extract_nvd_cwes(cve_obj: dict[str, Any]) -> list[str]:
    cwes: list[str] = []
    for weak in cve_obj.get("weaknesses", []) or []:
        for desc in weak.get("description", []) or []:
            val = desc.get("value")
            if val and val not in cwes:
                cwes.append(str(val))
    return cwes


def _extract_nvd_cvss(cve_obj: dict[str, Any]) -> tuple[float | None, str | None]:
    metrics = cve_obj.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key)
        if isinstance(items, list) and items:
            cvss_data = (items[0] or {}).get("cvssData") or {}
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            return (float(score) if score is not None else None, str(vector) if vector else None)
    return None, None


def ingest_nvd(store: IntelStore, path: pathlib.Path, *, incremental: bool = True) -> dict[str, Any]:
    """Ingiere NVD desde un JSON CVE API 2.0 o desde un ``nvd.sqlite`` local (completo o incremental)."""
    conn = _require_conn(store)
    raw_head = path.read_bytes()[:16]
    digest = _sha256_file(path)
    size_bytes = path.stat().st_size
    source_id = f"nvd:{digest[:12]}"
    if incremental:
        existing_src = _source_already_ingested(conn, "nvd", digest)
        if existing_src:
            return {
                "status": "unchanged",
                "source_type": "nvd",
                "source_id": existing_src["source_id"],
                "records": existing_src["record_count"],
                "added": 0,
                "updated": 0,
                "unchanged": existing_src["record_count"],
                "skipped_older": 0,
                "incremental": True,
                "sha256": digest,
            }
    count = 0
    added = 0
    updated = 0
    unchanged = 0
    skipped_older = 0
    as_of: str | None = None

    if raw_head.startswith(b"SQLite format 3\x00"):
        with contextlib.closing(_connect_ro(path)) as src:
            meta = dict(src.execute("SELECT name, value FROM metadata"))
            as_of = meta.get("as_of")
            existing_mod = (
                {
                    r["cve_id"]: r["last_modified"]
                    for r in conn.execute("SELECT cve_id, last_modified FROM nvd_entries").fetchall()
                }
                if incremental
                else {}
            )
            with conn:
                for cve_id, published, modified, status in src.execute(
                    "SELECT id, published, modified, status FROM cves"
                ):
                    cve_upper = str(cve_id).upper()
                    count += 1
                    if incremental and cve_upper in existing_mod:
                        prev_mod = str(existing_mod[cve_upper] or "")
                        cur_mod = str(modified or "")
                        if cur_mod == prev_mod:
                            unchanged += 1
                            continue
                        if prev_mod and cur_mod and cur_mod < prev_mod:
                            skipped_older += 1
                            continue
                        updated += 1
                    elif incremental:
                        added += 1
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO nvd_entries(
                            cve_id, published, last_modified, vuln_status,
                            description, cpe_list_json, cwe_list_json,
                            cvss_score, cvss_vector, source_id
                        ) VALUES (?, ?, ?, ?, '', '[]', '[]', NULL, NULL, ?)
                        """,
                        (cve_upper, published, modified, status, source_id),
                    )
                    _upsert_intel_fts(conn, "nvd", cve_upper, cve_upper, str(status or ""), "nvd cve")
                _record_source(conn, source_id, "nvd", str(path), digest, size_bytes, count, as_of=as_of, version="2.0-sqlite")
        return {
            "status": "ingested",
            "source_type": "nvd",
            "source_id": source_id,
            "records": count,
            "added": added if incremental else count,
            "updated": updated,
            "unchanged": unchanged,
            "skipped_older": skipped_older,
            "incremental": incremental,
            "sha256": digest,
        }

    data = json.loads(path.read_text(encoding="utf-8-sig"))
    as_of = data.get("timestamp")
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Archivo NVD JSON inválido: falta vulnerabilities[].")
    existing_mod_json = (
        {
            r["cve_id"]: (r["last_modified"], r["vuln_status"], r["cvss_score"])
            for r in conn.execute("SELECT cve_id, last_modified, vuln_status, cvss_score FROM nvd_entries").fetchall()
        }
        if incremental
        else {}
    )
    with conn:
        for row in vulns:
            cve_obj = (row or {}).get("cve") if isinstance(row, dict) else None
            if not isinstance(cve_obj, dict) or not cve_obj.get("id"):
                continue
            cve_id = str(cve_obj["id"]).upper()
            last_mod = cve_obj.get("lastModified")
            vuln_status = cve_obj.get("vulnStatus")
            score, vector = _extract_nvd_cvss(cve_obj)
            count += 1
            if incremental and cve_id in existing_mod_json:
                prev_mod, prev_status, prev_score = existing_mod_json[cve_id]
                if str(last_mod or "") == str(prev_mod or "") and vuln_status == prev_status and score == prev_score:
                    unchanged += 1
                    continue
                if prev_mod and last_mod and str(last_mod) < str(prev_mod):
                    skipped_older += 1
                    continue
                updated += 1
            elif incremental:
                added += 1
            descs = cve_obj.get("descriptions") or []
            desc_text = ""
            for d in descs:
                if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
                    desc_text = str(d["value"])
                    break
            if not desc_text and descs and isinstance(descs[0], dict):
                desc_text = str(descs[0].get("value") or "")
            cpes = _extract_nvd_cpes(cve_obj)
            cwes = _extract_nvd_cwes(cve_obj)
            conn.execute(
                """
                INSERT OR REPLACE INTO nvd_entries(
                    cve_id, published, last_modified, vuln_status,
                    description, cpe_list_json, cwe_list_json,
                    cvss_score, cvss_vector, source_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    cve_obj.get("published"),
                    last_mod,
                    vuln_status,
                    desc_text,
                    json.dumps(cpes, ensure_ascii=False),
                    json.dumps(cwes, ensure_ascii=False),
                    score,
                    vector,
                    source_id,
                ),
            )
            _upsert_intel_fts(
                conn,
                "nvd",
                cve_id,
                cve_id,
                f"{desc_text} {' '.join(cpes)}".strip(),
                f"nvd cve {' '.join(cwes)}".strip(),
            )
        _record_source(conn, source_id, "nvd", str(path), digest, size_bytes, count, as_of=as_of, version=str(data.get("version") or "2.0"))
    return {
        "status": "ingested",
        "source_type": "nvd",
        "source_id": source_id,
        "records": count,
        "added": added if incremental else count,
        "updated": updated,
        "unchanged": unchanged,
        "skipped_older": skipped_older,
        "incremental": incremental,
        "sha256": digest,
    }


def _iter_osv_advisories(path: pathlib.Path) -> tuple[list[dict[str, Any]], str, int]:
    advisories: list[dict[str, Any]] = []
    if path.is_dir():
        hashes: list[str] = []
        total_size = 0
        for item in sorted(path.rglob("*.json")):
            if not item.is_file() or item.is_symlink():
                continue
            raw = item.read_bytes()
            total_size += len(raw)
            hashes.append(_sha256_bytes(raw))
            obj = json.loads(raw.decode("utf-8-sig"))
            if isinstance(obj, dict) and obj.get("id"):
                advisories.append(obj)
            elif isinstance(obj, list):
                advisories.extend(e for e in obj if isinstance(e, dict) and e.get("id"))
        digest = _sha256_bytes("\n".join(hashes).encode("utf-8"))
        return advisories, digest, total_size
    raw = path.read_bytes()
    digest = _sha256_bytes(raw)
    obj = json.loads(raw.decode("utf-8-sig"))
    if isinstance(obj, dict) and obj.get("id"):
        advisories.append(obj)
    elif isinstance(obj, list):
        advisories.extend(e for e in obj if isinstance(e, dict) and e.get("id"))
    elif isinstance(obj, dict) and isinstance(obj.get("vulns"), list):
        advisories.extend(e for e in obj["vulns"] if isinstance(e, dict) and e.get("id"))
    return advisories, digest, len(raw)


def ingest_osv(store: IntelStore, path: pathlib.Path, *, incremental: bool = True) -> dict[str, Any]:
    """Ingiere advisories OSV (archivo JSON único, lista o directorio de JSON; completo o incremental)."""
    conn = _require_conn(store)
    advisories, digest, size_bytes = _iter_osv_advisories(path)
    source_id = f"osv:{digest[:12]}"
    if incremental:
        existing_src = _source_already_ingested(conn, "osv", digest)
        if existing_src:
            return {
                "status": "unchanged",
                "source_type": "osv",
                "source_id": existing_src["source_id"],
                "records": existing_src["record_count"],
                "added": 0,
                "updated": 0,
                "unchanged": existing_src["record_count"],
                "skipped_older": 0,
                "incremental": True,
                "sha256": digest,
            }
    existing_osv = (
        {
            r["osv_id"]: (r["modified"], r["summary"])
            for r in conn.execute("SELECT osv_id, modified, summary FROM osv_entries").fetchall()
        }
        if incremental
        else {}
    )
    count = 0
    added = 0
    updated = 0
    unchanged = 0
    skipped_older = 0
    with conn:
        for adv in advisories:
            osv_id = str(adv["id"])
            modified = adv.get("modified")
            summary = str(adv.get("summary") or "")
            count += 1
            if incremental and osv_id in existing_osv:
                prev_mod, prev_sum = existing_osv[osv_id]
                if str(modified or "") == str(prev_mod or "") and summary == (prev_sum or ""):
                    unchanged += 1
                    continue
                if prev_mod and modified and str(modified) < str(prev_mod):
                    skipped_older += 1
                    continue
                updated += 1
            elif incremental:
                added += 1
            aliases = [str(a) for a in (adv.get("aliases") or []) if a]
            details = str(adv.get("details") or "")
            ecosystems: list[str] = []
            packages: list[str] = []
            for aff in adv.get("affected") or []:
                pkg = (aff or {}).get("package") or {}
                eco = pkg.get("ecosystem")
                name = pkg.get("name")
                if eco and eco not in ecosystems:
                    ecosystems.append(str(eco))
                if name and name not in packages:
                    packages.append(str(name))
            conn.execute(
                """
                INSERT OR REPLACE INTO osv_entries(
                    osv_id, aliases_json, summary, details,
                    ecosystems_json, packages_json, severity_json, modified, source_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    osv_id,
                    json.dumps(aliases, ensure_ascii=False),
                    summary,
                    details,
                    json.dumps(ecosystems, ensure_ascii=False),
                    json.dumps(packages, ensure_ascii=False),
                    json.dumps(adv.get("severity") or [], ensure_ascii=False),
                    modified,
                    source_id,
                ),
            )
            for alias in aliases:
                if alias.upper().startswith("CVE-"):
                    conn.execute(
                        "INSERT OR IGNORE INTO osv_cve_map(cve_id, osv_id) VALUES (?, ?)",
                        (alias.upper(), osv_id),
                    )
            _upsert_intel_fts(
                conn,
                "osv",
                osv_id,
                f"{osv_id} {summary}".strip(),
                f"{details} {' '.join(packages)} {' '.join(aliases)}".strip(),
                f"osv {' '.join(ecosystems)}".strip(),
            )
        _record_source(conn, source_id, "osv", str(path), digest, size_bytes, count)
    return {
        "status": "ingested",
        "source_type": "osv",
        "source_id": source_id,
        "records": count,
        "added": added if incremental else count,
        "updated": updated,
        "unchanged": unchanged,
        "skipped_older": skipped_older,
        "incremental": incremental,
        "sha256": digest,
    }


def _attack_external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"]).upper()
    return None


def _attack_tactics(obj: dict[str, Any]) -> list[str]:
    tactics: list[str] = []
    for phase in obj.get("kill_chain_phases") or []:
        if isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name"):
            tactics.append(str(phase["phase_name"]))
    return tactics


def ingest_stix(store: IntelStore, path: pathlib.Path, *, incremental: bool = True) -> dict[str, Any]:
    """Ingiere un bundle STIX 2.1 de MITRE ATT&CK (Enterprise, Mobile o ICS; completo o incremental)."""
    conn = _require_conn(store)
    raw = path.read_bytes()
    digest = _sha256_bytes(raw)
    source_id = f"stix:{digest[:12]}"
    if incremental:
        existing_src = _source_already_ingested(conn, "stix", digest)
        if existing_src:
            return {
                "status": "unchanged",
                "source_type": "stix",
                "source_id": existing_src["source_id"],
                "objects": 0,
                "relationships": 0,
                "added": 0,
                "updated": 0,
                "unchanged": existing_src["record_count"],
                "incremental": True,
                "sha256": digest,
            }
    bundle = json.loads(raw.decode("utf-8-sig"))
    objects = bundle.get("objects")
    if bundle.get("type") != "bundle" or not isinstance(objects, list):
        raise ValueError("El archivo no es un bundle STIX 2.1 válido.")
    existing_objs = (
        {
            r["stix_id"]: (r["name"], r["revoked"], r["deprecated"])
            for r in conn.execute("SELECT stix_id, name, revoked, deprecated FROM attack_objects").fetchall()
        }
        if incremental
        else {}
    )
    existing_rels = (
        {
            (r["source_ref"], r["target_ref"], r["relationship_type"]): r["revoked"]
            for r in conn.execute("SELECT source_ref, target_ref, relationship_type, revoked FROM attack_relations").fetchall()
        }
        if incremental
        else {}
    )
    object_count = 0
    rel_count = 0
    added = 0
    updated = 0
    unchanged = 0
    tracked_types = {"attack-pattern", "intrusion-set", "malware", "tool", "x-mitre-tactic"}

    with conn:
        for obj in objects:
            if not isinstance(obj, dict):
                continue
            obj_type = str(obj.get("type") or "")
            stix_id = str(obj.get("id") or "")
            if not stix_id:
                continue
            revoked = 1 if obj.get("revoked") else 0
            deprecated = 1 if obj.get("x_mitre_deprecated") else 0
            if obj_type == "relationship":
                rel_type = str(obj.get("relationship_type") or "")
                src_ref = str(obj.get("source_ref") or "")
                dst_ref = str(obj.get("target_ref") or "")
                if rel_type and src_ref and dst_ref:
                    rel_key = (src_ref, dst_ref, rel_type)
                    rel_count += 1
                    if incremental and rel_key in existing_rels:
                        if existing_rels[rel_key] == revoked:
                            unchanged += 1
                            continue
                        updated += 1
                    elif incremental:
                        added += 1
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO attack_relations(
                            source_ref, target_ref, relationship_type, revoked
                        ) VALUES (?, ?, ?, ?)
                        """,
                        (src_ref, dst_ref, rel_type, revoked),
                    )
                continue
            if obj_type not in tracked_types:
                continue
            ext_id = _attack_external_id(obj)
            name = str(obj.get("name") or "")
            object_count += 1
            if incremental and stix_id in existing_objs:
                if existing_objs[stix_id] == (name, revoked, deprecated):
                    unchanged += 1
                    continue
                updated += 1
            elif incremental:
                added += 1
            desc = str(obj.get("description") or "")
            aliases = [str(a) for a in (obj.get("aliases") or []) if a]
            tactics = _attack_tactics(obj)
            conn.execute(
                """
                INSERT OR REPLACE INTO attack_objects(
                    stix_id, object_type, external_id, name, description,
                    aliases_json, tactics_json, revoked, deprecated, bundle_sha256, source_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stix_id,
                    obj_type,
                    ext_id,
                    name,
                    desc,
                    json.dumps(aliases, ensure_ascii=False),
                    json.dumps(tactics, ensure_ascii=False),
                    revoked,
                    deprecated,
                    digest,
                    source_id,
                ),
            )
            entity_id = ext_id or stix_id
            _upsert_intel_fts(
                conn,
                "attack",
                entity_id,
                f"{entity_id} {name}".strip(),
                f"{desc} {' '.join(aliases)}".strip(),
                f"mitre-attack {obj_type} {' '.join(tactics)}".strip(),
            )
        _record_source(conn, source_id, "stix", str(path), digest, len(raw), object_count + rel_count, version="STIX 2.1")
    return {
        "status": "ingested",
        "source_type": "stix",
        "source_id": source_id,
        "objects": object_count,
        "relationships": rel_count,
        "added": added if incremental else object_count + rel_count,
        "updated": updated,
        "unchanged": unchanged,
        "incremental": incremental,
        "sha256": digest,
    }


def store_status(store: IntelStore) -> dict[str, Any]:
    """Devuelve resumen de conteos y fuentes del almacén SQLite + FTS5."""
    conn = _require_conn(store)
    meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
    counts = {
        "inventory_items": conn.execute("SELECT COUNT(*) FROM inventory_items").fetchone()[0],
        "kev_entries": conn.execute("SELECT COUNT(*) FROM kev_entries").fetchone()[0],
        "epss_entries": conn.execute("SELECT COUNT(*) FROM epss_entries").fetchone()[0],
        "nvd_entries": conn.execute("SELECT COUNT(*) FROM nvd_entries").fetchone()[0],
        "osv_entries": conn.execute("SELECT COUNT(*) FROM osv_entries").fetchone()[0],
        "attack_objects": conn.execute("SELECT COUNT(*) FROM attack_objects").fetchone()[0],
        "attack_relations": conn.execute("SELECT COUNT(*) FROM attack_relations").fetchone()[0],
        "intel_fts": conn.execute("SELECT COUNT(*) FROM intel_fts").fetchone()[0],
    }
    sources = [dict(row) for row in conn.execute("SELECT * FROM sources ORDER BY indexed_at DESC").fetchall()]
    return {
        "status": "ready",
        "engine": "sqlite-fts5",
        "fts5_available": True,
        "schema_version": meta.get("schema_version", SCHEMA_VERSION),
        "updated_at": meta.get("updated_at"),
        "db_path": str(store.path),
        "encrypted_at_rest": store._was_encrypted or store.encrypt_on_save,
        "counts": counts,
        "sources": sources,
        "network_used": False,
    }


def _lookup_cve(conn: sqlite3.Connection, cve_id: str) -> dict[str, Any]:
    cve = cve_id.upper()
    kev_row = conn.execute("SELECT * FROM kev_entries WHERE cve_id = ?", (cve,)).fetchone()
    epss_row = conn.execute("SELECT * FROM epss_entries WHERE cve_id = ?", (cve,)).fetchone()
    nvd_row = conn.execute("SELECT * FROM nvd_entries WHERE cve_id = ?", (cve,)).fetchone()
    osv_rows = conn.execute(
        """
        SELECT o.* FROM osv_cve_map m
        JOIN osv_entries o ON o.osv_id = m.osv_id
        WHERE m.cve_id = ?
        ORDER BY o.osv_id
        """,
        (cve,),
    ).fetchall()
    inv_rows = conn.execute(
        """
        SELECT i.relative_path, i.absolute_path, i.sha256, i.modified_utc
        FROM inventory_fts f
        JOIN inventory_items i ON i.id = f.rowid
        WHERE inventory_fts MATCH ?
        LIMIT 25
        """,
        (_sanitize_fts_query(cve),),
    ).fetchall()

    nvd_data = None
    if nvd_row:
        nvd_data = dict(nvd_row)
        nvd_data["cpes"] = json.loads(nvd_data.pop("cpe_list_json", "[]"))
        nvd_data["cwes"] = json.loads(nvd_data.pop("cwe_list_json", "[]"))

    osv_list = []
    for row in osv_rows:
        item = dict(row)
        item["aliases"] = json.loads(item.pop("aliases_json", "[]"))
        item["ecosystems"] = json.loads(item.pop("ecosystems_json", "[]"))
        item["packages"] = json.loads(item.pop("packages_json", "[]"))
        item["severity"] = json.loads(item.pop("severity_json", "[]"))
        osv_list.append(item)

    return {
        "lookup_type": "cve",
        "query": cve,
        "kev": dict(kev_row) if kev_row else None,
        "epss": dict(epss_row) if epss_row else None,
        "nvd": nvd_data,
        "osv": osv_list,
        "inventory_mentions": [dict(r) for r in inv_rows],
        "found": any([kev_row, epss_row, nvd_row, osv_rows, inv_rows]),
        "network_used": False,
    }


def _lookup_attack(conn: sqlite3.Connection, external_id: str) -> dict[str, Any]:
    ext = external_id.upper()
    row = conn.execute(
        "SELECT * FROM attack_objects WHERE external_id = ? ORDER BY revoked ASC LIMIT 1",
        (ext,),
    ).fetchone()
    if not row:
        return {"lookup_type": "attack", "query": ext, "object": None, "related": [], "found": False, "network_used": False}
    obj = dict(row)
    obj["aliases"] = json.loads(obj.pop("aliases_json", "[]"))
    obj["tactics"] = json.loads(obj.pop("tactics_json", "[]"))
    related_rows = conn.execute(
        """
        SELECT r.relationship_type, r.source_ref, r.target_ref,
               o.external_id, o.name, o.object_type
        FROM attack_relations r
        JOIN attack_objects o ON (
            (r.source_ref = ? AND o.stix_id = r.target_ref) OR
            (r.target_ref = ? AND o.stix_id = r.source_ref)
        )
        WHERE r.revoked = 0 AND o.revoked = 0
        ORDER BY o.external_id, o.name
        LIMIT 100
        """,
        (row["stix_id"], row["stix_id"]),
    ).fetchall()
    return {
        "lookup_type": "attack",
        "query": ext,
        "object": obj,
        "related": [dict(r) for r in related_rows],
        "found": True,
        "network_used": False,
    }


def _lookup_osv(conn: sqlite3.Connection, osv_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM osv_entries WHERE UPPER(osv_id) = ?", (osv_id.upper(),)).fetchone()
    if not row:
        return {"lookup_type": "osv", "query": osv_id, "advisory": None, "found": False, "network_used": False}
    item = dict(row)
    item["aliases"] = json.loads(item.pop("aliases_json", "[]"))
    item["ecosystems"] = json.loads(item.pop("ecosystems_json", "[]"))
    item["packages"] = json.loads(item.pop("packages_json", "[]"))
    item["severity"] = json.loads(item.pop("severity_json", "[]"))
    return {"lookup_type": "osv", "query": osv_id, "advisory": item, "found": True, "network_used": False}


def _lookup_cpe(conn: sqlite3.Connection, cpe: str, limit: int) -> dict[str, Any]:
    rows = conn.execute(
        """
        SELECT cve_id, published, last_modified, vuln_status, description, cvss_score, cvss_vector
        FROM nvd_entries
        WHERE cpe_list_json LIKE ?
        ORDER BY cvss_score DESC
        LIMIT ?
        """,
        (f"%{cpe}%", limit),
    ).fetchall()
    return {
        "lookup_type": "cpe",
        "query": cpe,
        "count": len(rows),
        "cves": [dict(r) for r in rows],
        "found": bool(rows),
        "network_used": False,
    }


def lookup_indicator(store: IntelStore, query: str, *, limit: int = 25) -> dict[str, Any]:
    """Consulta cruzada rápida por CVE, CPE, técnica/grupo ATT&CK, OSV o texto libre (FTS5)."""
    conn = _require_conn(store)
    cleaned = query.strip()
    if not cleaned:
        raise ValueError("La consulta no puede estar vacía.")
    if CVE_RE.fullmatch(cleaned):
        return _lookup_cve(conn, cleaned)
    if ATTACK_ID_RE.fullmatch(cleaned):
        return _lookup_attack(conn, cleaned)
    if OSV_ID_RE.fullmatch(cleaned):
        return _lookup_osv(conn, cleaned)
    if CPE_RE.match(cleaned):
        return _lookup_cpe(conn, cleaned, limit)

    fts_query = _sanitize_fts_query(cleaned)
    intel_rows = conn.execute(
        """
        SELECT entity_type, entity_id, title,
               snippet(intel_fts, 3, '[', ']', '…', 20) AS snippet,
               tags
        FROM intel_fts
        WHERE intel_fts MATCH ?
        ORDER BY bm25(intel_fts)
        LIMIT ?
        """,
        (fts_query, limit),
    ).fetchall()
    inv_rows = conn.execute(
        """
        SELECT i.relative_path, i.absolute_path, i.sha256, i.modified_utc,
               snippet(inventory_fts, 1, '[', ']', '…', 20) AS snippet
        FROM inventory_fts f
        JOIN inventory_items i ON i.id = f.rowid
        WHERE inventory_fts MATCH ?
        ORDER BY bm25(inventory_fts)
        LIMIT ?
        """,
        (fts_query, limit),
    ).fetchall()
    return {
        "lookup_type": "fts",
        "query": cleaned,
        "intel_matches": [dict(r) for r in intel_rows],
        "inventory_matches": [dict(r) for r in inv_rows],
        "found": bool(intel_rows or inv_rows),
        "engine": "sqlite-fts5",
        "network_used": False,
    }


REFRESH_SOURCE_TYPES: tuple[str, ...] = ("kev", "epss", "nvd", "osv", "stix")

_REFRESH_INGESTORS = {
    "kev": ingest_kev,
    "epss": ingest_epss,
    "nvd": ingest_nvd,
    "osv": ingest_osv,
    "stix": ingest_stix,
}


def _count_catalog_records(source_type: str, path: pathlib.Path) -> tuple[int | None, str | None]:
    """Inspección ligera de un catálogo candidato para contar registros y detectar as_of sin ingerir."""
    if source_type == "kev":
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise ValueError("Catálogo KEV inválido: falta vulnerabilities[].")
        return len(vulns), data.get("dateReleased")
    if source_type == "epss":
        score_date: str | None = None
        count = 0
        opener = gzip.open if path.suffix.lower() == ".gz" else open
        with opener(path, "rt", encoding="utf-8-sig", newline="") as stream:
            first = stream.readline()
            if first.startswith("#"):
                match = re.search(r"score_date\s*:\s*(\d{4}-\d{2}-\d{2})", first)
                if match:
                    score_date = match.group(1)
                header = stream.readline().strip().split(",")
            else:
                header = first.strip().split(",")
            if header != ["cve", "epss", "percentile"]:
                raise ValueError("Columnas EPSS no reconocidas; se esperaba cve,epss,percentile.")
            for line in stream:
                if line.strip():
                    count += 1
        return count, score_date
    if source_type == "nvd":
        head = path.read_bytes()[:16]
        if head.startswith(b"SQLite format 3\x00"):
            with contextlib.closing(_connect_ro(path)) as src:
                meta = dict(src.execute("SELECT name, value FROM metadata"))
                count = int(src.execute("SELECT COUNT(*) FROM cves").fetchone()[0])
                return count, meta.get("as_of")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise ValueError("Archivo NVD JSON inválido: falta vulnerabilities[].")
        return len(vulns), data.get("timestamp")
    if source_type == "osv":
        advisories, _digest, _size = _iter_osv_advisories(path)
        return len(advisories), None
    if source_type == "stix":
        bundle = json.loads(path.read_text(encoding="utf-8-sig"))
        objects = bundle.get("objects")
        if bundle.get("type") != "bundle" or not isinstance(objects, list):
            raise ValueError("El archivo no es un bundle STIX 2.1 válido.")
        return len(objects), None
    raise ValueError(f"Tipo de catálogo no soportado para refresh: {source_type}")


def discover_catalog_files(catalog_dir: pathlib.Path) -> dict[str, pathlib.Path]:
    """Descubre copias locales de KEV, EPSS, NVD, OSV o STIX 2.1 dentro de un directorio.

    Busca primero en ``catalog_dir``. Si no encuentra archivos directamente y existen
    subdirectorios ``snapshot-*`` (estructura de ``inventario/biblioteca``), selecciona el
    snapshot más reciente. Como último respaldo, busca de forma recursiva ignorando symlinks.
    """
    if not catalog_dir.is_dir():
        raise ValueError(f"El directorio de catálogos no existe: {catalog_dir}")
    patterns: dict[str, tuple[str, ...]] = {
        "kev": ("*kev*.json", "*known_exploited*.json"),
        "epss": ("*epss*.csv.gz", "*epss*.csv"),
        "nvd": ("*nvd*.json", "*nvd*.sqlite"),
        "osv": ("*osv*.json", "*ghsa*.json"),
        "stix": ("*stix*.json", "*enterprise-attack*.json", "*ics-attack*.json", "*mobile-attack*.json"),
    }

    def _scan(target: pathlib.Path, *, recursive: bool = False) -> dict[str, pathlib.Path]:
        found: dict[str, pathlib.Path] = {}
        for source_type, globs in patterns.items():
            for pattern in globs:
                iterator = target.rglob(pattern) if recursive else target.glob(pattern)
                matches = sorted(p for p in iterator if p.is_file() and not p.is_symlink())
                if matches:
                    found[source_type] = matches[0]
                    break
        return found

    direct = _scan(catalog_dir, recursive=False)
    if direct:
        return direct

    snapshots = sorted(
        (p for p in catalog_dir.iterdir() if p.is_dir() and not p.is_symlink() and p.name.startswith("snapshot-")),
        key=lambda p: p.name,
        reverse=True,
    )
    for snapshot in snapshots:
        in_snapshot = _scan(snapshot, recursive=False)
        if in_snapshot:
            return in_snapshot

    return _scan(catalog_dir, recursive=True)


def _current_sources_by_type(db_path: pathlib.Path, passphrase: str | None) -> dict[str, dict[str, Any]]:
    if not db_path.is_file():
        return {}
    with IntelStore(db_path, passphrase=passphrase, read_only=True) as store:
        conn = _require_conn(store)
        rows = conn.execute("SELECT * FROM sources ORDER BY indexed_at DESC").fetchall()
    by_type: dict[str, dict[str, Any]] = {}
    for row in rows:
        item = dict(row)
        stype = str(item.get("source_type") or "")
        if stype and stype not in by_type:
            by_type[stype] = item
    return by_type


def refresh_catalogs(
    db_path: pathlib.Path,
    candidates: dict[str, pathlib.Path],
    *,
    dry_run: bool = True,
    incremental: bool = True,
    passphrase: str | None = None,
    encrypt_on_save: bool = False,
) -> dict[str, Any]:
    """Previsualiza (--dry-run) o aplica actualizaciones locales (incrementales o completas) de KEV, EPSS, NVD, OSV y STIX 2.1."""
    invalid_types = [stype for stype in candidates if stype not in REFRESH_SOURCE_TYPES]
    if invalid_types:
        raise ValueError(f"Tipos de catálogo no soportados: {', '.join(sorted(invalid_types))}")

    current_map = _current_sources_by_type(db_path, passphrase)
    plan: list[dict[str, Any]] = []
    summary = {"new": 0, "update": 0, "unchanged": 0, "missing": 0, "invalid": 0}

    for source_type in REFRESH_SOURCE_TYPES:
        if source_type not in candidates:
            continue
        candidate_path = candidates[source_type]
        current = current_map.get(source_type)
        entry: dict[str, Any] = {
            "source_type": source_type,
            "path": candidate_path.as_posix(),
            "exists": candidate_path.is_file(),
            "size_bytes": None,
            "sha256": None,
            "planned_records": None,
            "planned_as_of": None,
            "current_sha256": current.get("sha256") if current else None,
            "current_size_bytes": current.get("size_bytes") if current else None,
            "current_records": current.get("record_count") if current else None,
            "current_as_of": current.get("as_of") if current else None,
            "size_delta_bytes": None,
            "action": "missing",
            "error": None,
        }
        if not candidate_path.is_file():
            summary["missing"] += 1
            plan.append(entry)
            continue

        size_bytes = candidate_path.stat().st_size
        digest = _sha256_file(candidate_path)
        entry["size_bytes"] = size_bytes
        entry["sha256"] = digest
        if current and isinstance(current.get("size_bytes"), int):
            entry["size_delta_bytes"] = size_bytes - int(current["size_bytes"])

        try:
            planned_records, planned_as_of = _count_catalog_records(source_type, candidate_path)
            entry["planned_records"] = planned_records
            entry["planned_as_of"] = planned_as_of
        except (OSError, ValueError, sqlite3.Error, json.JSONDecodeError) as exc:
            entry["action"] = "invalid"
            entry["error"] = str(exc)
            summary["invalid"] += 1
            plan.append(entry)
            continue

        if current is None:
            entry["action"] = "new"
            summary["new"] += 1
        elif incremental and current.get("sha256") == digest:
            entry["action"] = "unchanged"
            summary["unchanged"] += 1
        else:
            entry["action"] = "update"
            summary["update"] += 1
        plan.append(entry)

    applied_results: list[dict[str, Any]] = []
    if not dry_run:
        to_apply = [item for item in plan if item["action"] in {"new", "update"}]
        if to_apply:
            with IntelStore(db_path, passphrase=passphrase, encrypt_on_save=encrypt_on_save) as store:
                for item in to_apply:
                    ingestor = _REFRESH_INGESTORS[item["source_type"]]
                    applied_results.append(ingestor(store, pathlib.Path(item["path"]), incremental=incremental))

    return {
        "status": "dry-run" if dry_run else "refreshed",
        "dry_run": dry_run,
        "incremental": incremental,
        "applied": bool(applied_results) if not dry_run else False,
        "db_path": db_path.as_posix(),
        "summary": summary,
        "changes": plan,
        "results": applied_results,
        "network_used": False,
    }


def _cvss_severity(score: float) -> str:
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _cvss_version_from_vector(vector: str) -> str | None:
    if vector.upper().startswith("CVSS:4.0/"):
        return "4.0"
    if vector.upper().startswith("CVSS:3.1/"):
        return "3.1"
    return None


def _extract_finding_text(finding: dict[str, Any]) -> str:
    parts = [str(finding.get("title") or "")]
    for field in ("facts", "aliases", "inferences"):
        vals = finding.get(field)
        if isinstance(vals, list):
            parts.extend(str(v) for v in vals if v)
    return " ".join(parts)


def enrich_assessment(
    store: IntelStore,
    doc: dict[str, Any],
    *,
    overwrite: bool = False,
    source_id: str = "SRC-LOTO-INTEL",
) -> dict[str, Any]:
    """Correlaciona automáticamente los hallazgos de un assessment 1.1 contra SQLite/FTS5 local."""
    conn = _require_conn(store)
    now_iso = _utc_now()
    kev_total = int(conn.execute("SELECT COUNT(*) FROM kev_entries").fetchone()[0])

    findings = doc.get("findings") or []
    findings_enriched = 0
    kev_hits = 0
    epss_hits = 0
    nvd_hits = 0
    osv_hits = 0
    attack_hits = 0

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        meta = finding.setdefault("vulnerability_metadata", {})
        reporting = finding.setdefault("reporting", {})
        cve_obj = meta.setdefault("cve", {"status": "not_determined", "ids": [], "source_refs": [], "rationale": "Sin CVE."})
        cwe_obj = meta.setdefault("cwe", {"status": "not_determined", "ids": [], "source_refs": [], "rationale": "Sin CWE."})
        cvss_obj = meta.setdefault("cvss", {"status": "not_determined", "version": None, "base_score": None, "vector": None, "severity": None, "source_ref": None, "assessed_at": None, "rationale": "Sin CVSS."})
        epss_obj = meta.setdefault("epss", {"status": "not_determined", "score": None, "percentile": None, "as_of": None, "source_ref": None, "rationale": "Sin EPSS."})
        kev_obj = meta.setdefault("kev", {"status": "not_checked", "date_added": None, "due_date": None, "due_date_status": "not_determined", "due_date_rationale": "Sin consulta KEV.", "known_ransomware_campaign_use": None, "checked_at": None, "source_ref": None, "rationale": "Sin consulta KEV."})

        finding_text = _extract_finding_text(finding)
        cves: list[str] = [str(c).upper() for c in (cve_obj.get("ids") or []) if c]
        if not cves:
            for match in CVE_RE.findall(finding_text):
                cid = match.upper()
                if cid not in cves:
                    cves.append(cid)
            if cves:
                cve_obj["status"] = "identified"
                cve_obj["ids"] = cves
                refs = list(cve_obj.get("source_refs") or [])
                if source_id not in refs:
                    refs.append(source_id)
                cve_obj["source_refs"] = refs
                cve_obj["rationale"] = "CVE identificado en el hallazgo y correlacionado localmente con loto intel."

        touched = False
        best_kev: dict[str, Any] | None = None
        best_epss: dict[str, Any] | None = None
        best_nvd: dict[str, Any] | None = None
        matched_osv: list[str] = []
        matched_cwes: list[str] = list(cwe_obj.get("ids") or [])

        for cve in cves:
            info = _lookup_cve(conn, cve)
            if info["kev"] and best_kev is None:
                best_kev = info["kev"]
            if info["epss"]:
                if best_epss is None or float(info["epss"]["epss_score"]) > float(best_epss["epss_score"]):
                    best_epss = info["epss"]
            if info["nvd"]:
                if best_nvd is None or (info["nvd"].get("cvss_score") or 0) > (best_nvd.get("cvss_score") or 0):
                    best_nvd = info["nvd"]
                for cwe_val in info["nvd"].get("cwes") or []:
                    cwe_norm = str(cwe_val).upper()
                    if cwe_norm.startswith("CWE-") and cwe_norm not in matched_cwes:
                        matched_cwes.append(cwe_norm)
            for osv_item in info["osv"] or []:
                oid = str(osv_item.get("osv_id") or "")
                if oid and oid not in matched_osv:
                    matched_osv.append(oid)

        # Fallback: buscar IDs OSV explícitos en el texto
        for osv_match in OSV_ID_RE.findall(finding_text):
            o_row = _lookup_osv(conn, osv_match)
            if o_row.get("found") and o_row.get("advisory"):
                oid = str(o_row["advisory"]["osv_id"])
                if oid not in matched_osv:
                    matched_osv.append(oid)

        # KEV enrichment
        if best_kev and (overwrite or kev_obj.get("status") != "listed"):
            due = best_kev.get("due_date")
            ransom_raw = str(best_kev.get("known_ransomware") or "").strip().lower()
            ransom_bool = True if ransom_raw == "known" else False if ransom_raw in {"no", "false"} else None
            kev_obj.update({
                "status": "listed",
                "date_added": best_kev.get("date_added"),
                "due_date": due if due else None,
                "due_date_status": "available" if due else "not_provided",
                "due_date_rationale": "Fecha límite obtenida del catálogo local CISA KEV." if due else "El registro local KEV no incluye due_date.",
                "known_ransomware_campaign_use": ransom_bool,
                "checked_at": now_iso,
                "source_ref": source_id,
                "rationale": f"Confirmado en catálogo local CISA KEV ({best_kev.get('cve_id')}).",
            })
            exp_intel = reporting.get("exploit_intelligence")
            if isinstance(exp_intel, dict):
                exp_intel["status"] = "assessed"
                exp_intel["active_campaign"] = "confirmed"
                refs = list(exp_intel.get("source_refs") or [])
                if source_id not in refs:
                    refs.append(source_id)
                exp_intel["source_refs"] = refs
                exp_intel["rationale"] = f"Explotación activa confirmada en catálogo local CISA KEV ({best_kev.get('cve_id')})."
            kev_hits += 1
            touched = True
        elif cves and kev_total > 0 and kev_obj.get("status") == "not_checked":
            kev_obj.update({
                "status": "not_listed",
                "date_added": None,
                "due_date": None,
                "due_date_status": "not_determined",
                "due_date_rationale": "No listado en la copia local de CISA KEV.",
                "known_ransomware_campaign_use": None,
                "checked_at": now_iso,
                "source_ref": source_id,
                "rationale": "Consultado contra catálogo local CISA KEV sin coincidencias.",
            })
            touched = True

        # EPSS enrichment
        if best_epss and (overwrite or epss_obj.get("status") != "scored"):
            score_date = best_epss.get("score_date") or datetime.now(timezone.utc).date().isoformat()
            epss_obj.update({
                "status": "scored",
                "score": float(best_epss["epss_score"]),
                "percentile": float(best_epss["epss_percentile"]),
                "as_of": score_date,
                "source_ref": source_id,
                "rationale": f"EPSS correlacionado localmente para {best_epss.get('cve_id')} desde SQLite.",
            })
            epss_hits += 1
            touched = True

        # NVD enrichment (CVSS + CWE)
        if best_nvd:
            nvd_hits += 1
            score = best_nvd.get("cvss_score")
            vector = best_nvd.get("cvss_vector")
            ver = _cvss_version_from_vector(str(vector or ""))
            if score is not None and vector and ver and (overwrite or cvss_obj.get("status") != "scored"):
                cvss_obj.update({
                    "status": "scored",
                    "version": ver,
                    "base_score": float(score),
                    "vector": str(vector),
                    "severity": _cvss_severity(float(score)),
                    "source_ref": source_id,
                    "assessed_at": now_iso,
                    "rationale": f"CVSS v{ver} correlacionado localmente desde índice NVD ({best_nvd.get('cve_id')}).",
                })
                touched = True
            if matched_cwes and (overwrite or cwe_obj.get("status") != "identified"):
                cwe_obj["status"] = "identified"
                cwe_obj["ids"] = matched_cwes
                refs = list(cwe_obj.get("source_refs") or [])
                if source_id not in refs:
                    refs.append(source_id)
                cwe_obj["source_refs"] = refs
                cwe_obj["rationale"] = "CWE correlacionado localmente desde índice NVD."
                touched = True

        # OSV advisory references (kept in evidence limitations to remain 100% schema 1.1 compliant)
        if matched_osv:
            osv_hits += 1
            ev = reporting.get("evidence")
            if isinstance(ev, dict):
                lims = list(ev.get("limitations") or [])
                note = f"Advisories OSV correlacionados localmente: {', '.join(matched_osv[:10])}."
                if note not in lims:
                    lims.append(note)
                ev["limitations"] = lims
            touched = True

        # ATT&CK STIX 2.1 correlation (only explicit technique IDs present in text or existing mappings)
        attack_obj = reporting.get("attack_mapping")
        if isinstance(attack_obj, dict):
            existing_mappings = list(attack_obj.get("mappings") or [])
            mapped_ids = {
                str(m.get("subtechnique_id") or m.get("technique_id") or "").upper()
                for m in existing_mappings
                if isinstance(m, dict)
            }
            for tech_match in ATTACK_ID_RE.findall(finding_text):
                ext_id = tech_match.upper()
                if not ext_id.startswith("T") or ext_id in mapped_ids:
                    continue
                att_info = _lookup_attack(conn, ext_id)
                if att_info.get("found") and att_info.get("object"):
                    obj = att_info["object"]
                    base_tid = ext_id.split(".")[0]
                    sub_tid = ext_id if "." in ext_id else None
                    tactics = obj.get("tactics") or []
                    existing_mappings.append({
                        "tactic_id": None,
                        "tactic": str(tactics[0]) if tactics else None,
                        "technique_id": base_tid,
                        "subtechnique_id": sub_tid,
                        "technique": str(obj.get("name") or ext_id),
                        "source_ref": source_id,
                        "confidence": "medium",
                    })
                    mapped_ids.add(ext_id)
                    attack_hits += 1
                    touched = True
            if existing_mappings:
                attack_obj["status"] = "mapped"
                attack_obj["mappings"] = existing_mappings
                attack_obj["rationale"] = "Técnicas ATT&CK correlacionadas localmente contra bundle STIX 2.1."

        # Sync risk_adjustment signals
        risk_adj = reporting.get("risk_adjustment")
        if isinstance(risk_adj, dict) and touched:
            if cvss_obj.get("status") == "scored":
                risk_adj["cvss_base_score"] = cvss_obj.get("base_score")
            if epss_obj.get("status") == "scored":
                risk_adj["epss_score"] = epss_obj.get("score")
            if kev_obj.get("status") in {"listed", "not_listed"}:
                risk_adj["kev_status"] = kev_obj.get("status")

        if touched:
            refs = list(finding.get("source_refs") or [])
            if source_id not in refs:
                refs.append(source_id)
            finding["source_refs"] = refs
            findings_enriched += 1

    # Registrar fuente de inteligencia local en doc["sources"]
    if findings_enriched > 0:
        sources = doc.setdefault("sources", [])
        if isinstance(sources, list) and not any(isinstance(s, dict) and s.get("source_id") == source_id for s in sources):
            sources.append({
                "source_id": source_id,
                "title": "Almacén local Loto Intel (SQLite + FTS5)",
                "publisher": "Índice local offline",
                "source_type": "local",
                "url": f"local:intel/{store.path.name}",
                "published_at": None,
                "updated_at": None,
                "consulted_at": now_iso,
                "sha256": None,
                "confidence": "medium",
                "notes": "Correlación offline automática contra índices locales KEV, EPSS, NVD, OSV y STIX 2.1; requiere revisión humana.",
            })

    return {
        "status": "enriched",
        "findings_total": len(findings),
        "findings_enriched": findings_enriched,
        "kev_hits": kev_hits,
        "epss_hits": epss_hits,
        "nvd_hits": nvd_hits,
        "osv_hits": osv_hits,
        "attack_hits": attack_hits,
        "network_used": False,
    }
