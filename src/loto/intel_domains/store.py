"""Gestión del almacén SQLite/FTS5 y cifrado en reposo de `loto intel`."""
from __future__ import annotations

from ._intel_impl import (
    DEFAULT_DB_PATH,
    IntelStore,
    decrypt_database_file,
    encrypt_database_file,
    has_fts5,
    store_status,
)

__all__ = [
    "DEFAULT_DB_PATH",
    "IntelStore",
    "decrypt_database_file",
    "encrypt_database_file",
    "has_fts5",
    "store_status",
]
