"""Compatibilidad heredada: delega al validador centralizado en ``src/loto/schema.py``."""
from __future__ import annotations

import pathlib
import sys

_SRC = str(pathlib.Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from loto.schema import validate  # noqa: E402, F401

__all__ = ["validate"]
