"""Compatibilidad heredada: delega al importador centralizado en ``src/loto/assessment_import.py``."""
from __future__ import annotations

import pathlib
import sys

_SRC = str(pathlib.Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from loto import assessment_import as _impl  # noqa: E402

for _name in dir(_impl):
    if not (_name.startswith("__") and _name.endswith("__")):
        globals()[_name] = getattr(_impl, _name)

del _name
