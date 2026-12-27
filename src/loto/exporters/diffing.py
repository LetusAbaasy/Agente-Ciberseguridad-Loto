"""Dominio de comparación temporal y snapshots de assessments."""
from __future__ import annotations

from ..diff import write_diff_html
from ._exports_impl import diff_assessments

__all__ = [
    "diff_assessments",
    "write_diff_html",
]
