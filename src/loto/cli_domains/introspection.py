"""Dominio CLI de introspección JSON y generación de autocompletado."""
from __future__ import annotations

from ..shell_introspection import SUPPORTED_SHELLS, describe_parser, generate_completion

__all__ = ["SUPPORTED_SHELLS", "describe_parser", "generate_completion"]
