"""Fachada de compatibilidad: la implementación real vive en `.cli_domains._cli_impl`."""
from __future__ import annotations

from .cli_domains._cli_impl import (
    language,
    case_artifact_links,
    build_parser,
    _sha256,
    _manifest,
    main,
)

__all__ = [
    "build_parser",
    "case_artifact_links",
    "language",
    "main",
]

if __name__ == "__main__":
    import sys

    sys.exit(main())
