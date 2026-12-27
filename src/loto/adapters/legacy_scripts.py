"""Frontera explícita hacia importadores Python heredados de ``scripts``.

El núcleo puede instalarse sin el repositorio completo. En ese caso el adaptador se
marca como no disponible y el llamador debe usar la implementación portable.
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys
from dataclasses import dataclass
from types import ModuleType
from typing import Any


@dataclass(frozen=True)
class LegacyScriptAdapter:
    """Módulos heredados cargados desde una raíz de repositorio comprobada."""

    repository_root: pathlib.Path
    parser: ModuleType
    importer: ModuleType

    @classmethod
    def discover(cls, start: pathlib.Path | None = None) -> LegacyScriptAdapter | None:
        origin = (start or pathlib.Path(__file__)).resolve()
        for parent in origin.parents:
            parser_path = parent / "scripts" / "loto_import_parsers.py"
            importer_path = parent / "scripts" / "loto_assessment_import.py"
            if importer_path.is_file():
                parser: ModuleType | None
                try:
                    from .. import import_parsers as parser
                except ImportError:
                    parser = cls._load("loto_legacy_parsers", parser_path) if parser_path.is_file() else None
                importer = cls._load("loto_legacy_import", importer_path)
                if parser is not None and importer is not None:
                    return cls(parent, parser, importer)
        return None

    @staticmethod
    def _load(name: str, path: pathlib.Path) -> ModuleType | None:
        spec = importlib.util.spec_from_file_location(name, path)
        if not spec or not spec.loader:
            return None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return tuple(getattr(self.parser, "FORMATS", ()))

    def parse_input(self, path: pathlib.Path, input_format: str, max_records: int) -> tuple[str, Any, str]:
        result: tuple[str, Any, str] = self.parser.parse_input(path, input_format, max_records)
        return result

    def build_assessment(self, records: list[dict[str, Any]], detected: str, digest: str, classification: str = "Confidencial", environment: str = "advisory") -> dict[str, Any]:
        result: dict[str, Any] = self.importer.build_assessment(records, detected, digest, classification, environment)
        return result

    def records_from_findings(self, findings: list[Any]) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for item in findings:
            row = item if isinstance(item, dict) else {"title": str(item)}
            title = str(row.get("title") or row.get("name") or row.get("message") or "Resultado importado")
            records.append({
                "title": title,
                "severity": str(row.get("severity") or "not_determined").lower(),
                "asset": str(row.get("asset") or row.get("host") or "local-input"),
                "description": str(row.get("description") or title),
                "recommendation": str(row.get("recommendation") or "Validar el resultado y su contexto."),
                "source_record": str(row.get("finding_id") or row.get("id") or ""),
                "cve_ids": list(row.get("cve_ids") or []),
                "cwe_ids": list(row.get("cwe_ids") or []),
                "cvss_score": None,
                "cvss_version": None,
                "cvss_vector": None,
                "cvss_calculated": False,
                "cvss_error": "No se proporcionó un vector CVSS completo.",
                "epss_score": None,
                "epss_percentile": None,
                "epss_date": None,
                "kev_status": "",
                "kev_date_added": None,
                "kev_due_date": None,
                "kev_ransomware": None,
                "kev_checked_at": None,
                "observed_at": None,
            })
        return records
