"""API de aplicación estable para la CLI y otros adaptadores."""
from __future__ import annotations

import pathlib
from dataclasses import dataclass
from typing import Any

from .assessment import load_assessment, normalize_input, schema_errors
from .diff import compare_assessments, correlate_findings, validate_references
from .migration import migrate_path
from .validation import ValidationIssue, issues_as_dict, structure_errors


@dataclass(frozen=True)
class ValidationResult:
    status: str
    schema: str
    findings: int
    errors: tuple[ValidationIssue, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "findings": self.findings, "schema": self.schema, "errors": issues_as_dict(self.errors)}


class AssessmentService:
    """Orquesta casos de uso sin acoplarlos a argparse ni a la terminal."""

    def load(self, path: pathlib.Path) -> dict[str, Any]:
        return load_assessment(path)

    def validate(self, document: dict[str, Any]) -> ValidationResult:
        errors = structure_errors(schema_errors(document))
        return ValidationResult("valid" if not errors else "invalid", "assessment-1.1", len(document.get("findings", [])), errors)

    def validate_path(self, path: pathlib.Path) -> ValidationResult:
        return self.validate(self.load(path))

    def import_path(self, path: pathlib.Path, input_format: str = "auto", max_records: int = 50000, profile: str = "fast-triage") -> tuple[str, dict[str, Any], str]:
        return normalize_input(path, input_format, max_records, profile)

    def migrate(self, source: pathlib.Path, output: pathlib.Path, report: pathlib.Path, profile: str = "fast-triage") -> dict[str, Any]:
        return migrate_path(source, output, report, profile)

    def diff(self, previous_path: pathlib.Path, current_path: pathlib.Path) -> dict[str, Any]:
        return compare_assessments(self.load(previous_path), self.load(current_path))

    def correlate(self, path: pathlib.Path) -> dict[str, Any]:
        return correlate_findings(self.load(path))

    def validate_refs(self, path: pathlib.Path, catalogs: list[pathlib.Path] | tuple[pathlib.Path, ...] = ()) -> list[str]:
        return validate_references(self.load(path), catalogs)
