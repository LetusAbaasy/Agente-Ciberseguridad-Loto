"""Resultados estructurados para validación del contrato assessment."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    path: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def structure_errors(errors: Iterable[str]) -> tuple[ValidationIssue, ...]:
    issues: list[ValidationIssue] = []
    for raw in errors:
        parts = str(raw).split(":", 2)
        if len(parts) == 3:
            code, path, detail = parts
        elif len(parts) == 2:
            code, path, detail = parts[0], parts[1], str(raw)
        else:
            code, path, detail = "schema_error", "$", str(raw)
        issues.append(ValidationIssue(code or "schema_error", path or "$", detail or str(raw)))
    return tuple(issues)


def issues_as_dict(issues: Iterable[ValidationIssue]) -> list[dict[str, Any]]:
    return [issue.as_dict() for issue in issues]
