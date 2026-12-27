"""Validación integral multiplataforma del paquete Loto (equivalente Python de Test-Package.ps1)."""
from __future__ import annotations

import pathlib
from typing import Any

from .manifest import verify_manifest

REQUIRED_AGENTS: tuple[str, ...] = (
    "agente-ciberseguridad-loto.agent.md",
    "appsec.agent.md",
    "blue-team.agent.md",
    "dfir.agent.md",
    "network-security.agent.md",
    "purple-team.agent.md",
    "red-team.agent.md",
    "grc-auditoria.agent.md",
    "cti.agent.md",
    "cloudsec-devsecops.agent.md",
    "ai-security.agent.md",
    "detection-engineering.agent.md",
    "malware-analysis.agent.md",
    "adversary-emulation-lab.agent.md",
)

REQUIRED_CORE_SKILLS: tuple[str, ...] = (
    "agent-orchestration",
    "data-visualization",
    "defensive-validation",
    "dfir-evidence",
    "threat-actor-intelligence",
    "vulnerability-intelligence",
    "document-knowledge",
    "hexstrike-operations",
    "soc-incident-triage",
    "safe-threat-deobfuscation",
    "soc-specialist-committee",
    "wsl-operations",
    "execution-coordination",
    "vagrant-lab",
    "cloud-security",
    "active-directory-analysis",
    "compliance-assessment",
    "codebase-memory-operations",
)

REQUIRED_FILES: tuple[str, ...] = (
    "README.md",
    "README.es.md",
    "CHANGELOG.md",
    "LICENSE",
    "NOTICE",
    "CITATION.cff",
    "CONTRIBUTING.md",
    "CONTRIBUTING.es.md",
    "assessment.json",
    "pyproject.toml",
    "src/loto/data/assessment.schema.json",
    "scripts/Update-Manifest.ps1",
    "scripts/Test-Package.ps1",
    "scripts/Test-Assessment.ps1",
    "scripts/New-SecurityAssessment.ps1",
)


def validate_package(root: pathlib.Path, *, skip_manifest: bool = False) -> dict[str, Any]:
    """Comprueba estructura mínima, agentes, skills, archivos clave y manifiesto SHA-256."""
    base = root.resolve()
    errors: list[str] = []
    warnings: list[str] = []

    if not base.is_dir():
        return {
            "status": "failed",
            "root": base.as_posix(),
            "errors": [f"invalid_root:{base.as_posix()}"],
            "warnings": [],
            "checked_agents": 0,
            "checked_skills": 0,
            "checked_files": 0,
            "manifest": None,
        }

    agents_dir = base / ".github" / "agents"
    for agent in REQUIRED_AGENTS:
        if not (agents_dir / agent).is_file():
            errors.append(f"missing_agent:{agent}")

    skills_dir = base / ".github" / "skills"
    for skill in REQUIRED_CORE_SKILLS:
        if not (skills_dir / skill / "SKILL.md").is_file():
            errors.append(f"missing_skill:{skill}")

    for rel in REQUIRED_FILES:
        if not (base / rel).is_file():
            errors.append(f"missing_file:{rel}")

    manifest_result: dict[str, Any] | None = None
    if not skip_manifest:
        manifest_path = base / "MANIFEST.sha256.json"
        if manifest_path.is_file():
            manifest_result = verify_manifest(base)
            if manifest_result.get("status") != "verified":
                errors.append("manifest_verification_failed")
        else:
            warnings.append("manifest_missing")

    return {
        "status": "validated" if not errors else "failed",
        "root": base.as_posix(),
        "checked_agents": len(REQUIRED_AGENTS),
        "checked_skills": len(REQUIRED_CORE_SKILLS),
        "checked_files": len(REQUIRED_FILES),
        "errors": errors,
        "warnings": warnings,
        "manifest": manifest_result,
    }
