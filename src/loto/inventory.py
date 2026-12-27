"""Generador multiplataforma de inventario del proyecto (reemplazo de New-ProjectInventory.ps1)."""
from __future__ import annotations

import datetime as dt
import json
import pathlib
from typing import Any


def build_project_inventory(root: pathlib.Path) -> dict[str, Any]:
    """Construye el inventario canónico de agentes y skills en ``.github``."""
    resolved_root = root.resolve()
    agents_dir = resolved_root / ".github" / "agents"
    skills_dir = resolved_root / ".github" / "skills"
    for path in (agents_dir, skills_dir):
        if not path.is_dir():
            raise FileNotFoundError(f"Falta el directorio canónico: {path}")
    agents = sorted(entry.stem for entry in agents_dir.iterdir() if entry.is_file())
    skills = sorted(entry.name for entry in skills_dir.iterdir() if entry.is_dir())
    return {
        "inventory_version": "1.0",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "canonical_root": ".github",
        "agents": agents,
        "skills": skills,
        "counts": {"agents": len(agents), "skills": len(skills)},
    }


def write_project_inventory(
    root: pathlib.Path,
    output: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Genera y escribe ``docs/PROJECT-INVENTORY.json`` en Linux, macOS y Windows."""
    resolved_root = root.resolve()
    output_path = (output if output is not None else resolved_root / "docs" / "PROJECT-INVENTORY.json").resolve()
    payload = build_project_inventory(resolved_root)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "status": "generated",
        "output": output_path.as_posix(),
        "agents": payload["counts"]["agents"],
        "skills": payload["counts"]["skills"],
    }
