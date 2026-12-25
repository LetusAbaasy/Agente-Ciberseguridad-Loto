"""Sincronización portable de reglas gestionadas para editores agénticos."""
from __future__ import annotations

import hashlib
import pathlib
from typing import Any

START = "<!-- LOTO-MANAGED:START -->"
END = "<!-- LOTO-MANAGED:END -->"
TARGETS = {"cursor": pathlib.Path(".cursor/rules/loto.md"), "claude": pathlib.Path("CLAUDE.md"), "windsurf": pathlib.Path(".windsurfrules")}


def _source(root: pathlib.Path) -> str:
    files: list[pathlib.Path] = []
    for folder in (root / ".github" / "agents", root / ".github" / "skills"):
        if not folder.is_dir():
            raise ValueError(f"Falta la fuente canónica: {folder}")
        files.extend(path for path in sorted(folder.rglob("*")) if path.is_file())
    if not files:
        raise ValueError("La fuente canónica no contiene archivos.")
    body = ["# Agente Ciberseguridad Loto — reglas gestionadas", ""]
    for path in files:
        relative = path.relative_to(root).as_posix()
        body.extend([f"## {relative}", "", path.read_text(encoding="utf-8-sig"), ""])
    return "\n".join(body).rstrip() + "\n"


def _merge(existing: str, managed: str) -> str:
    block = f"{START}\n{managed}{END}"
    if START in existing and END in existing:
        before = existing.split(START, 1)[0]
        after = existing.split(END, 1)[1]
        return f"{before}{block}{after}"
    return (existing.rstrip() + "\n\n" if existing.strip() else "") + block + "\n"


def sync(root: pathlib.Path, editor: str, check: bool = False) -> dict[str, Any]:
    root = root.resolve()
    if editor not in TARGETS:
        raise ValueError(f"Editor no soportado: {editor}")
    target = root / TARGETS[editor]
    managed = _source(root)
    current = target.read_text(encoding="utf-8-sig") if target.is_file() else ""
    merged = _merge(current, managed)
    changed = current != merged
    if changed and not check:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(merged, encoding="utf-8", newline="\n")
    return {"status": "drift" if changed else "in-sync", "editor": editor, "target": target.relative_to(root).as_posix(), "changed": changed, "check": check, "sha256": hashlib.sha256(merged.encode()).hexdigest(), "manual_content_preserved": START in current and END in current}
