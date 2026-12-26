"""Sincronización portable de reglas gestionadas para editores agénticos."""
from __future__ import annotations

import hashlib
import os
import pathlib
import stat
from typing import Any

START = "<!-- LOTO-MANAGED:START -->"
END = "<!-- LOTO-MANAGED:END -->"
TARGETS = {
    "cursor": pathlib.Path(".cursor/rules/loto.md"),
    "claude": pathlib.Path("CLAUDE.md"),
    "windsurf": pathlib.Path(".windsurfrules"),
    "cline": pathlib.Path(".clinerules"),
}
CLINE_MAPPINGS: tuple[tuple[pathlib.Path, pathlib.Path], ...] = (
    (pathlib.Path(".github/agents"), pathlib.Path(".clinerules/agents")),
    (pathlib.Path(".github/skills"), pathlib.Path(".clinerules/skills")),
    (pathlib.Path(".github/hooks"), pathlib.Path(".clinerules/hooks")),
)
CLINE_WORKFLOW_COPY = pathlib.Path(".clinerules/workflows/validate.yml")


def _file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _assert_not_symlink(path: pathlib.Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"No se permiten enlaces simbólicos: {path}")
    return info


def _collect_safe_tree(directory: pathlib.Path) -> tuple[list[pathlib.Path], list[pathlib.Path]]:
    info = _assert_not_symlink(directory)
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"Falta la carpeta requerida: {directory}")
    files: list[pathlib.Path] = []
    directories: list[pathlib.Path] = []
    pending = [directory]
    while pending:
        current = pending.pop()
        for entry in sorted(os.scandir(current), key=lambda item: item.name):
            candidate = pathlib.Path(entry.path)
            entry_info = _assert_not_symlink(candidate)
            if entry_info is None:
                continue
            if stat.S_ISDIR(entry_info.st_mode):
                directories.append(candidate)
                pending.append(candidate)
            elif stat.S_ISREG(entry_info.st_mode):
                files.append(candidate)
            else:
                raise ValueError(f"Tipo de archivo no soportado: {candidate}")
    return files, directories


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


def _sync_cline(root: pathlib.Path, check: bool = False) -> dict[str, Any]:
    copy_ops: list[tuple[pathlib.Path, pathlib.Path]] = []
    stale_files: list[pathlib.Path] = []
    target_dirs: list[pathlib.Path] = []
    digest = hashlib.sha256()
    checked_files = 0
    errors: list[str] = []

    for source_rel, target_rel in CLINE_MAPPINGS:
        source_dir = root / source_rel
        target_dir = root / target_rel
        source_info = _assert_not_symlink(source_dir)
        if source_info is None or not stat.S_ISDIR(source_info.st_mode):
            raise ValueError(f"Falta la fuente canónica: {source_dir}")
        source_files, _ = _collect_safe_tree(source_dir)
        if not source_files:
            raise ValueError(f"La fuente canónica no contiene archivos: {source_dir}")

        expected_map = {path.relative_to(source_dir).as_posix(): path for path in source_files}
        for relative in sorted(expected_map):
            src_file = expected_map[relative]
            src_hash = _file_sha256(src_file)
            digest.update(f"{target_rel.as_posix()}/{relative}:{src_hash}\n".encode("utf-8"))
            dst_file = target_dir / pathlib.Path(relative)
            dst_info = _assert_not_symlink(dst_file)
            checked_files += 1
            if dst_info is None:
                copy_ops.append((src_file, dst_file))
                errors.append(f"missing_generated:{target_rel.as_posix()}:{relative}")
            elif stat.S_ISDIR(dst_info.st_mode):
                raise ValueError(f"Una carpeta ocupa la ruta de archivo destino: {dst_file}")
            elif _file_sha256(dst_file) != src_hash:
                copy_ops.append((src_file, dst_file))
                errors.append(f"hash_mismatch:{target_rel.as_posix()}:{relative}")

        target_info = _assert_not_symlink(target_dir)
        if target_info is not None:
            if not stat.S_ISDIR(target_info.st_mode):
                raise ValueError(f"El destino de Cline no es una carpeta: {target_dir}")
            existing_files, existing_dirs = _collect_safe_tree(target_dir)
            target_dirs.extend(existing_dirs)
            for existing in existing_files:
                relative = existing.relative_to(target_dir).as_posix()
                if relative not in expected_map:
                    stale_files.append(existing)
                    errors.append(f"unexpected_generated:{target_rel.as_posix()}:{relative}")

    workflow_copy = root / CLINE_WORKFLOW_COPY
    workflow_info = _assert_not_symlink(workflow_copy)
    has_workflow_copy = workflow_info is not None and stat.S_ISREG(workflow_info.st_mode)
    if has_workflow_copy:
        stale_files.append(workflow_copy)
        errors.append(f"duplicate_github_workflow:{CLINE_WORKFLOW_COPY.as_posix()}")

    changed = bool(copy_ops or stale_files)
    if changed and not check:
        for _, target_rel in CLINE_MAPPINGS:
            (root / target_rel).mkdir(parents=True, exist_ok=True)
        for src_file, dst_file in copy_ops:
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            dst_file.write_bytes(src_file.read_bytes())
        for stale in stale_files:
            stale.unlink()
        for directory in sorted(set(target_dirs), key=lambda item: len(item.parts), reverse=True):
            if directory.is_dir() and not any(directory.iterdir()):
                directory.rmdir()
        workflow_parent = workflow_copy.parent
        if workflow_parent.is_dir() and not any(workflow_parent.iterdir()):
            workflow_parent.rmdir()

    return {
        "status": "drift" if changed else "in-sync",
        "editor": "cline",
        "target": TARGETS["cline"].as_posix(),
        "changed": changed,
        "check": check,
        "sha256": digest.hexdigest(),
        "manual_content_preserved": True,
        "canonical": ".github",
        "generated": [target_rel.as_posix() for _, target_rel in CLINE_MAPPINGS],
        "checked_files": checked_files,
        "copied_files": len(copy_ops),
        "removed_stale_files": len(stale_files),
        "errors": errors if check else [],
    }


def sync(root: pathlib.Path, editor: str, check: bool = False) -> dict[str, Any]:
    root = root.resolve()
    if editor not in TARGETS:
        raise ValueError(f"Editor no soportado: {editor}")
    if editor == "cline":
        return _sync_cline(root, check=check)
    target = root / TARGETS[editor]
    managed = _source(root)
    current = target.read_text(encoding="utf-8-sig") if target.is_file() else ""
    merged = _merge(current, managed)
    changed = current != merged
    if changed and not check:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(merged, encoding="utf-8", newline="\n")
    return {
        "status": "drift" if changed else "in-sync",
        "editor": editor,
        "target": target.relative_to(root).as_posix(),
        "changed": changed,
        "check": check,
        "sha256": hashlib.sha256(merged.encode()).hexdigest(),
        "manual_content_preserved": START in current and END in current,
    }
