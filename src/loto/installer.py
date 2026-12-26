"""Instalador multiplataforma de workspaces para Agente Ciberseguridad Loto."""
from __future__ import annotations

import os
import pathlib
import shutil
import stat
from typing import Any, Sequence

from .editors import TARGETS
from .editors import sync as sync_editor

REQUIRED_DIRS = (".github", "governance", "docs", "scripts")
REQUIRED_FILES = (
    "README.md",
    "README.es.md",
    "assessment.json",
    "LICENSE",
    "NOTICE",
    "CITATION.cff",
    "CONTRIBUTING.md",
    "CONTRIBUTING.es.md",
    "MANIFEST.sha256.json",
    ".gitignore",
)
PROFILES = {
    "Lab": {
        "label": "Laboratorio: automatización amplia dentro de un laboratorio aislado, autorizado y reversible.",
        "policy": {
            "external_queries": "allowed-within-authorized-lab",
            "active_scans": "allowed-within-authorized-lab",
            "mutations": "allowed-within-authorized-lab",
            "deletions": "allowed-within-authorized-lab",
        },
    },
    "Production": {
        "label": "Producción: validaciones y autorizaciones requeridas antes de operar.",
        "policy": {
            "external_queries": "approval-required",
            "active_scans": "approval-required",
            "mutations": "approval-required",
            "deletions": "approval-required",
        },
    },
}


def _assert_safe_path(path: pathlib.Path) -> None:
    absolute = pathlib.Path(os.path.abspath(os.fspath(path)))
    for ancestor in reversed((absolute, *absolute.parents)):
        try:
            info = ancestor.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"No se permiten enlaces simbólicos en la ruta: {ancestor}")


def _collect_files(directory: pathlib.Path) -> list[pathlib.Path]:
    _assert_safe_path(directory)
    files: list[pathlib.Path] = []
    pending = [directory]
    while pending:
        current = pending.pop()
        for entry in sorted(os.scandir(current), key=lambda item: item.name):
            candidate = pathlib.Path(entry.path)
            info = candidate.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"No se permiten enlaces simbólicos: {candidate}")
            if stat.S_ISDIR(info.st_mode):
                pending.append(candidate)
            elif stat.S_ISREG(info.st_mode):
                files.append(candidate)
    return files


def _is_relative_to(child: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _detect_optional_dependencies() -> dict[str, Any]:
    return {
        "python3": shutil.which("python3") is not None or shutil.which("python") is not None,
        "tesseract": shutil.which("tesseract") is not None,
        "pdftoppm": shutil.which("pdftoppm") is not None,
    }


def install_workspace(
    package_root: pathlib.Path,
    workspace: pathlib.Path,
    *,
    profile: str = "Production",
    force: bool = False,
    dry_run: bool = False,
    sync_editors: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Instala el paquete autocontenido Loto en un workspace en Linux, macOS o Windows."""
    if profile not in PROFILES:
        raise ValueError(f"Perfil no soportado: {profile}. Usa 'Lab' o 'Production'.")
    editors_to_sync = list(sync_editors or ())
    for editor in editors_to_sync:
        if editor not in TARGETS:
            raise ValueError(f"Editor no soportado para sincronización: {editor}")

    pkg_root = package_root.resolve()
    ws_root = workspace.resolve()
    _assert_safe_path(pkg_root)
    _assert_safe_path(ws_root)

    if not ws_root.is_dir():
        raise ValueError(f"El workspace destino no existe o no es una carpeta: {ws_root}")

    for name in REQUIRED_DIRS:
        if not (pkg_root / name).is_dir():
            raise ValueError(f"Falta la carpeta del paquete: {name}")
    for name in REQUIRED_FILES:
        if not (pkg_root / name).is_file():
            raise ValueError(f"Falta el archivo del paquete: {name}")

    source_github = pkg_root / ".github"
    destination_github = ws_root / ".github"
    runtime_destination = destination_github / "loto"

    if (
        destination_github == source_github
        or _is_relative_to(destination_github, pkg_root)
        or _is_relative_to(pkg_root, destination_github)
    ):
        raise ValueError("El destino no puede estar dentro del paquete fuente ni contenerlo.")

    package_files: list[pathlib.Path] = []
    for name in REQUIRED_DIRS:
        package_files.extend(_collect_files(pkg_root / name))
    for name in REQUIRED_FILES:
        candidate = pkg_root / name
        _assert_safe_path(candidate)
        package_files.append(candidate)

    # Incluir pyproject.toml y src/ si existen para operación CLI autocontenida.
    pyproject = pkg_root / "pyproject.toml"
    if pyproject.is_file():
        _assert_safe_path(pyproject)
        package_files.append(pyproject)
    src_dir = pkg_root / "src"
    if src_dir.is_dir():
        package_files.extend(_collect_files(src_dir))

    source_github_files = [
        item for item in package_files if _is_relative_to(item, source_github)
    ]

    copies: list[tuple[pathlib.Path, pathlib.Path, bool]] = []
    for file_path in package_files:
        relative = file_path.relative_to(pkg_root)
        copies.append((file_path, runtime_destination / relative, False))
    for file_path in source_github_files:
        relative = file_path.relative_to(source_github)
        rewrite = relative.as_posix() == "agents/agente-ciberseguridad-loto.agent.md"
        copies.append((file_path, destination_github / relative, rewrite))

    conflicts: list[str] = []
    for _, target, _ in copies:
        current = target
        while current != ws_root and _is_relative_to(current, ws_root):
            try:
                info = current.lstat()
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISLNK(info.st_mode):
                    raise ValueError(f"No se permiten enlaces simbólicos en el destino: {current}")
                if current != target and not stat.S_ISDIR(info.st_mode):
                    raise ValueError(f"Un archivo impide crear la ruta de destino: {current}")
                if current == target and stat.S_ISDIR(info.st_mode):
                    raise ValueError(f"Una carpeta ocupa la ruta de archivo destino: {current}")
            current = current.parent
        if target.exists():
            conflicts.append(target.relative_to(ws_root).as_posix())

    if conflicts and not force:
        sample = "\n".join(conflicts[:20])
        raise ValueError(
            f"Instalación cancelada: existen {len(conflicts)} archivos destino. "
            f"No se sobrescribió nada.\n{sample}"
        )

    editor_results: list[dict[str, Any]] = []
    if not dry_run:
        for src, dst, rewrite in copies:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rewrite:
                content = src.read_text(encoding="utf-8-sig")
                content = content.replace("../../governance/", "../loto/governance/").replace(
                    "../../docs/", "../loto/docs/"
                )
                dst.write_text(content, encoding="utf-8", newline="\n")
            else:
                shutil.copy2(src, dst)
        for editor in editors_to_sync:
            editor_results.append(sync_editor(ws_root, editor, check=False))

    profile_info = PROFILES[profile]
    return {
        "status": "planned" if dry_run else "installed",
        "source": source_github.as_posix(),
        "destination": destination_github.as_posix(),
        "runtime_root": runtime_destination.as_posix(),
        "profile": profile,
        "profile_label": profile_info["label"],
        "profile_policy": profile_info["policy"],
        "files": len(copies),
        "conflicts": conflicts,
        "overwrite_enabled": bool(force),
        "synced_editors": editor_results,
        "dependencies": _detect_optional_dependencies(),
        "human_review_required": True,
    }
