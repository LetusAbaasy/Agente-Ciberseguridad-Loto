#!/usr/bin/env python3
"""Portable sync, parity, and manifest operations for the Loto Cline rules."""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import errno
import hashlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any


MAPPINGS = (
    (Path(".github/agents"), Path(".clinerules/agents")),
    (Path(".github/skills"), Path(".clinerules/skills")),
)
CLASSIFICATIONS = ("Pública", "Interna", "Confidencial", "Restringida")
WORKFLOW_COPY = Path(".clinerules/workflows/validate.yml")
REPARSE_POINT = 0x400
OFFLINE_OR_RECALL = 0x00401000
CLOUD_TAG = 0x9000001A


class SyncError(RuntimeError):
    """Raised when an operation cannot be performed safely."""


def _absolute(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _reparse_tag(path: Path) -> int:
    if os.name != "nt":
        raise SyncError(f"unsupported_reparse_point:{path}")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = (
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    )
    create_file.restype = ctypes.c_void_p
    handle = create_file(
        str(path), 0, 0x1 | 0x2 | 0x4, None, 3,
        0x00200000 | (0x02000000 if path.is_dir() else 0), None,
    )
    invalid_handle = ctypes.c_void_p(-1).value
    if handle in (None, invalid_handle):
        raise OSError(ctypes.get_last_error(), f"cannot inspect reparse point: {path}")
    try:
        buffer = ctypes.create_string_buffer(16 * 1024)
        returned = ctypes.c_uint32()
        device_io = kernel32.DeviceIoControl
        device_io.argtypes = (
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        )
        device_io.restype = ctypes.c_int
        if not device_io(
            handle, 0x000900A8, None, 0, buffer, len(buffer),
            ctypes.byref(returned), None,
        ):
            raise OSError(ctypes.get_last_error(), f"cannot read reparse tag: {path}")
        return int.from_bytes(buffer.raw[:4], "little")
    finally:
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = (ctypes.c_void_p,)
        close_handle.restype = ctypes.c_int
        close_handle(handle)


def _check_path(path: Path) -> os.stat_result:
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise SyncError(f"cannot_inspect:{path}:{exc}") from exc

    if stat.S_ISLNK(info.st_mode):
        raise SyncError(f"symlink_not_allowed:{path}")
    attributes = getattr(info, "st_file_attributes", 0)
    if attributes & OFFLINE_OR_RECALL:
        raise SyncError(f"file_not_available_locally:{path}")
    if attributes & REPARSE_POINT:
        tag = _reparse_tag(path)
        if tag & 0xFFFF0FFF != CLOUD_TAG:
            raise SyncError(f"unsupported_reparse_point:0x{tag:08X}:{path}")
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise SyncError(f"unsupported_file_type:{path}")
    return info


def _check_existing_ancestors(path: Path) -> None:
    absolute = _absolute(path)
    for ancestor in (absolute, *absolute.parents):
        try:
            info = _check_path(ancestor)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise SyncError(f"parent_not_directory:{ancestor}")
        # The workspace root is checked separately; ancestors above it may be
        # platform-managed links such as macOS /var -> /private/var.
        break


def _require_directory(path: Path) -> None:
    _check_existing_ancestors(path)
    try:
        info = _check_path(path)
    except FileNotFoundError as exc:
        raise SyncError(f"missing_directory:{path}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise SyncError(f"not_a_directory:{path}")


def _tree(root: Path, *, skip_root_names: set[str] | None = None) -> tuple[list[Path], list[Path]]:
    _require_directory(root)
    files: list[Path] = []
    directories: list[Path] = []
    skip_root_names = skip_root_names or set()
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            children = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            raise SyncError(f"cannot_list:{directory}:{exc}") from exc
        for child in children:
            item = Path(child.path)
            if directory == root and child.name in skip_root_names:
                continue
            info = _check_path(item)
            if stat.S_ISDIR(info.st_mode):
                directories.append(item)
                pending.append(item)
            else:
                files.append(item)
    return files, directories


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def _relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _safe_join(root: Path, relative: str) -> Path:
    if "\\" in relative or "\x00" in relative:
        raise SyncError(f"unsafe_manifest_path:{relative}")
    parts = relative.split("/")
    if not parts or any(part in ("", ".", "..") or ":" in part for part in parts):
        raise SyncError(f"unsafe_manifest_path:{relative}")
    candidate = Path(relative)
    if candidate.is_absolute():
        raise SyncError(f"unsafe_manifest_path:{relative}")
    return root.joinpath(*candidate.parts)


def _is_within(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _remove_empty_directory(path: Path) -> None:
    try:
        path.rmdir()
    except OSError as exc:
        if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
            raise
        with os.scandir(path) as children:
            if next(children, None) is None:
                raise


def sync_rules(root: Path, *, plan_only: bool = False) -> dict[str, Any]:
    root = _absolute(root)
    _require_directory(root)
    copy_operations: list[tuple[Path, Path]] = []
    stale_files: list[Path] = []
    target_directories: list[Path] = []

    for source_rel, target_rel in MAPPINGS:
        source = root / source_rel
        target = root / target_rel
        _require_directory(source)
        _check_existing_ancestors(target.parent)
        source_files, source_dirs = _tree(source)
        if not source_files:
            raise SyncError(f"empty_source:{source_rel.as_posix()}")
        expected_files = {_relative(path, source) for path in source_files}
        expected_dirs = {_relative(path, source) for path in source_dirs}

        try:
            target_info = _check_path(target)
        except FileNotFoundError:
            target_files, target_dirs = [], []
        else:
            if not stat.S_ISDIR(target_info.st_mode):
                raise SyncError(f"target_not_directory:{target_rel.as_posix()}")
            target_files, target_dirs = _tree(target)

        for relative in expected_files:
            destination = target / Path(relative)
            parent = destination.parent
            while parent != target:
                try:
                    parent_info = _check_path(parent)
                except FileNotFoundError:
                    pass
                else:
                    if not stat.S_ISDIR(parent_info.st_mode):
                        raise SyncError(f"destination_parent_not_directory:{_relative(parent, target)}")
                parent = parent.parent
            try:
                destination_info = _check_path(destination)
            except FileNotFoundError:
                copy_operations.append((source / Path(relative), destination))
            else:
                if stat.S_ISDIR(destination_info.st_mode):
                    raise SyncError(f"destination_is_directory:{_relative(destination, target)}")
                if _sha256(source / Path(relative)) != _sha256(destination):
                    copy_operations.append((source / Path(relative), destination))

        for relative in expected_dirs:
            destination = target / Path(relative)
            try:
                destination_info = _check_path(destination)
            except FileNotFoundError:
                continue
            if not stat.S_ISDIR(destination_info.st_mode):
                raise SyncError(f"destination_directory_is_file:{relative}")

        expected = expected_files
        stale_files.extend(path for path in target_files if _relative(path, target) not in expected)
        target_directories.extend(target_dirs)

    workflow_copy = root / WORKFLOW_COPY
    workflow_parent = workflow_copy.parent
    _check_existing_ancestors(workflow_parent)
    try:
        parent_info = _check_path(workflow_parent)
    except FileNotFoundError:
        parent_info = None
    if parent_info is not None and not stat.S_ISDIR(parent_info.st_mode):
        raise SyncError(f"workflow_parent_not_directory:{WORKFLOW_COPY.parent.as_posix()}")
    try:
        workflow_info = _check_path(workflow_copy)
    except FileNotFoundError:
        workflow_info = None
    if workflow_info is not None and not stat.S_ISDIR(workflow_info.st_mode):
        if not stat.S_ISREG(workflow_info.st_mode):
            raise SyncError(f"unsupported_workflow_copy:{WORKFLOW_COPY.as_posix()}")

    if plan_only:
        return {
            "status": "planned",
            "canonical": ".github",
            "generated": [".clinerules/agents", ".clinerules/skills"],
            "copied_files": len(copy_operations),
            "removed_stale_files": len(stale_files) + (1 if workflow_info and stat.S_ISREG(workflow_info.st_mode) else 0),
            "human_review_required": True,
        }

    for _, target_rel in MAPPINGS:
        target = root / target_rel
        target.mkdir(parents=True, exist_ok=True)
    for source, destination in copy_operations:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    for stale_file in stale_files:
        stale_file.unlink()
    for directory in sorted(set(target_directories), key=lambda item: len(item.parts), reverse=True):
        _remove_empty_directory(directory)
    if workflow_info is not None and stat.S_ISREG(workflow_info.st_mode):
        workflow_copy.unlink()
        _remove_empty_directory(workflow_parent)
    return {
        "status": "synchronized",
        "canonical": ".github",
        "generated": [".clinerules/agents", ".clinerules/skills"],
        "copied_files": len(copy_operations),
        "removed_stale_files": len(stale_files) + (1 if workflow_info and stat.S_ISREG(workflow_info.st_mode) else 0),
        "human_review_required": True,
    }


def check_parity(root: Path) -> dict[str, Any]:
    root = _absolute(root)
    _require_directory(root)
    errors: list[str] = []
    checked_files = 0
    for source_rel, target_rel in MAPPINGS:
        source = root / source_rel
        target = root / target_rel
        _check_existing_ancestors(source.parent)
        try:
            _check_path(source)
        except FileNotFoundError:
            errors.append(f"missing_source:{source_rel.as_posix()}")
            continue
        source_files, _ = _tree(source)
        _check_existing_ancestors(target.parent)
        try:
            _check_path(target)
        except FileNotFoundError:
            errors.append(f"missing_target:{target_rel.as_posix()}")
            continue
        target_files, _ = _tree(target)

        source_by_path = {_relative(path, source): path for path in source_files}
        target_by_path = {_relative(path, target): path for path in target_files}
        for relative, source_file in source_by_path.items():
            target_file = target_by_path.get(relative)
            if target_file is None:
                errors.append(f"missing_generated:{target_rel.as_posix()}:{relative}")
                continue
            checked_files += 1
            if source_file.stat().st_size != target_file.stat().st_size:
                errors.append(f"size_mismatch:{target_rel.as_posix()}:{relative}")
            elif _sha256(source_file) != _sha256(target_file):
                errors.append(f"hash_mismatch:{target_rel.as_posix()}:{relative}")
        for relative in target_by_path:
            if relative not in source_by_path:
                errors.append(f"unexpected_generated:{target_rel.as_posix()}:{relative}")

    workflow = root / WORKFLOW_COPY
    _check_existing_ancestors(workflow.parent)
    try:
        info = _check_path(workflow)
    except FileNotFoundError:
        info = None
    if info is not None and stat.S_ISREG(info.st_mode):
        errors.append("duplicate_github_workflow:.clinerules/workflows/validate.yml")
    return {
        "status": "validated" if not errors else "failed",
        "canonical": ".github",
        "generated": [".clinerules/agents", ".clinerules/skills"],
        "checked_files": checked_files,
        "errors": errors,
    }


def _is_project_package(root: Path) -> bool:
    agents = root / ".github/agents"
    assessment_script = root / "scripts/New-SecurityAssessment.ps1"
    try:
        _check_existing_ancestors(agents.parent)
        _check_existing_ancestors(assessment_script.parent)
        agents_info = _check_path(agents)
        script_info = _check_path(assessment_script)
    except FileNotFoundError:
        return False
    return stat.S_ISDIR(agents_info.st_mode) and stat.S_ISREG(script_info.st_mode)


def manifest_entries(root: Path, manifest_path: Path) -> list[dict[str, Any]]:
    project_package = _is_project_package(root)
    skip_names = {".git"}
    if project_package:
        skip_names.add(".loto-local")
    files, _ = _tree(root, skip_root_names=skip_names)
    entries = []
    manifest_absolute = _absolute(manifest_path)
    for path in files:
        if _absolute(path) == manifest_absolute:
            continue
        entries.append({
            "path": _relative(path, root),
            "size_bytes": path.stat().st_size,
            "sha256": _sha256(path),
        })
    return sorted(entries, key=lambda entry: entry["path"])


def create_manifest(
    root: Path,
    manifest: str = "MANIFEST.sha256.json",
    classification: str = "Pública",
) -> dict[str, Any]:
    if classification not in CLASSIFICATIONS:
        raise SyncError(f"invalid_classification:{classification}")
    root = _absolute(root)
    _require_directory(root)
    manifest_arg = Path(manifest)
    if not manifest_arg.is_absolute():
        manifest_path = _safe_join(root, manifest.replace("\\", "/"))
    else:
        manifest_path = _absolute(manifest_arg)
    if not _is_within(root, manifest_path):
        raise SyncError("manifest_must_remain_inside_package")
    _check_existing_ancestors(manifest_path.parent)
    try:
        manifest_info = _check_path(manifest_path)
    except FileNotFoundError:
        manifest_info = None
    if manifest_info is not None and not stat.S_ISREG(manifest_info.st_mode):
        raise SyncError("manifest_must_be_a_regular_file")

    entries = manifest_entries(root, manifest_path)
    if not entries:
        raise SyncError("package_contains_no_files")
    payload = {
        "manifest_version": "1.0",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "classification": classification,
        "root_name": root.name,
        "hash_algorithm": "SHA-256",
        "file_count": len(entries),
        "files": entries,
        "human_review_required_before_distribution": True,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return {"status": "created", "manifest": str(manifest_path), "file_count": len(entries)}


def verify_manifest(root: Path, manifest: str = "MANIFEST.sha256.json") -> dict[str, Any]:
    root = _absolute(root)
    _require_directory(root)
    manifest_arg = Path(manifest)
    if not manifest_arg.is_absolute():
        manifest_path = _safe_join(root, manifest.replace("\\", "/"))
    else:
        manifest_path = _absolute(manifest_arg)
    if not _is_within(root, manifest_path):
        raise SyncError("manifest_must_remain_inside_package")
    _check_existing_ancestors(manifest_path.parent)
    info = _check_path(manifest_path)
    if not stat.S_ISREG(info.st_mode):
        raise SyncError("manifest_must_be_a_regular_file")
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SyncError(f"invalid_manifest:{exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), list):
        raise SyncError("invalid_manifest:files_must_be_an_array")

    actual_entries = manifest_entries(root, manifest_path)
    actual = {entry["path"]: entry for entry in actual_entries}
    expected: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for entry in payload["files"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            errors.append("invalid_entry")
            continue
        relative = entry["path"]
        try:
            _safe_join(root, relative)
        except SyncError:
            errors.append(f"unsafe_path:{relative}")
            continue
        if relative in expected:
            errors.append(f"duplicate:{relative}")
            continue
        expected[relative] = entry
        actual_entry = actual.get(relative)
        if actual_entry is None:
            errors.append(f"missing:{relative}")
            continue
        size = entry.get("size_bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size != actual_entry["size_bytes"]:
            errors.append(f"size:{relative}")
        sha256 = entry.get("sha256")
        if not isinstance(sha256, str) or sha256.casefold() != actual_entry["sha256"].casefold():
            errors.append(f"sha256:{relative}")
    for relative in actual:
        if relative not in expected:
            errors.append(f"unexpected:{relative}")
    file_count = payload.get("file_count")
    if isinstance(file_count, bool) or not isinstance(file_count, int) or file_count != len(expected):
        errors.append("manifest_file_count")
    if payload.get("hash_algorithm") != "SHA-256":
        errors.append("hash_algorithm")
    if payload.get("classification") not in CLASSIFICATIONS:
        errors.append("classification")
    if payload.get("human_review_required_before_distribution") is not True:
        errors.append("human_review_required_before_distribution")
    return {
        "status": "verified" if not errors else "failed",
        "manifest": str(manifest_path),
        "checked_files": len(actual),
        "errors": errors,
    }


def _run(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root)
    if args.command == "sync":
        return sync_rules(root, plan_only=args.plan)
    if args.command == "parity":
        result = check_parity(root)
        if result["errors"]:
            raise SyncError(json.dumps(result, ensure_ascii=False))
        return result
    if args.command == "manifest":
        if args.mode.casefold() == "create":
            return create_manifest(root, args.manifest, args.classification)
        result = verify_manifest(root, args.manifest)
        if result["errors"]:
            raise SyncError(json.dumps(result, ensure_ascii=False))
        return result
    raise SyncError(f"unknown_command:{args.command}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("sync", "parity"):
        subparser = subparsers.add_parser(name)
        subparser.add_argument("--root", required=True)
        if name == "sync":
            subparser.add_argument("--plan", action="store_true")
    manifest_parser = subparsers.add_parser("manifest")
    manifest_parser.add_argument("--root", required=True)
    manifest_parser.add_argument("--mode", choices=("Create", "Verify"), default="Verify")
    manifest_parser.add_argument("--manifest", default="MANIFEST.sha256.json")
    manifest_parser.add_argument("--classification", choices=CLASSIFICATIONS, default="Pública")
    args = parser.parse_args(argv)
    try:
        result = _run(args)
    except (OSError, SyncError) as exc:
        print(f"loto-cline-sync: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
