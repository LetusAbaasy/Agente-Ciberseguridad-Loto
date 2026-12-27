"""Extrae de forma segura e idempotente el cuerpo real de los 4 monolitos hacia sus subpaquetes.

Uso:
    python scripts/extract_monoliths.py --dry-run   # previsualiza cambios
    python scripts/extract_monoliths.py             # aplica la extracción verificada con AST

Mueve el código byte a byte (ajustando únicamente imports relativos de primer nivel)
desde los archivos raíz hacia:
- src/loto/exports.py        -> src/loto/exporters/_exports_impl.py
- src/loto/import_parsers.py -> src/loto/parsers_domains/_import_parsers_impl.py
- src/loto/intel.py          -> src/loto/intel_domains/_intel_impl.py
- src/loto/cli.py            -> src/loto/cli_domains/_cli_impl.py

Los archivos raíz quedan como fachadas puras de re-exportación para mantener 100%
de compatibilidad hacia atrás e identidad de objetos (`a is b`).
"""
from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOTO_DIR = ROOT / "src" / "loto"

# Imports relativos dentro de un archivo que baja un nivel de subpaquete:
# `from .foo import bar`  -> `from ..foo import bar`
# `from . import foo`     -> `from .. import foo`
# Ignora `from ..` (ya son de nivel superior).
_REL_IMPORT_RE = re.compile(r"^(\s*from\s+)\.(?!\.)([A-Za-z0-9_]*\s+import\b)", re.MULTILINE)


@dataclass(frozen=True)
class ExtractionSpec:
    name: str
    source: pathlib.Path
    target: pathlib.Path
    shim_code: str
    subpackage_updates: tuple[tuple[pathlib.Path, str, str], ...] = ()


def _shift_relative_imports(code: str) -> str:
    """Convierte imports relativos `.mod` a `..mod` al bajar el módulo un nivel."""
    return _REL_IMPORT_RE.sub(r"\1..\2", code)


def _extract_public_and_private_names(code: str) -> list[str]:
    tree = ast.parse(code)
    names: list[str] = []
    seen: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name not in seen:
                seen.add(node.name)
                names.append(node.name)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id != "__all__" and tgt.id not in seen:
                    seen.add(tgt.id)
                    names.append(tgt.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            ident = node.target.id
            if ident != "__all__" and ident not in seen:
                seen.add(ident)
                names.append(ident)
    return names


def _build_shim(target_import: str, docstring: str, names: list[str]) -> str:
    """Genera una fachada raíz que re-exporta los símbolos (públicos y privados usados por tests)."""
    filtered = [n for n in names if not (n.startswith("__") and n.endswith("__"))]
    import_lines = "\n".join(f"    {name}," for name in filtered)
    all_names = [n for n in filtered if not n.startswith("_")]
    all_lines = "\n".join(f'    "{name}",' for name in sorted(all_names))
    return (
        f'"""{docstring}"""\n'
        "from __future__ import annotations\n\n"
        f"from {target_import} import (\n"
        f"{import_lines}\n"
        ")\n\n"
        "__all__ = [\n"
        f"{all_lines}\n"
        "]\n"
    )


def _is_already_shim(path: pathlib.Path, marker: str) -> bool:
    if not path.is_file():
        return False
    text = path.read_text(encoding="utf-8-sig")
    return len(text) < 8192 and marker in text


def build_specs() -> list[ExtractionSpec]:
    return [
        ExtractionSpec(
            name="exports",
            source=LOTO_DIR / "exports.py",
            target=LOTO_DIR / "exporters" / "_exports_impl.py",
            shim_code="",
            subpackage_updates=(
                (LOTO_DIR / "exporters" / "exports.py", "from ..exports import (", "from ._exports_impl import ("),
                (LOTO_DIR / "exporters" / "dashboard.py", "from ..exports import ", "from ._exports_impl import "),
                (LOTO_DIR / "exporters" / "diffing.py", "from ..exports import ", "from ._exports_impl import "),
                (LOTO_DIR / "exporters" / "documents.py", "from ..exports import ", "from ._exports_impl import "),
            ),
        ),
        ExtractionSpec(
            name="import_parsers",
            source=LOTO_DIR / "import_parsers.py",
            target=LOTO_DIR / "parsers_domains" / "_import_parsers_impl.py",
            shim_code="",
            subpackage_updates=(
                (LOTO_DIR / "parsers_domains" / "network_vuln.py", "from ..import_parsers import ", "from ._import_parsers_impl import "),
                (LOTO_DIR / "exporters" / "import_parsers.py", "from ..import_parsers import (", "from ..parsers_domains._import_parsers_impl import ("),
            ),
        ),
        ExtractionSpec(
            name="intel",
            source=LOTO_DIR / "intel.py",
            target=LOTO_DIR / "intel_domains" / "_intel_impl.py",
            shim_code="",
            subpackage_updates=(
                (LOTO_DIR / "intel_domains" / "store.py", "from ..intel import (", "from ._intel_impl import ("),
                (LOTO_DIR / "intel_domains" / "ingest.py", "from ..intel import (", "from ._intel_impl import ("),
                (LOTO_DIR / "intel_domains" / "lookup.py", "from ..intel import ", "from ._intel_impl import "),
                (LOTO_DIR / "exporters" / "intel.py", "from ..intel import ", "from ..intel_domains._intel_impl import "),
            ),
        ),
        ExtractionSpec(
            name="cli",
            source=LOTO_DIR / "cli.py",
            target=LOTO_DIR / "cli_domains" / "_cli_impl.py",
            shim_code="",
            subpackage_updates=(),
        ),
    ]


def _target_import_for(spec: ExtractionSpec) -> str:
    rel = spec.target.relative_to(LOTO_DIR).with_suffix("")
    return "." + ".".join(rel.parts)


def run(dry_run: bool = False) -> int:
    specs = build_specs()
    for spec in specs:
        marker = _target_import_for(spec)
        if _is_already_shim(spec.source, marker):
            print(f"[skip] {spec.name}: ya fue extraído hacia {spec.target.relative_to(ROOT)}")
            continue
        if not spec.source.is_file():
            print(f"[error] no existe {spec.source}", file=sys.stderr)
            return 1

        raw = spec.source.read_text(encoding="utf-8-sig")
        names = _extract_public_and_private_names(raw)
        shifted = _shift_relative_imports(raw)
        # Validar que el código transformado compila sintácticamente.
        ast.parse(shifted, filename=str(spec.target))

        shim = _build_shim(
            marker,
            f"Fachada de compatibilidad: la implementación real vive en `{marker}`.",
            names,
        )
        ast.parse(shim, filename=str(spec.source))

        print(
            f"[{'dry-run' if dry_run else 'move'}] {spec.source.relative_to(ROOT)} "
            f"({len(raw)} bytes) -> {spec.target.relative_to(ROOT)} ({len(names)} símbolos re-exportados)"
        )
        if not dry_run:
            spec.target.parent.mkdir(parents=True, exist_ok=True)
            spec.target.write_text(shifted, encoding="utf-8", newline="\n")
            spec.source.write_text(shim, encoding="utf-8", newline="\n")

        for upd_path, old, new in spec.subpackage_updates:
            if not upd_path.is_file():
                continue
            content = upd_path.read_text(encoding="utf-8-sig")
            if old in content:
                updated = content.replace(old, new)
                ast.parse(updated, filename=str(upd_path))
                print(f"  [update] {upd_path.relative_to(ROOT)}: '{old}' -> '{new}'")
                if not dry_run:
                    upd_path.write_text(updated, encoding="utf-8", newline="\n")

    print("\nExtracción completada." if not dry_run else "\nPrevisualización completada (sin cambios en disco).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Extrae monolitos de src/loto hacia sus subpaquetes.")
    parser.add_argument("--dry-run", action="store_true", help="Mostrar cambios sin modificar archivos.")
    args = parser.parse_args()
    return run(dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
