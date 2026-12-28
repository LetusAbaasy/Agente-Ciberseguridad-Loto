#!/usr/bin/env python3
"""Hooks nativos multiplataforma en Python para Cline, Cursor, Claude Code y Windsurf.

Delega en `loto.privacy` y `loto.task_resume` sin requerir PowerShell 5.1.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

_SRC = str(pathlib.Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hooks nativos multiplataforma de Agente Loto")
    sub = parser.add_subparsers(dest="command", required=True)

    pre = sub.add_parser("pre-tool-use", help="Filtra URLs salientes con loto.privacy")
    pre.add_argument("--host", default="cline", choices=["cline", "copilot", "cursor", "claude", "windsurf"])

    res = sub.add_parser("task-resume", help="Recupera el estado local de una tarea")
    res.add_argument("--task-id", default=None)
    res.add_argument("--state-file", default=None)

    args = parser.parse_args(argv)
    if args.command == "pre-tool-use":
        from loto.privacy import evaluate_pre_tool_use

        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        normalized_host = "copilot" if args.host in {"copilot", "claude"} else "cline"
        decision = evaluate_pre_tool_use(payload, host=normalized_host)
        print(json.dumps(decision, ensure_ascii=False))
        return 0

    if args.command == "task-resume":
        from loto.task_resume import load_resume_state

        sf = pathlib.Path(args.state_file) if args.state_file else None
        result = load_resume_state(args.task_id, state_file=sf)
        print(json.dumps(result, ensure_ascii=False))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
