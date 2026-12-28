"""Gestión multiplataforma de reanudación de tareas (reemplazo Python de TaskResume.ps1)."""
from __future__ import annotations

import datetime as dt
import json
import pathlib
from typing import Any

DEFAULT_STATE_FILE = ".loto-local/task-resume.json"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def save_resume_state(
    task_id: str,
    *,
    summary: str,
    next_steps: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
    state_file: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Guarda el estado de reanudación de una tarea en JSON UTF-8 sin dependencias de PowerShell."""
    if not task_id.strip():
        raise ValueError("task_id no puede estar vacío.")
    path = (state_file if state_file is not None else pathlib.Path(DEFAULT_STATE_FILE)).resolve()
    store: dict[str, Any] = {"version": "1.0", "tasks": {}}
    if path.is_file():
        loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(loaded, dict) and isinstance(loaded.get("tasks"), dict):
            store = loaded
    entry = {
        "task_id": task_id.strip(),
        "summary": summary.strip(),
        "next_steps": list(next_steps or []),
        "metadata": dict(metadata or {}),
        "updated_at": _now_iso(),
    }
    store["tasks"][task_id.strip()] = entry
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(store, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"status": "saved", "state_file": path.as_posix(), "task": entry}


def load_resume_state(
    task_id: str | None = None,
    *,
    state_file: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Lee una tarea guardada o lista todas las tareas reanudables."""
    path = (state_file if state_file is not None else pathlib.Path(DEFAULT_STATE_FILE)).resolve()
    if not path.is_file():
        return {"status": "empty", "state_file": path.as_posix(), "tasks": {}}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    tasks_raw = data.get("tasks") if isinstance(data, dict) else None
    tasks: dict[str, Any] = tasks_raw if isinstance(tasks_raw, dict) else {}
    if task_id:
        entry = tasks.get(task_id.strip())
        if entry is None:
            return {"status": "not-found", "task_id": task_id.strip(), "state_file": path.as_posix()}
        return {"status": "found", "state_file": path.as_posix(), "task": entry}
    return {"status": "ok", "state_file": path.as_posix(), "tasks": tasks}
