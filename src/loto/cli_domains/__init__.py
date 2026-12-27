"""Subpaquete modular de comandos y utilidades CLI por dominio."""
from __future__ import annotations

from .introspection import SUPPORTED_SHELLS, describe_parser, generate_completion
from .llm_cmd import DEFAULT_LOCAL_LLM_URL, LocalLLMClient, LocalLLMError, semantic_search_findings, summarize_assessment_local
from .ops import backup_directory, build_project_inventory, load_resume_state, restore_backup, save_resume_state, write_project_inventory

__all__ = [
    "DEFAULT_LOCAL_LLM_URL",
    "LocalLLMClient",
    "LocalLLMError",
    "SUPPORTED_SHELLS",
    "backup_directory",
    "build_project_inventory",
    "describe_parser",
    "generate_completion",
    "load_resume_state",
    "restore_backup",
    "save_resume_state",
    "semantic_search_findings",
    "summarize_assessment_local",
    "write_project_inventory",
]
