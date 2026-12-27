"""Dominio CLI de conector opcional para LLM local (LM Studio / Ollama)."""
from __future__ import annotations

from ..local_llm import (
    DEFAULT_LOCAL_LLM_URL,
    LocalLLMClient,
    LocalLLMError,
    semantic_search_findings,
    summarize_assessment_local,
)

__all__ = [
    "DEFAULT_LOCAL_LLM_URL",
    "LocalLLMClient",
    "LocalLLMError",
    "semantic_search_findings",
    "summarize_assessment_local",
]
