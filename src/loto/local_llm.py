"""Conector opcional para LLM local (LM Studio, Ollama) sobre endpoints OpenAI-compatibles.

Por seguridad y privacidad, solo permite hosts loopback (localhost, 127.0.0.1, ::1)
salvo que el llamante habilite explícitamente ``allow_remote=True``.
Usa exclusivamente la biblioteca estándar de Python.
"""
from __future__ import annotations

import ipaddress
import json
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_DEFAULT_SCHEME = "http"
_LOOPBACK_HOST = "127.0.0.1"
DEFAULT_LM_STUDIO_PORT = 1234
DEFAULT_OLLAMA_PORT = 11434
DEFAULT_LOCAL_LLM_URL = f"{_DEFAULT_SCHEME}://{_LOOPBACK_HOST}:{DEFAULT_LM_STUDIO_PORT}/v1"
DEFAULT_OLLAMA_URL = f"{_DEFAULT_SCHEME}://{_LOOPBACK_HOST}:{DEFAULT_OLLAMA_PORT}/v1"
DEFAULT_TIMEOUT_SECONDS = 30.0
_LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


class LocalLLMError(RuntimeError):
    """Error al validar o invocar un endpoint LLM local."""


def is_loopback_url(url: str) -> bool:
    """Devuelve True si la URL apunta únicamente a una dirección loopback local."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_base_url(base_url: str, *, allow_remote: bool = False) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise LocalLLMError(f"URL base inválida para LLM local: {base_url!r}")
    if not allow_remote and not is_loopback_url(cleaned):
        raise LocalLLMError(
            f"Por seguridad offline solo se permiten endpoints loopback (localhost/127.0.0.1/::1): {cleaned}"
        )
    return cleaned


def _post_json(
    url: str,
    payload: dict[str, Any],
    *,
    api_key: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    parsed_url = urllib.parse.urlsplit(url)
    if parsed_url.scheme.lower() not in {"http", "https"} or parsed_url.username or parsed_url.password:
        raise LocalLLMError("El endpoint LLM debe usar HTTP(S) sin credenciales en la URL.")
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        raise LocalLLMError(f"HTTP {exc.code} desde endpoint LLM local: {body[:300]}") from exc
    except urllib.error.URLError as exc:
        raise LocalLLMError(f"No se pudo conectar al endpoint LLM local ({url}): {exc.reason}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LocalLLMError(f"Respuesta JSON inválida del LLM local: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LocalLLMError("El endpoint LLM local no devolvió un objeto JSON.")
    return parsed


def _get_json(
    url: str,
    *,
    api_key: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    parsed_url = urllib.parse.urlsplit(url)
    if parsed_url.scheme.lower() not in {"http", "https"} or parsed_url.username or parsed_url.password:
        raise LocalLLMError("El endpoint LLM debe usar HTTP(S) sin credenciales en la URL.")
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
        raise LocalLLMError(f"No se pudo consultar {url}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LocalLLMError(f"Respuesta JSON inválida de {url}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LocalLLMError("Respuesta inesperada del endpoint /models.")
    return parsed


class LocalLLMClient:
    """Cliente mínimo OpenAI-compatible para LM Studio, Ollama u otros servidores locales."""

    def __init__(
        self,
        base_url: str = DEFAULT_LOCAL_LLM_URL,
        *,
        model: str = "local-model",
        api_key: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        allow_remote: bool = False,
    ) -> None:
        self.base_url = _validate_base_url(base_url, allow_remote=allow_remote)
        self.model = model
        self.api_key = api_key
        self.timeout = float(timeout)
        self.allow_remote = allow_remote

    def list_models(self) -> list[str]:
        """Lista los identificadores de modelo disponibles en el servidor local."""
        data = _get_json(f"{self.base_url}/models", api_key=self.api_key, timeout=min(self.timeout, 10.0))
        items = data.get("data")
        if not isinstance(items, list):
            return []
        return [str(entry["id"]) for entry in items if isinstance(entry, dict) and entry.get("id")]

    def chat_complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.2,
        max_tokens: int = 800,
    ) -> str:
        """Invoca ``/chat/completions`` y devuelve el texto generado."""
        response = _post_json(
            f"{self.base_url}/chat/completions",
            {
                "model": self.model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            },
            api_key=self.api_key,
            timeout=self.timeout,
        )
        choices = response.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LocalLLMError("La respuesta de /chat/completions no contiene 'choices'.")
        first = choices[0]
        if not isinstance(first, dict):
            raise LocalLLMError("Formato de choice inválido.")
        message = first.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise LocalLLMError("La respuesta no contiene message.content en texto.")
        return str(message["content"]).strip()

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Invoca ``/embeddings`` para búsqueda semántica local offline."""
        if not texts:
            return []
        response = _post_json(
            f"{self.base_url}/embeddings",
            {"model": self.model, "input": texts},
            api_key=self.api_key,
            timeout=self.timeout,
        )
        data = response.get("data")
        if not isinstance(data, list):
            raise LocalLLMError("La respuesta de /embeddings no contiene 'data'.")
        vectors: list[list[float]] = []
        for entry in data:
            if isinstance(entry, dict) and isinstance(entry.get("embedding"), list):
                vectors.append([float(v) for v in entry["embedding"]])
        if len(vectors) != len(texts):
            raise LocalLLMError(f"Se esperaban {len(texts)} embeddings y se recibieron {len(vectors)}.")
        return vectors


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Similitud coseno entre dos vectores numéricos."""
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def summarize_assessment_local(
    doc: dict[str, Any],
    client: LocalLLMClient,
    *,
    lang: str = "es",
    max_findings: int = 20,
) -> dict[str, Any]:
    """Genera un resumen ejecutivo offline enviando solo datos locales al LLM en localhost."""
    findings = [f for f in (doc.get("findings") or []) if isinstance(f, dict)]
    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    sample: list[dict[str, str]] = []
    for item in findings:
        sev = str(item.get("severity") or "info").strip().lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
    for item in findings[:max_findings]:
        sample.append(
            {
                "id": str(item.get("finding_id") or item.get("id") or ""),
                "title": str(item.get("title") or ""),
                "severity": str(item.get("severity") or "info"),
                "status": str(item.get("status") or "open"),
            }
        )
    sys_prompt = (
        "Eres un analista senior de ciberseguridad. Redacta un resumen ejecutivo breve, "
        "claro y accionable en español sin inventar datos ni CVEs no presentes."
        if lang == "es"
        else "You are a senior cybersecurity analyst. Write a concise, actionable executive "
        "summary in English without inventing facts or CVEs."
    )
    user_payload = json.dumps(
        {
            "assessment_id": doc.get("assessment_id"),
            "title": doc.get("title"),
            "total_findings": len(findings),
            "severity_counts": sev_counts,
            "findings_sample": sample,
        },
        ensure_ascii=False,
    )
    summary = client.chat_complete(
        [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_payload},
        ]
    )
    return {
        "status": "ok",
        "model": client.model,
        "endpoint": client.base_url,
        "loopback_only": not client.allow_remote,
        "total_findings": len(findings),
        "severity_counts": sev_counts,
        "summary": summary,
    }


def semantic_search_findings(
    doc: dict[str, Any],
    query: str,
    client: LocalLLMClient,
    *,
    top_k: int = 5,
) -> list[dict[str, Any]]:
    """Rankea hallazgos de un assessment por similitud semántica usando embeddings locales."""
    findings = [f for f in (doc.get("findings") or []) if isinstance(f, dict)]
    if not findings or not query.strip():
        return []
    corpus = [
        f"{item.get('title') or ''}. {item.get('description') or ''} {item.get('severity') or ''}".strip()
        for item in findings
    ]
    vectors = client.embed([query.strip(), *corpus])
    q_vec = vectors[0]
    scored: list[tuple[float, dict[str, Any]]] = []
    for item, vec in zip(findings, vectors[1:]):
        scored.append((cosine_similarity(q_vec, vec), item))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [
        {
            "score": round(score, 4),
            "finding_id": str(item.get("finding_id") or item.get("id") or ""),
            "title": str(item.get("title") or ""),
            "severity": str(item.get("severity") or "info"),
        }
        for score, item in scored[: max(1, top_k)]
    ]
