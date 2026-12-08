"""HTTP backends for the LLM server (Ollama for profile ``cpu``, vLLM for profile ``gpu``).

Interfaces verified against the pinned versions (docs/DECISIONS.md):

* Ollama 0.40.21 ``POST /api/chat``: ``format`` takes a JSON Schema, ``think: false`` disables reasoning output,
  ``options.{temperature,seed,num_predict}``; the reply carries ``message.content``, ``prompt_eval_count`` and
  ``eval_count``.
* vLLM v0.34.0 ``POST /v1/chat/completions``: ``response_format={"type": "json_schema", ...}``.

INV-2: payloads are built by pure functions that never include ``tools``, ``tool_choice`` or ``functions``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from vigia.config import LLMBackendName

FORBIDDEN_PAYLOAD_KEYS = frozenset({"tools", "tool_choice", "functions", "function_call"})

_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.DOTALL)


@dataclass(frozen=True, slots=True)
class ChatTurn:
    role: str
    content: str


@dataclass(frozen=True, slots=True)
class BackendRequest:
    model: str
    messages: tuple[ChatTurn, ...]
    json_schema: dict[str, Any]
    schema_name: str
    seed: int
    temperature: float
    max_tokens: int


@dataclass(frozen=True, slots=True)
class BackendResponse:
    content: str
    prompt_tokens: int | None
    completion_tokens: int | None
    model_digest: str | None


class LLMBackend(Protocol):
    name: LLMBackendName

    async def chat(self, base_url: str, request: BackendRequest) -> BackendResponse: ...

    async def ensure_loaded(self, base_url: str, model: str, keep_alive: str) -> None: ...

    async def unload(self, base_url: str, model: str) -> None: ...

    async def embed(self, base_url: str, model: str, texts: list[str], keep_alive: str) -> list[list[float]]: ...


def strip_think(text: str) -> str:
    """Remove ``<think>…</think>`` blocks some models emit before the JSON answer."""
    return _THINK_BLOCK.sub("", text).strip()


def _assert_no_tools(payload: dict[str, Any]) -> dict[str, Any]:
    leaked = FORBIDDEN_PAYLOAD_KEYS & payload.keys()
    if leaked:  # defensive: unreachable through the builders below
        raise AssertionError(f"tool fields are forbidden in LLM payloads (INV-2): {sorted(leaked)}")
    return payload


def build_ollama_payload(request: BackendRequest) -> dict[str, Any]:
    return _assert_no_tools(
        {
            "model": request.model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "stream": False,
            "format": request.json_schema,
            "think": False,
            "options": {
                "temperature": request.temperature,
                "seed": request.seed,
                "num_predict": request.max_tokens,
            },
        }
    )


def build_vllm_payload(request: BackendRequest) -> dict[str, Any]:
    return _assert_no_tools(
        {
            "model": request.model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": request.schema_name, "schema": request.json_schema, "strict": True},
            },
            "temperature": request.temperature,
            "seed": request.seed,
            "max_tokens": request.max_tokens,
            "stream": False,
        }
    )


class OllamaBackend:
    name = LLMBackendName.OLLAMA

    def __init__(self, http: httpx.AsyncClient) -> None:
        self._http = http
        self._digests: dict[tuple[str, str], str | None] = {}

    async def _digest(self, base_url: str, model: str) -> str | None:
        key = (base_url, model)
        if key not in self._digests:
            resp = await self._http.get(f"{base_url}/api/tags")
            resp.raise_for_status()
            digest: str | None = None
            for entry in resp.json().get("models", []):
                if entry.get("name") == model or entry.get("model") == model:
                    digest = entry.get("digest")
                    break
            self._digests[key] = digest
        return self._digests[key]

    async def ensure_loaded(self, base_url: str, model: str, keep_alive: str) -> None:
        # Ollama docs: a generate request with an empty prompt loads the model into memory without inference.
        # No HTTP timeout here: the caller bounds the load with asyncio (llm.model_load_timeout_s).
        resp = await self._http.post(
            f"{base_url}/api/generate", json={"model": model, "keep_alive": keep_alive, "stream": False}, timeout=None
        )
        resp.raise_for_status()

    async def unload(self, base_url: str, model: str) -> None:
        # Ollama docs: keep_alive 0 unloads the model immediately (frees RAM/VRAM for CodeQL on small machines).
        resp = await self._http.post(
            f"{base_url}/api/generate", json={"model": model, "keep_alive": 0, "stream": False}, timeout=None
        )
        resp.raise_for_status()

    async def embed(self, base_url: str, model: str, texts: list[str], keep_alive: str) -> list[list[float]]:
        # Ollama 0.40 `POST /api/embed`: {"model", "input": [...]} -> {"embeddings": [[...], ...]}
        resp = await self._http.post(
            f"{base_url}/api/embed", json={"model": model, "input": texts, "keep_alive": keep_alive}, timeout=None
        )
        resp.raise_for_status()
        vectors = resp.json()["embeddings"]
        return [[float(x) for x in v] for v in vectors]

    async def chat(self, base_url: str, request: BackendRequest) -> BackendResponse:
        resp = await self._http.post(f"{base_url}/api/chat", json=build_ollama_payload(request))
        resp.raise_for_status()
        body = resp.json()
        return BackendResponse(
            content=strip_think(str(body.get("message", {}).get("content", ""))),
            prompt_tokens=body.get("prompt_eval_count"),
            completion_tokens=body.get("eval_count"),
            model_digest=await self._digest(base_url, request.model),
        )


class VLLMBackend:
    name = LLMBackendName.VLLM

    def __init__(self, http: httpx.AsyncClient) -> None:
        self._http = http

    async def ensure_loaded(self, base_url: str, model: str, keep_alive: str) -> None:
        # vLLM keeps its model resident; readiness is the health endpoint.
        del model, keep_alive
        resp = await self._http.get(f"{base_url}/health")
        resp.raise_for_status()

    async def unload(self, base_url: str, model: str) -> None:
        del base_url, model  # vLLM servers keep their model resident by design (reference hardware)

    async def embed(self, base_url: str, model: str, texts: list[str], keep_alive: str) -> list[list[float]]:
        # OpenAI-compatible `POST /v1/embeddings`; not deployed on the development machine (D-022).
        del keep_alive
        resp = await self._http.post(f"{base_url}/v1/embeddings", json={"model": model, "input": texts})
        resp.raise_for_status()
        data = sorted(resp.json()["data"], key=lambda d: d["index"])
        return [[float(x) for x in d["embedding"]] for d in data]

    async def chat(self, base_url: str, request: BackendRequest) -> BackendResponse:
        resp = await self._http.post(f"{base_url}/v1/chat/completions", json=build_vllm_payload(request))
        resp.raise_for_status()
        body = resp.json()
        usage = body.get("usage") or {}
        content = body["choices"][0]["message"].get("content") or ""
        return BackendResponse(
            content=strip_think(str(content)),
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            model_digest=None,  # vLLM does not expose a weight digest; the HF revision is pinned in docker-compose.yml
        )


def make_backend(name: LLMBackendName, http: httpx.AsyncClient) -> LLMBackend:
    if name is LLMBackendName.OLLAMA:
        return OllamaBackend(http)
    return VLLMBackend(http)
