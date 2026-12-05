"""LLMClient against a fake HTTP server (httpx.MockTransport) speaking the Ollama and vLLM wire formats."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any, Literal

import httpx
import pytest

from vigia.config import LLMBackendName, LLMRole, VigiaConfig
from vigia.llm import (
    ChatMessage,
    LLMBackendError,
    LLMBudgetExceeded,
    LLMCallRecord,
    LLMClient,
    LLMModelLoadError,
    LLMValidationError,
    TokenBudget,
)
from vigia.llm.backends import OllamaBackend, VLLMBackend, strip_think
from vigia.schemas import LLMOutput


class Verdict(LLMOutput):
    verdict: Literal["vulnerable", "not_vulnerable", "undetermined"]
    cwe: str


MSGS = [ChatMessage(role="system", content="task"), ChatMessage(role="user", content="data")]
Handler = Callable[[httpx.Request], httpx.Response]


def ollama_server(content: str, captured: list[dict[str, Any]], *, delay: float = 0.0) -> Handler:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:7b", "digest": "abc123"}]})
        captured.append(json.loads(request.content))
        if delay:
            await asyncio.sleep(delay)
        return httpx.Response(
            200,
            json={"message": {"role": "assistant", "content": content}, "prompt_eval_count": 11, "eval_count": 7},
        )

    return handler  # type: ignore[return-value]


def make_client(
    config: VigiaConfig, handler: Handler, records: list[LLMCallRecord], *, vllm: bool = False
) -> LLMClient:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    backend = VLLMBackend(http) if vllm else OllamaBackend(http)
    if vllm:
        config = config.model_copy(update={"llm": config.llm.model_copy(update={"backend": LLMBackendName.VLLM})})
    return LLMClient(config, backend=backend, http=http, recorder=records.append)


async def test_valid_output_returns_typed_value_and_record(config: VigiaConfig) -> None:
    captured: list[dict[str, Any]] = []
    records: list[LLMCallRecord] = []
    client = make_client(config, ollama_server('{"verdict":"vulnerable","cwe":"CWE-89"}', captured), records)

    result = await client.structured(LLMRole.ADJUDICATOR, MSGS, Verdict, seed=7, temperature=0.2)

    assert result.value == Verdict(verdict="vulnerable", cwe="CWE-89")
    payload = captured[0]
    assert payload["model"] == "qwen2.5-coder:7b"
    assert payload["format"] == Verdict.model_json_schema()
    assert payload["think"] is False
    assert payload["stream"] is False
    assert payload["options"] == {"temperature": 0.2, "seed": 7, "num_predict": 8000}
    rec = result.record
    assert records == [rec]
    assert (rec.outcome, rec.model, rec.model_digest, rec.seed) == ("ok", "qwen2.5-coder:7b", "abc123", 7)
    assert (rec.prompt_tokens, rec.completion_tokens) == (11, 7)
    assert rec.latency_ms >= 0
    assert len(rec.prompt_sha256) == 64


async def test_vllm_payload_uses_response_format_json_schema(config: VigiaConfig) -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '<think>x</think>{"verdict":"undetermined","cwe":"CWE-79"}'}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3},
            },
        )

    records: list[LLMCallRecord] = []
    client = make_client(config, handler, records, vllm=True)
    result = await client.structured(LLMRole.ADJUDICATOR, MSGS, Verdict)

    assert result.value.verdict == "undetermined"
    assert str(captured[0]["model"]) == "Qwen/Qwen2.5-Coder-7B-Instruct-AWQ"
    assert captured[0]["response_format"]["type"] == "json_schema"
    assert captured[0]["response_format"]["json_schema"]["schema"] == Verdict.model_json_schema()
    assert records[0].backend is LLMBackendName.VLLM


@pytest.mark.parametrize(
    "bad_output",
    [
        "not json at all",
        '{"verdict":"maybe","cwe":"CWE-89"}',  # outside the enum
        '{"verdict":"vulnerable"}',  # missing field
        '{"verdict":"vulnerable","cwe":"CWE-89","run":"rm -rf /"}',  # extra field
    ],
)
async def test_invalid_output_is_rejected_and_recorded(config: VigiaConfig, bad_output: str) -> None:
    records: list[LLMCallRecord] = []
    client = make_client(config, ollama_server(bad_output, []), records)
    with pytest.raises(LLMValidationError) as exc_info:
        await client.structured(LLMRole.ADJUDICATOR, MSGS, Verdict)
    assert exc_info.value.raw_output == bad_output
    assert records[-1].outcome == "claim_rejected"


async def test_timeout_raises_budget_exceeded(config: VigiaConfig) -> None:
    records: list[LLMCallRecord] = []
    client = make_client(config, ollama_server('{"verdict":"vulnerable","cwe":"CWE-89"}', [], delay=1.0), records)
    with pytest.raises(LLMBudgetExceeded):
        await client.structured(LLMRole.PLANNER, MSGS, Verdict, timeout_s=0.05)
    assert records[-1].outcome == "budget_exceeded"


async def test_timeout_cannot_exceed_deliberative_budget(config: VigiaConfig) -> None:
    cfg = config.model_copy(
        update={"llm_budget": config.llm_budget.model_copy(update={"deliberative_timeout_s": 0.05})}
    )
    client = make_client(cfg, ollama_server('{"verdict":"vulnerable","cwe":"CWE-89"}', [], delay=1.0), [])
    with pytest.raises(LLMBudgetExceeded):
        await client.structured(LLMRole.PLANNER, MSGS, Verdict, timeout_s=999)


async def test_token_budget_is_charged_and_enforced(config: VigiaConfig) -> None:
    captured: list[dict[str, Any]] = []
    client = make_client(config, ollama_server('{"verdict":"vulnerable","cwe":"CWE-89"}', captured), [])
    budget = TokenBudget(limit=20)
    await client.structured(LLMRole.PLANNER, MSGS, Verdict, token_budget=budget)
    assert budget.used == 18  # 11 prompt + 7 completion
    assert captured[0]["options"]["num_predict"] == 20
    budget.charge(10)
    with pytest.raises(LLMBudgetExceeded):
        await client.structured(LLMRole.PLANNER, MSGS, Verdict, token_budget=budget)
    assert len(captured) == 1  # the exhausted call never reached the server


async def test_http_error_raises_backend_error(config: VigiaConfig) -> None:
    records: list[LLMCallRecord] = []
    client = make_client(config, lambda _r: httpx.Response(500, json={"error": "boom"}), records)
    with pytest.raises(LLMBackendError):
        await client.structured(LLMRole.PLANNER, MSGS, Verdict)
    assert records[-1].outcome == "backend_error"


async def test_schema_must_be_strict_llm_output(config: VigiaConfig) -> None:
    from pydantic import BaseModel

    class Loose(BaseModel):
        x: int

    client = make_client(config, ollama_server("{}", []), [])
    with pytest.raises(TypeError):
        await client.structured(LLMRole.PLANNER, MSGS, Loose)  # type: ignore[type-var]


def test_strip_think() -> None:
    assert strip_think('<think>\nreasoning\n</think>\n{"a":1}') == '{"a":1}'
    assert strip_think('{"a":1}') == '{"a":1}'


async def test_ensure_loaded_sends_empty_generate_with_keep_alive(config: VigiaConfig) -> None:
    seen: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, json.loads(request.content)))
        return httpx.Response(200, json={"done": True})

    client = make_client(config, handler, [])
    rec = await client.ensure_loaded(LLMRole.ADJUDICATOR)
    assert rec.outcome == "ok"
    assert rec.model == "qwen2.5-coder:7b"
    assert seen == [("/api/generate", {"model": "qwen2.5-coder:7b", "keep_alive": "30m", "stream": False})]


async def test_ensure_loaded_timeout_raises(config: VigiaConfig) -> None:
    cfg = config.model_copy(update={"llm": config.llm.model_copy(update={"model_load_timeout_s": 0.05})})

    async def slow(_r: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1)
        return httpx.Response(200, json={"done": True})

    client = make_client(cfg, slow, [])  # type: ignore[arg-type]
    with pytest.raises(LLMModelLoadError) as exc_info:
        await client.ensure_loaded(LLMRole.PLANNER)
    assert exc_info.value.record.outcome == "timeout"


async def test_ensure_loaded_http_error_raises(config: VigiaConfig) -> None:
    client = make_client(config, lambda _r: httpx.Response(404, json={"error": "model not found"}), [])
    with pytest.raises(LLMModelLoadError) as exc_info:
        await client.ensure_loaded(LLMRole.PLANNER)
    assert exc_info.value.record.outcome == "backend_error"
