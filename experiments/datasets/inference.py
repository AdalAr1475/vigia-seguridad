"""Tool-free experiment client, using the deployment or a loopback-only GGUF server."""

import hashlib
import os
from contextlib import asynccontextmanager
from pathlib import Path

import httpx

from vigia.llm.backends import BackendResponse
from vigia.llm.client import LLMClient

WEIGHTS = "7f4030143c1c477224c5434f8272c662a8b042079a0a584f0a27a1684fe2e1fa"
PORTABLE = "llama.cpp-b13107-vulkan"
CPU = "llama.cpp-b13107-cpu"
PORTS = {PORTABLE: 18766, CPU: 18767}


class LocalGGUF:
    def __init__(self, http):
        self.http = http

    async def ensure_loaded(self, base_url, model, keep_alive):
        response = await self.http.get("/v1/models")
        response.raise_for_status()
        if model not in {item["id"] for item in response.json()["data"]}:
            raise ValueError("unexpected local model alias")
        props = await self.http.get("/props")
        props.raise_for_status()
        model_path = Path(props.json()["model_path"])
        if not model_path.is_absolute():
            model_path = Path(__file__).parent / "cache/llama-b13107" / model_path
        with model_path.open("rb") as stream:
            self.weights = hashlib.file_digest(stream, "sha256").hexdigest()
        if self.weights != WEIGHTS:
            raise ValueError("unexpected GGUF weights")

    async def chat(self, base_url, request):
        response = await self.http.post(
            "/v1/chat/completions",
            json={
                "model": request.model,
                "messages": [{"role": m.role, "content": m.content} for m in request.messages],
                "temperature": request.temperature,
                "seed": request.seed,
                "max_tokens": request.max_tokens,
                "chat_template_kwargs": {"enable_thinking": False},
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": request.schema_name, "schema": request.json_schema},
                },
            },
        )
        response.raise_for_status()
        data = response.json()
        usage = data["usage"]
        return BackendResponse(
            data["choices"][0]["message"]["content"], usage["prompt_tokens"], usage["completion_tokens"], self.weights
        )


@asynccontextmanager
async def experiment_client(cfg):
    runtime = os.getenv("VIGIA_F6_RUNTIME")
    if runtime in PORTS:
        async with (
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{PORTS[runtime]}",
                              trust_env=False, timeout=cfg.llm.request_timeout_s) as http,
            LLMClient(cfg, backend=LocalGGUF(http), http=http) as client,
        ):
            yield client
    else:
        async with LLMClient(cfg) as client:
            yield client


def call_record(record):
    result = record.model_dump(mode="json")
    runtime = os.getenv("VIGIA_F6_RUNTIME")
    if runtime in PORTS:
        result["backend"] = runtime
    return result
