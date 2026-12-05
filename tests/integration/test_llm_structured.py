"""F0 done-criterion: a structured call against the real LLM server returns a schema-valid object."""

from __future__ import annotations

from typing import Literal

import pytest
from pydantic import Field

from vigia.config import LLMRole, VigiaConfig, load_config
from vigia.llm import ChatMessage, LLMCallRecord, LLMClient
from vigia.schemas import LLMOutput

pytestmark = pytest.mark.integration


class Indicator(LLMOutput):
    kind: Literal["ipv4", "url", "sha256", "user", "process"]
    value: str = Field(min_length=1, max_length=256)


class Extraction(LLMOutput):
    indicators: list[Indicator] = Field(max_length=10)
    summary: str = Field(max_length=200)


class Adjudication(LLMOutput):
    verdict: Literal["vulnerable", "not_vulnerable", "undetermined"]
    cwe: str = Field(pattern=r"^CWE-\d{1,4}$")


@pytest.fixture
def live_config() -> VigiaConfig:
    return load_config()


async def test_planner_model_structured_call(live_config: VigiaConfig) -> None:
    records: list[LLMCallRecord] = []
    async with LLMClient(live_config, recorder=records.append) as client:
        load = await client.ensure_loaded(LLMRole.EXTRACTOR)  # D-010: load outside the deliberative budget
        assert load.outcome == "ok"
        result = await client.structured(
            LLMRole.EXTRACTOR,
            [
                ChatMessage(
                    role="system", content="Extract indicators of compromise. Answer only with the JSON object."
                ),
                ChatMessage(
                    role="user", content="Failed login for user admin from 203.0.113.7 via http://lab.local/login"
                ),
            ],
            Extraction,
            seed=0,
            temperature=0.0,
            max_tokens=512,
        )
    assert isinstance(result.value, Extraction)
    rec = records[0]
    assert rec.outcome == "ok"
    assert rec.model == live_config.llm.active.models[LLMRole.EXTRACTOR]
    assert rec.completion_tokens is not None
    assert rec.completion_tokens > 0
    if live_config.llm.backend == "ollama":
        assert rec.model_digest, "Ollama must report the model digest"


async def test_adjudicator_model_structured_call(live_config: VigiaConfig) -> None:
    async with LLMClient(live_config) as client:
        load = await client.ensure_loaded(LLMRole.ADJUDICATOR)  # D-010
        assert load.outcome == "ok"
        result = await client.structured(
            LLMRole.ADJUDICATOR,
            [
                ChatMessage(role="system", content="Classify the code. Answer only with the JSON object."),
                ChatMessage(role="user", content='cur.execute("SELECT * FROM users WHERE id=" + request.args["id"])'),
            ],
            Adjudication,
            seed=0,
            temperature=0.0,
            max_tokens=256,
        )
    assert isinstance(result.value, Adjudication)
    assert result.record.outcome == "ok"
