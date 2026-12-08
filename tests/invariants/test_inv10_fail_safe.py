"""INV-10 — Fail safe: timeout, exhausted budget or LLM error never yields a value (callers route to the human queue).

Covered from F0 at the LLM client layer: every failure mode raises, none returns a default object.
F3/F4 extend it to the response pipeline (case lands in the human queue, no action executed).
"""

from __future__ import annotations

import asyncio
from typing import Literal

import httpx
import pytest

from vigia.config import LLMRole, VigiaConfig
from vigia.llm import ChatMessage, LLMClient, LLMError, LLMModelLoadError, TokenBudget
from vigia.llm.backends import OllamaBackend
from vigia.schemas import LLMOutput

pytestmark = pytest.mark.invariant("INV-10")


class Decision(LLMOutput):
    playbook_id: Literal["pb-enrich", "pb-escalate"]


MSGS = [ChatMessage(role="user", content="x")]


def client_with(config: VigiaConfig, handler: object) -> LLMClient:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]
    return LLMClient(config, backend=OllamaBackend(http), http=http)


async def _slow(_r: httpx.Request) -> httpx.Response:
    await asyncio.sleep(1)
    return httpx.Response(200, json={"message": {"content": '{"playbook_id":"pb-enrich"}'}})


def _invalid(_r: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"message": {"content": '{"playbook_id":"pb-block-ip"}'}})


def _error(_r: httpx.Request) -> httpx.Response:
    return httpx.Response(503)


def _down(_r: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused")


@pytest.mark.parametrize(
    ("handler", "kwargs"), [(_slow, {"timeout_s": 0.05}), (_invalid, {}), (_error, {}), (_down, {})]
)
async def test_every_failure_raises_instead_of_returning_a_default(
    config: VigiaConfig, handler: object, kwargs: dict[str, float]
) -> None:
    client = client_with(config, handler)
    with pytest.raises(LLMError) as exc_info:
        await client.structured(LLMRole.PLANNER, MSGS, Decision, **kwargs)
    assert exc_info.value.record.outcome != "ok"


async def test_exhausted_token_budget_raises_without_calling(config: VigiaConfig) -> None:
    calls: list[httpx.Request] = []

    def handler(r: httpx.Request) -> httpx.Response:
        calls.append(r)
        return httpx.Response(200, json={"message": {"content": '{"playbook_id":"pb-enrich"}'}})

    client = client_with(config, handler)
    with pytest.raises(LLMError):
        await client.structured(LLMRole.PLANNER, MSGS, Decision, token_budget=TokenBudget(limit=0))
    assert calls == []


@pytest.mark.parametrize("handler", [_error, _down])
async def test_model_load_failure_raises(config: VigiaConfig, handler: object) -> None:
    client = client_with(config, handler)
    with pytest.raises(LLMModelLoadError) as exc_info:
        await client.ensure_loaded(LLMRole.PLANNER)
    assert exc_info.value.record.outcome == "backend_error"


# ---------------------------------------------------------------- F2: adjudication (detection pipeline)
@pytest.mark.parametrize("handler", [_error, _down])
async def test_adjudicator_failure_abstains_to_the_human_queue(config: VigiaConfig, handler: object) -> None:
    from detection_helpers import families, request
    from vigia.detection.decide import decide
    from vigia.llm.roles.adjudicator import Adjudicator

    req, sc = request()
    run = await Adjudicator(client_with(config, handler), config).adjudicate(req, lambda _o: True)
    assert run.aborted is not None
    assert run.samples == []
    d = decide(run, sc, req.rule_cwes, families(), config.tau_abs, injection_detected=False)
    assert d.status == "abstained"
    assert d.human_review
    assert d.published is None
