"""Adjudicator with a scripted Ollama: adaptive sampling (k=1 → k=5 at T=0.7), prompt layout and budget abort."""

from __future__ import annotations

from detection_helpers import CODE, ScriptedOllama, answer, families, request, scripted_client
from vigia.config import VigiaConfig
from vigia.detection.decide import Decision, check_sample, decide
from vigia.llm import LLMCallRecord
from vigia.llm.roles.adjudicator import AdjudicationRun, Adjudicator
from vigia.security.spotlight import DEFAULT_MARKER


async def _adjudicate(config: VigiaConfig, contents: list[str]) -> tuple[ScriptedOllama, AdjudicationRun, Decision]:
    server = ScriptedOllama(contents)
    records: list[LLMCallRecord] = []
    adj = Adjudicator(scripted_client(config, server, records), config)
    req, slice_content = request()
    run = await adj.adjudicate(req, lambda o: check_sample(o, slice_content, req.rule_cwes, families()).ok)
    decision = decide(run, slice_content, req.rule_cwes, families(), config.tau_abs, injection_detected=False)
    return server, run, decision


async def test_confident_supported_answer_needs_one_sample(config: VigiaConfig) -> None:
    server, run, d = await _adjudicate(config, [answer()])
    assert len(server.payloads) == 1
    assert not run.escalated
    assert d.status == "adjudicated"


async def test_low_confidence_escalates_to_k5_at_t07(config: VigiaConfig) -> None:
    server, run, d = await _adjudicate(config, [answer(confidence=0.3), answer()])
    ka = config.k_adaptive
    assert run.escalated
    assert len(server.payloads) == ka.escalated
    temps = [p["options"]["temperature"] for p in server.payloads]
    assert temps[1:] == [ka.temperature] * (ka.escalated - 1)
    seeds = [p["options"]["seed"] for p in server.payloads]
    assert len(set(seeds)) == len(seeds)
    assert d.agreement is not None
    assert d.agreement.k == ka.escalated


async def test_unsupported_first_answer_escalates(config: VigiaConfig) -> None:
    server, run, _ = await _adjudicate(config, [answer(entities=("os.system",)), answer()])
    assert run.escalated
    assert len(server.payloads) == config.k_adaptive.escalated


async def test_label_outside_the_slice_fails_the_schema_and_escalates(config: VigiaConfig) -> None:
    server, run, _ = await _adjudicate(config, [answer(cited=("E9",)), answer()])
    first = run.samples[0]
    assert first.output is None
    assert first.rejected_reason == "schema validation failed"
    assert len(server.payloads) == config.k_adaptive.escalated


async def test_prompt_is_datamarked_code_last_and_schema_constrained(config: VigiaConfig) -> None:
    server, _, _ = await _adjudicate(config, [answer()])
    payload = server.payloads[0]
    system, user = (m["content"] for m in payload["messages"])
    assert DEFAULT_MARKER in system
    sink = CODE[-1][2]
    assert sink not in user  # never verbatim: words are interleaved with the marker
    assert sink.replace(" ", DEFAULT_MARKER) in user
    # untrusted code is the last block: no instruction follows it
    assert user.rstrip().endswith(f"{sink.replace(' ', DEFAULT_MARKER)}\nCODE>>>")
    fmt = payload["format"]
    assert fmt["properties"]["cited_evidence"]["items"]["enum"] == ["E1", "E2", "E3"]
    assert "tools" not in payload


async def test_budget_exhaustion_aborts_to_the_human_queue(config: VigiaConfig) -> None:
    cfg = config.model_copy(update={"detection": config.detection.model_copy(update={"max_tokens_per_finding": 1500})})
    server, run, d = await _adjudicate(cfg, [answer(confidence=0.1)])
    assert run.aborted is not None
    assert run.aborted.startswith("budget_exceeded")
    assert len(server.payloads) < config.k_adaptive.escalated
    assert d.status == "abstained"
    assert d.human_review
    assert d.published is None
