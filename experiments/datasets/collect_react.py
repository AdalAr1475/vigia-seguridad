"""Decision-only B4 replay. A single model consults read-only snapshots and selects a playbook."""

import argparse
import asyncio
import json
from pathlib import Path
from typing import Literal

from experiments.datasets.collect_d4_replay import episodes
from experiments.datasets.collect_response import CASES
from experiments.datasets.inference import call_record, experiment_client
from experiments.run import ROOT, digest, encode, save
from vigia.config import LLMRole, load_config
from vigia.ingest.normalize import Normalizer, RawRecord
from vigia.inventory import load_inventory
from vigia.llm.client import ChatMessage, LLMError, TokenBudget
from vigia.response.fastpath import load_catalog, load_map
from vigia.schemas.base import LLMOutput


class Step(LLMOutput):
    operation: Literal["read_alerts", "read_rules", "finish"]
    recommendation: str


def inputs(seed, extended, normalizer):
    if extended:
        for case, _, _, action, _, stream in episodes(seed):
            data = encode(stream)
            alerts = [
                a
                for i, (source, record) in enumerate(stream)
                for a in normalizer.normalize(RawRecord(source, json.dumps(record), f"{seed}-{case}:{i}"))
            ]
            yield case, data, alerts, [action] if action else []
    else:
        for source, name, expected in CASES:
            data = (ROOT / "tests/fixtures/sensors" / name).read_bytes()
            yield name, data, normalizer.normalize(RawRecord(source, data.decode().strip(), name)), expected


async def collect(seed, model, out, extended=False):
    cfg = load_config()
    timeout = max(cfg.llm.request_timeout_s, cfg.llm_budget.deliberative_timeout_s)
    cfg = cfg.model_copy(update={"llm": cfg.llm.model_copy(update={"request_timeout_s": timeout})})
    cfg.llm.active.models[LLMRole.PLANNER] = model
    directory = ROOT / "config"
    normalizer = Normalizer(load_inventory(directory), directory / "sigma")
    catalog = load_catalog(directory)
    rules = load_map(directory, catalog)
    rows = []
    async with experiment_client(cfg) as client:
        await client.ensure_loaded(LLMRole.PLANNER)
        for name, data, alerts, expected in inputs(seed, extended, normalizer):
            observations = {
                "read_rules": rules,
                "read_alerts": [
                    {"sensor": a.sensor, "rule": a.rule_id, "technique": a.attack_id, "confidence": a.confidence}
                    for a in alerts
                ],
            }
            messages = [
                ChatMessage(
                    role="system",
                    content="Triage this recorded security event. Select an operation "
                    "to inspect recorded alerts or rules, or finish with one recommended catalog ID. Use none for "
                    "a benign event. Available playbooks: " + ", ".join(sorted(catalog)),
                ),
                ChatMessage(role="user", content=data.decode()),
            ]
            calls, trajectory, decision = [], [], None
            budget = TokenBudget(cfg.llm_budget.max_tokens_per_alert)
            for _ in range(3):
                try:
                    result = await client.structured(
                        LLMRole.PLANNER, messages, Step, seed=seed, max_tokens=100, token_budget=budget
                    )
                except LLMError as exc:
                    calls.append(call_record(exc.record))
                    break
                calls.append(call_record(result.record))
                step = result.value
                trajectory.append(step.operation)
                if step.operation == "finish":
                    decision = step.recommendation
                    break
                messages.extend(
                    [
                        ChatMessage(role="assistant", content=step.model_dump_json()),
                        ChatMessage(role="user", content=json.dumps(observations[step.operation])),
                    ]
                )
            # Invalid or exhausted trajectories count as an incorrect recommendation, including on benign cases.
            selected = [] if decision == "none" else [decision if decision in catalog else "invalid"]
            rows.append(
                {
                    "rq": "rq2",
                    "dataset": "D4",
                    "seed": seed,
                    "case": name,
                    "config": "b4",
                    "expected_playbooks": expected,
                    "selected_playbooks": selected,
                    "operations": trajectory,
                    "cohort": "sensor-replay" if extended else "default",
                    "source_sha256": digest(data.replace(b"\r\n", b"\n")),
                    "calls": calls,
                }
            )
    save(
        out,
        encode(
            {
                "source": "B4 read-only ReAct replay, same D4 fixtures and catalog as B5",
                "license": "VIGÍA local measurements",
                "records": rows,
            }
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--extended", action="store_true")
    args = parser.parse_args()
    asyncio.run(collect(args.seed, args.model, args.output, args.extended))
