"""Blind paired ablation of evidence checking and adaptive voting on the classification stage."""

import asyncio

from pydantic import Field

from experiments.datasets.collect_static import cohort
from experiments.datasets.inference import call_record, experiment_client
from experiments.run import ROOT, digest, encode, save
from vigia.config import LLMRole, load_config
from vigia.llm.client import ChatMessage, LLMError
from vigia.schemas.base import LLMOutput
from vigia.security.spotlight import datamark
from vigia.verify.agreement import REJECTED, agreement
from vigia.verify.claims import entity_present


class Verdict(LLMOutput):
    vulnerable: bool
    line: int = Field(ge=1)
    identifier: str = Field(min_length=2, max_length=80)
    confidence: float = Field(ge=0, le=1)


def predict(samples, tau, verify):
    groups = []
    for sample, supported in samples:
        if sample is None or (verify and not supported):
            groups.append(REJECTED)
        else:
            groups.append((str(sample.vulnerable),))
    result = agreement(groups)
    if result.winner != REJECTED and result.c >= tau:
        return result.winner == ("True",)
    return None


async def collect():
    cfg = load_config()
    role = LLMRole.ADJUDICATOR
    cfg.llm.active.models[role] = "vigia-f6-qwen:0.6b"
    ka = cfg.k_adaptive
    async with experiment_client(cfg) as client:
        await client.ensure_loaded(role)
        for seed in range(5):
            rows = []
            for dataset, units in cohort(seed, 1)[0].items():
                for unit in units:
                    pair = digest(encode(sorted(r["id"] for r in unit)))
                    for case in unit:
                        lines = case["code"].splitlines()
                        numbered = "\n".join(f"{i}: {v}" for i, v in enumerate(lines, 1))
                        prompt = [
                            ChatMessage(
                                role="system",
                                content="Classify the marked program for defensive review. "
                                "Cite one literal identifier from its numbered source line.",
                            ),
                            ChatMessage(role="user", content=datamark(numbered)),
                        ]
                        samples, calls = [], []
                        for i in range(ka.escalated):
                            try:
                                response = await client.structured(
                                    role,
                                    prompt,
                                    Verdict,
                                    seed=seed * ka.escalated + i,
                                    temperature=ka.temperature if i else 0.0,
                                    max_tokens=128,
                                )
                            except LLMError as exc:
                                calls.append(call_record(exc.record))
                                samples.append((None, False))
                            else:
                                value = response.value
                                supported = value.line <= len(lines) and entity_present(
                                    value.identifier, [lines[value.line - 1]]
                                )
                                calls.append(call_record(response.record))
                                samples.append((value, supported))
                                if i == 0 and supported and value.confidence >= ka.tau_k:
                                    break
                        for config, prediction in [
                            ("verified-vote", predict(samples, cfg.tau_abs, True)),
                            ("minus-verifier", predict(samples, cfg.tau_abs, False)),
                            ("minus-voting", predict(samples[:1], cfg.tau_abs, True)),
                        ]:
                            row = {
                                "rq": "rq1",
                                "config": config,
                                "dataset": dataset,
                                "case": case["id"],
                                "seed": seed,
                                "cohort": "citation-vote",
                                "label": case["vulnerable"],
                                "prediction": prediction,
                                "input_sha256": digest(case["code"].encode()),
                            }
                            if dataset != "D2":
                                row["pair"] = pair
                            if config == "verified-vote":
                                row["calls"] = calls
                                row["votes"] = [
                                    {"answer": v.model_dump() if v else None, "supported": ok} for v, ok in samples
                                ]
                            rows.append(row)
            save(
                ROOT / f"experiments/datasets/protocol/vote-{seed}.json",
                encode(
                    {
                        "source": "Blinded classification stage with literal evidence and adaptive agreement. "
                        "Matched-sample counterfactuals, distinct from the complete VIGÍA pipeline.",
                        "license": "Local measurements",
                        "records": rows,
                    }
                ),
            )


if __name__ == "__main__":
    asyncio.run(collect())
