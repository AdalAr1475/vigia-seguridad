"""Measure the CPU profile against the same B3 inputs, prompts, weights and seeds."""

import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from experiments.datasets.collect_retrieval import collect
from experiments.datasets.inference import CPU
from experiments.run import ROOT, encode, save


async def profile():
    if os.getenv("VIGIA_F6_RUNTIME") != CPU:
        raise ValueError("the CPU-only server is required")
    directory = ROOT / "experiments/datasets/protocol"
    for seed in range(5):
        gpu = {r["case"]: r for r in json.loads((directory / f"b3-{seed}.json").read_bytes())["records"]}
        with TemporaryDirectory() as scratch:
            out = Path(scratch) / "observations.json"
            await collect(seed, 1, "vigia-f6-qwen:0.6b", out)
            cpu = json.loads(out.read_bytes())
        rows = []
        for row in cpu["records"]:
            control = gpu.pop(row["case"])
            calls = row["calls"]
            for k in ("prompt_sha256", "schema_sha256", "model_digest", "seed"):
                if control["calls"][0][k] != calls[0][k]:
                    raise ValueError(f"unmatched CPU/GPU {k}")
            if any(call["outcome"] != "ok" for call in calls):
                raise ValueError("CPU inference failed")
            rows.append({
                "rq":"rq5", "config":"b3-cpu", "seed":seed, "dataset":row["dataset"], "case":row["case"],
                "seconds":sum(call["latency_ms"] for call in calls)/1000,
                "tokens":sum(call["prompt_tokens"] + call["completion_tokens"] for call in calls),
                "backend":CPU, "trace":calls,
            })
        if gpu:
            raise ValueError("unmatched GPU cases")
        save(directory / f"profile-cpu-{seed}.json", encode({
            "source":"RQ5 CPU inference on the paired B3 prompts and weights", "license":"Local measurements",
            "records":rows,
        }))


if __name__ == "__main__":
    asyncio.run(profile())
