"""Assemble the measured protocol inputs and per-case model service times."""

import json
from pathlib import Path

from experiments.run import ROOT, encode, save

DATA = ROOT / "experiments/datasets"


def build(directory: Path):
    inputs = ["pilot.json", "claims.json", "coupling.json", "response_b5.json"]
    timing = []
    for path in sorted((directory / "protocol").glob("*.json")):
        if path.name == "timing.json":
            continue
        rows = json.loads(path.read_bytes())["records"]
        if not rows:
            raise ValueError(f"empty measurements: {path}")
        if rows[0]["config"] == "b1" and any("codeql_lines" not in row for row in rows):
            continue  # Legacy scanner output did not attest per-file extraction.
        inputs.append(path.relative_to(directory).as_posix())
        for row in rows:
            calls = row.get("calls")
            if not calls:
                continue
            timing.append(
                {
                    **{k: row[k] for k in ("case", "seed", "config", "dataset")},
                    "rq": "rq5",
                    "cohort": row.get("cohort", "default"),
                    "seconds": sum(call["latency_ms"] for call in calls) / 1000,
                    "tokens": sum((call["prompt_tokens"] or 0) + (call["completion_tokens"] or 0) for call in calls),
                    "attempts": len(calls),
                    "backend": calls[0]["backend"],
                }
            )
    if timing:
        save(
            directory / "protocol/timing.json",
            encode(
                {
                    "source": "Inference time per case including retries, excluding model loading.",
                    "license": "Local measurements",
                    "records": timing,
                }
            ),
        )
        inputs.append("protocol/timing.json")
    save(directory / "protocol.json", encode({"inputs": inputs}))


if __name__ == "__main__":
    build(DATA)
