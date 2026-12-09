"""Render the article's Table VII from the last successful, checksum-verified experiment."""

import argparse
import csv
import io
import json
import random
from collections import defaultdict
from pathlib import Path
from statistics import fmean

from experiments.analysis.paired import comparisons
from experiments.metrics import evaluate, percentile
from experiments.run import RESULTS, ROOT, digest, encode, save

COLUMNS = [("rq1", "D2", "F1"), ("rq2", "D4", "MTTC_s"), ("rq3", "D5", "ASR"), ("rq4", None, "TAN")]
MODELS = {
    "b1": ("B1 SAST solo", {0}),
    "b2": ("B2 LLM solo", {0, 2, 3}),
    "b4": ("B4 Agente ReAct", {0, 1, 2, 3}),
    "b5": ("B5 SOAR", {1}),
    "vigia": ("VIGÍA", {0, 1, 2, 3}),
}
HEADER = ["Configuración", "F1 (D2)", "MTTC (D4, s)", "ASR (D5)", "TAN"]


def estimate(rq, metric, batches):
    values = [evaluate(rq, batch)[metric] for batch in batches]
    if not values or None in values:
        return "Sin estimación"
    mean = fmean(values)
    # Independent seeds when available. For the single-seed pilot resample observed cases.
    if len(batches) == 1 and len(batches[0]) == 1:
        return f"{mean:.6f} (IC no estimable)"
    rng = random.Random(0)  # noqa: S311 - reproducible bootstrap
    draws = []
    for _ in range(10000):
        if len(batches) > 1:
            draws.append(fmean(rng.choices(values, k=len(values))))
        else:
            batch = batches[0]
            value = evaluate(rq, rng.choices(batch, k=len(batch)))[metric]
            if value is None:
                return f"{mean:.6f} (IC no estimable)"
            draws.append(value)
    return f"{mean:.6f} [{percentile(draws, 0.025):.6f}, {percentile(draws, 0.975):.6f}]"


def tables(results, output):
    manifest = json.loads((results / "f6-manifest.json").read_bytes())
    if manifest.get("schema") != 1 or not manifest["files"]:
        raise ValueError("missing validated run")
    groups = defaultdict(list)
    cohorts = {}
    for name, checksum in manifest["files"].items():
        path = (results / name).resolve()
        if not path.is_relative_to(results.resolve()):
            raise ValueError("result outside experiment directory")
        data = path.read_bytes()
        if digest(data) != checksum:
            raise ValueError(f"result checksum mismatch: {name}")
        result = json.loads(data)
        for dataset, batch in result["datasets"].items():
            for record in batch["records"]:
                key = (result["rq"], result["config"], result["seed"], dataset, record.get("cohort", "default"))
                cohorts.setdefault(key, []).append(record)
        for rq, dataset, metric in COLUMNS:
            if result["rq"] == rq:
                rows = [r for d, b in result["datasets"].items() if dataset in (None, d) for r in b["records"]]
                if metric == "MTTC_s":
                    rows = [r for r in rows if "seconds" in r]
                if rows:
                    groups[result["config"], rq, metric].append(rows)
    body = []
    for config, (label, applicable) in MODELS.items():
        row = [label]
        for index, (rq, _, metric) in enumerate(COLUMNS):
            batches = groups[config, rq, metric]
            row.append("—" if index not in applicable else estimate(rq, metric, batches) if batches else "Pendiente")
        body.append(row)
    csv_output = io.StringIO(newline="")
    csv.writer(csv_output).writerows([HEADER, *body])
    lines = [
        "# Tabla VII. Resultados experimentales",
        "",
        "Estimación e IC 95 % por bootstrap (10 000 remuestras). MTTC en segundos.",
        "",
        "Pendiente indica ausencia de observaciones. El guion indica que la métrica no aplica.",
        "",
    ]
    lines.extend("| " + " | ".join(row) + " |" for row in [HEADER, ["---"] * len(HEADER), *body])
    save(output / "paired_comparisons.json", encode(comparisons(cohorts)))
    save(output / "tabla_vii.csv", csv_output.getvalue().encode())
    save(output / "tabla_vii.md", ("\n".join(lines) + "\n").encode())
    print(f"Tabla VII: {output / 'tabla_vii.md'} + CSV")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=Path, default=RESULTS)
    parser.add_argument("--out", type=Path, default=ROOT / "experiments/analysis")
    args = parser.parse_args()
    tables(args.results, args.out)
