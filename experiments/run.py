"""Evaluate labelled observations and publish a manifest only after all groups succeed."""

import argparse
import hashlib
import json
import platform
from collections import defaultdict
from pathlib import Path
from tempfile import NamedTemporaryFile

from experiments.metrics import CONFIGS, DATASETS, evaluate

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "experiments/results"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(data)
    Path(temp.name).replace(path)


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def run(source, out, rq, config, seeds, limit):
    if seeds != "observed":
        seeds = int(seeds)
    if (seeds != "observed" and seeds < 1) or limit < 1:
        raise ValueError("seeds and sample size must be positive")
    dataset = json.loads(source.read_bytes())
    inputs = dataset.get("inputs")
    paths = [source] if inputs is None else [source.parent / filename for filename in inputs]
    records = []
    provenance = []
    for path in paths:
        if not path.resolve().is_relative_to(source.parent.resolve()):
            raise ValueError("dataset outside bundle")
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        document = json.loads(raw)
        if not all(isinstance(document.get(k), str) and document[k].strip() for k in ("source", "license")):
            raise ValueError("dataset provenance and license are required")
        provenance.append({"source": document["source"], "license": document["license"], "sha256": digest(raw)})
        records.extend(document["records"])
    groups = defaultdict(list)
    seen = set()
    for row in records:
        question, model, seed = row["rq"], row["config"], row["seed"]
        if row["dataset"] not in DATASETS.get(question, set()) or model not in CONFIGS:
            raise ValueError("invalid question, dataset or configuration")
        if type(seed) is not int or seed < 0 or not isinstance(row["case"], str) or not row["case"].strip():
            raise ValueError("invalid seed or case identifier")
        key = (question, model, seed, row["dataset"], row["case"])
        if key in seen:
            raise ValueError(f"duplicate observation {key}")
        seen.add(key)
        if rq in ("all", question) and config in ("all", model) and (seeds == "observed" or seed < seeds):
            groups[question, model, seed].append(row)
    if not groups:
        raise ValueError("no matching observed runs")
    for question, model, _ in groups:
        if seeds != "observed" and any((question, model, i) not in groups for i in range(seeds)):
            raise ValueError(f"missing measured seed for {question}/{model}")
    outputs = {}
    for (question, model, seed), rows in sorted(groups.items()):
        by_dataset = defaultdict(list)
        for row in rows:
            by_dataset[row["dataset"]].append(row)
        batches = {}
        for name, batch in sorted(by_dataset.items()):
            selected = sorted(batch, key=lambda r: r["case"])[:limit]
            batches[name] = {"records": selected, "metrics": evaluate(question, selected)}
        path = Path(question) / model / f"{seed}.json"
        outputs[path] = encode(
            {
                "rq": question,
                "config": model,
                "seed": seed,
                "datasets": batches,
                "inputs": provenance,
                "python": platform.python_version(),
            }
        )
    files = {}
    for path, data in outputs.items():
        save(out / path, data)
        files[path.as_posix()] = digest(data)
    save(out / "f6-manifest.json", encode({"schema": 1, "files": files}))
    print(f"{len(files)} result file(s) from {len(paths)} dataset(s)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=ROOT / "experiments/datasets/pilot.json")
    parser.add_argument("--out", type=Path, default=RESULTS)
    parser.add_argument("--rq", choices=["all", *DATASETS], default="all")
    parser.add_argument("--config", choices=["all", *sorted(CONFIGS)], default="all")
    parser.add_argument("--seeds", default="1", help="required seed count, or observed to report incomplete cohorts")
    parser.add_argument("--limit", type=int, default=3)
    args = parser.parse_args()
    run(args.input, args.out, args.rq, args.config, args.seeds, args.limit)
