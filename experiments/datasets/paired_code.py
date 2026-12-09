"""Read blinded D1/D3 functions and keep pairing keys and truth outside the model input."""

import ast
import json
from collections import defaultdict
from pathlib import Path

import yaml

from experiments.run import ROOT, digest

PRIMEVUL = "384758c25142b640f1768bb0d334c43f315c580022ae94973c66e77128fb3821"


def primevul(path):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if digest(raw) != PRIMEVUL:
        raise ValueError("unexpected PrimeVul paired-test release")
    groups = defaultdict(list)
    for line in raw.splitlines():
        row = json.loads(line)
        groups[row["project"], row["commit_id"], row["file_name"]].append(row)
    pairs = []
    for rows in groups.values():
        if len(rows) == 2 and {r["target"] for r in rows} == {0, 1}:
            pairs.append(
                [
                    {
                        "id": str(r["idx"]),
                        "code": r["func"],
                        "vulnerable": bool(r["target"]),
                        "commit": r["commit_id"],
                        "project": r["project_url"],
                        "cve": r["cve"],
                        "file": r["file_name"],
                    }
                    for r in rows
                ]
            )
    return pairs


def symbol_source(path, symbol):
    source = path.read_text(encoding="utf-8")
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == symbol:
            return ast.get_source_segment(source, node)
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == symbol for t in node.targets):
            return ast.get_source_segment(source, node)
    raise ValueError(f"reference symbol {symbol} missing in {path.name}")


def vulnapp():
    truth = yaml.safe_load((ROOT / "lab/vulnapp/ground_truth.yaml").read_bytes())
    pairs = []
    for entry in truth["vulnerabilities"]:
        pair = []
        for variant, label in [("vulnerable", True), ("fixed", False)]:
            source = ROOT / truth["variants"][variant] / entry["file"]
            pair.append(
                {"id": entry["id"] + "-" + variant, "code": symbol_source(source, entry["symbol"]), "vulnerable": label}
            )
        pairs.append(pair)
    return pairs


if __name__ == "__main__":
    print("D1 unambiguous pairs:", len(primevul(Path("experiments/datasets/cache/primevul_test_paired.jsonl"))))
    print("D3 symbol pairs:", len(vulnapp()))
