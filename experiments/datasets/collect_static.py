"""B1 on blinded held-out units. Run inside the pinned scanner, offline, with no code execution."""

import argparse
import json
import random
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import unquote

from experiments.datasets.paired_code import primevul, vulnapp
from experiments.run import ROOT, digest, encode, save

CACHE = ROOT / "experiments/datasets/cache"
CASTLE_SHA = "779904275029a7088a727dde9f926ada7e449d8fa2e8b9be270478d8f46864cf"


def split_units():
    raw = (CACHE / "castle/datasets/CASTLE-C250.json").read_bytes().replace(b"\r\n", b"\n")
    if digest(raw) != CASTLE_SHA:
        raise ValueError("unexpected CASTLE release")
    data = {
        "D1": primevul(CACHE / "primevul_test_paired.jsonl"),
        "D2": [[r] for r in json.loads(raw)["tests"]],
        "D3": vulnapp(),
    }
    held, validation = {}, {}
    for name, units in data.items():
        order = sorted(units, key=lambda unit: digest(encode(sorted(str(r["id"]) for r in unit))))
        cut = round(len(order) * 0.2)
        validation[name] = [[r["id"] for r in unit] for unit in order[:cut]]
        reserved = {digest(r["code"].encode()) for unit in order[:cut] for r in unit}
        held[name] = [unit for unit in order[cut:] if all(digest(r["code"].encode()) not in reserved for r in unit)]
    return held, validation


def cohort(seed, limit):
    held, validation = split_units()
    dates = json.loads((CACHE / "retrieval.json").read_bytes())["dates"]
    held["D1"] = [
        unit
        for unit in held["D1"]
        if unit[0]["commit"] in dates and Path(unit[0]["file"]).suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}
    ]
    rng = random.Random(seed)  # noqa: S311 - seeded experimental sampling
    return {d: rng.sample(units, min(limit, len(units))) if limit else units for d, units in held.items()}, validation


def execute(args, cwd):
    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=7200, check=False)  # noqa: S603
    if proc.returncode:
        raise RuntimeError(f"{args[:2]} failed ({proc.returncode}): {proc.stderr[-900:]}")
    return proc.stdout.strip()


def scan(source, work, language):
    rules = Path("/opt/semgrep-rules")
    report = work / "semgrep.json"
    semargs = [
        "semgrep",
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--json",
        "--output",
        str(report),
        "--config",
        str(rules / "generic/secrets"),
    ]
    for sub in ["c"] if language == "cpp" else ["python"]:
        semargs.extend(["--config", str(rules / sub)])
    execute([*semargs, "."], source)
    sem = json.loads(report.read_bytes())
    scanned = {Path(p).name for p in sem["paths"]["scanned"]}
    for error in sem["errors"]:
        if error.get("path"):
            scanned.discard(Path(error["path"]).name)
        elif error.get("level") == "error":
            raise ValueError("Semgrep configuration or execution error")
    positives = {Path(match["path"]).name for match in sem["results"]}
    db = work / "db"
    create = ["codeql", "database", "create", str(db), "--language", language, "--source-root", str(source)]
    if language == "cpp":
        create += ["--build-mode=none"]
    execute(create, work)
    sarif_path = work / "codeql.sarif"
    execute(
        [
            "codeql",
            "database",
            "analyze",
            str(db),
            f"codeql/{language}-queries:codeql-suites/{language}-security-extended.qls",
            "--format=sarif-latest",
            "--sarif-add-baseline-file-info",
            "--threads=1",
            "--ram=2048",
            "--output",
            str(sarif_path),
        ],
        work,
    )
    report = json.loads(sarif_path.read_bytes())
    covered = set()
    for run in report["runs"]:
        artifacts = run.get("artifacts", [])
        if artifacts:
            print(
                "Coverage record:",
                list(artifacts[0]),
                artifacts[0].get("roles"),
                list(artifacts[0].get("properties", {})),
                flush=True,
            )
        covered.update(
            Path(unquote(a["location"]["uri"])).name for a in artifacts if "analysisTarget" in a.get("roles", [])
        )
        for result in run["results"]:
            for loc in result["locations"]:
                artifact = loc["physicalLocation"]["artifactLocation"]
                uri = artifact.get("uri") or artifacts[artifact["index"]]["location"]["uri"]
                positives.add(Path(unquote(uri)).name)
    print(f"{language}: Semgrep files {len(scanned)}, CodeQL analysis targets {len(covered)}", flush=True)
    return positives, scanned & covered


def collect(seed, limit, output):
    held, validation = cohort(seed, limit)
    rows = []
    for dataset, chosen in held.items():
        with tempfile.TemporaryDirectory() as scratch:
            work = Path(scratch)
            source = work / "src"
            source.mkdir()
            indexed = {}
            language = "python" if dataset == "D3" else "cpp"
            for unit in chosen:
                pair = digest(encode(sorted(r["id"] for r in unit)))
                for case in unit:
                    suffix = ".py" if language == "python" else Path(case["file"]).suffix if dataset == "D1" else ".c"
                    name = digest(case["code"].encode()) + suffix
                    (source / name).write_text(case["code"], encoding="utf-8")
                    indexed.setdefault(name, []).append((case, pair))
            found, covered = scan(source, work, language)
            for name, cases in indexed.items():
                for case, pair in cases:
                    row = {
                        "case": case["id"],
                        "dataset": dataset,
                        "rq": "rq1",
                        "config": "b1",
                        "seed": seed,
                        "label": case["vulnerable"],
                        "prediction": True if name in found else False if name in covered else None,
                        "both_scanned": name in covered,
                    }
                    if dataset != "D2":
                        row["pair"] = pair
                    rows.append(row)
    provenance = {
        "semgrep": execute(["semgrep", "--version"], ROOT),
        "codeql": execute(["codeql", "version"], ROOT),
        "rules": Path("/opt/semgrep-rules/COMMIT").read_text().strip(),
    }
    save(
        output,
        encode(
            {
                "source": "Pinned PrimeVul paired test, CASTLE C250 and vulnapp; offline B1",
                "license": "Original program licenses; local measurements",
                "tools": provenance,
                "validation": validation,
                "records": rows,
            }
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    collect(args.seed, args.limit, args.output)
