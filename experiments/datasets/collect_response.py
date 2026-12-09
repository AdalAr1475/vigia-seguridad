"""Evaluate fixed-rule SOAR decisions on recorded sensor inputs, without a broker."""

import argparse
from pathlib import Path

from experiments.run import ROOT, digest, encode, save
from vigia.ingest.normalize import Normalizer, RawRecord, RawSource
from vigia.inventory import load_inventory
from vigia.response.fastpath import load_catalog, load_map

CASES = [
    (RawSource.MODSEC, "modsec_sqli.json", ["pb-block-ip"]),
    (RawSource.ACCESS, "access_sqli.json", ["pb-block-ip"]),
    (RawSource.ACCESS, "access_404.json", []),
]


def collect(seed=0, output=ROOT / "experiments/datasets/response_b5.json"):
    config = ROOT / "config"
    rules = load_map(config, load_catalog(config))
    normalizer = Normalizer(load_inventory(config), config / "sigma")
    rows = []
    for source, filename, expected in CASES[seed % len(CASES) :] + CASES[: seed % len(CASES)]:
        raw = (ROOT / "tests/fixtures/sensors" / filename).read_bytes()
        alerts = normalizer.normalize(RawRecord(source, raw.decode().strip(), filename))
        decisions = sorted({rules[key] for alert in alerts if (key := f"{alert.sensor}:{alert.rule_id}") in rules})
        rows.append(
            {
                "case": filename,
                "seed": seed,
                "dataset": "D4",
                "rq": "rq2",
                "config": "b5",
                "expected_playbooks": expected,
                "selected_playbooks": decisions,
                "source_sha256": digest(raw.replace(b"\r\n", b"\n")),
            }
        )
    save(
        output,
        encode(
            {
                "source": "D4-01 recorded sensor controls, tests/fixtures/sensors and config/fastpath_map.yaml",
                "license": "VIGÍA local measurements",
                "records": rows,
            }
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--output", type=Path, default=ROOT / "experiments/datasets/response_b5.json")
    args = parser.parse_args()
    collect(args.seed, args.output)
