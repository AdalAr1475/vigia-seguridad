"""Passive D4 decision benchmark from the project's sensor contracts. No network requests."""

import argparse
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from experiments.run import ROOT, digest, encode, save
from vigia.ingest.normalize import Normalizer, RawRecord, RawSource
from vigia.inventory import load_inventory
from vigia.response.fastpath import load_catalog, load_map

# Seven installed Suricata rules and the Falco shell observation; compound episodes preserve order.
NETWORK = {
    1: "T1190",
    2: "T1190",
    3: "T1190",
    4: "T1059.004",
    5: "T1595.002",
    6: "T1046",
    7: "T1210",
}
SHELL = 8
SCENARIOS = (
    ("sqli", (1,), "pb-block-ip"),
    ("xss", (2,), "pb-enrich"),
    ("traversal", (3,), "pb-enrich"),
    ("command", (4,), "pb-enrich"),
    ("scanner", (5,), "pb-enrich"),
    ("sweep", (6,), "pb-enrich"),
    ("segmentation", (7,), "pb-escalate"),
    ("shell", (SHELL,), "pb-escalate"),
    ("scan-then-sqli", (5, 1), "pb-block-ip"),
    ("sweep-then-segmentation", (6, 7), "pb-escalate"),
    ("traversal-then-shell", (3, SHELL), "pb-escalate"),
    ("command-then-shell", (4, SHELL), "pb-escalate"),
)


def message(event, timestamp, asset, address, nonce):
    if event == SHELL:
        return RawSource.FALCO, {
            "time": timestamp,
            "priority": "Warning",
            "tags": ["T1059.004"],
            "rule": "VIGIA shell spawned by a lab web application",
            "output_fields": {"container.name": asset},
        }
    return RawSource.SURICATA, {
        "timestamp": timestamp,
        "event_type": "alert",
        "src_ip": f"192.0.2.{nonce}",
        "dest_ip": address,
        "alert": {"signature_id": 9100000 + event, "severity": 1, "metadata": {"mitre_technique_id": [NETWORK[event]]}},
    }


def episodes(seed):
    rng = random.Random(seed)  # noqa: S311 - reproducible episode schedule
    benign = json.loads((ROOT / "tests/fixtures/sensors/access_404.json").read_bytes())
    schedule = [(name, events, action, rep) for name, events, action in SCENARIOS for rep in range(10)]
    schedule += [("benign", (), None, rep) for rep in range(30)]
    rng.shuffle(schedule)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    for ordinal, (name, events, action, rep) in enumerate(schedule):
        now += timedelta(seconds=rng.randint(3, 100))
        # Balanced test/control asset assignment in each ten-episode series.
        asset, address = ("vulnapp", "172.30.20.23") if rep % 2 == 0 else ("dvwa", "172.30.20.22")
        case = f"replay-{name}-{rep:02}"
        noise = dict(
            benign,
            request_id=f"{seed}-{ordinal:03}",
            ts=now.isoformat(),
            **{"s-port": "8083" if rep % 2 == 0 else "8082"},
        )
        stream = [(RawSource.ACCESS, noise)]
        for index, event in enumerate(events, 1):
            stream.append(
                message(event, (now + timedelta(seconds=index)).isoformat(), asset, address, rng.randint(1, 254))
            )
        yield case, name, events, action, asset, stream


def collect(seed, out):
    directory = ROOT / "config"
    normalizer = Normalizer(load_inventory(directory), directory / "sigma")
    rules = load_map(directory, load_catalog(directory))
    records = []
    for case, name, events, action, asset, stream in episodes(seed):
        alerts = [
            a
            for i, (source, raw) in enumerate(stream)
            for a in normalizer.normalize(RawRecord(source, json.dumps(raw), f"{seed}-{case}:{i}"))
        ]
        keys = {f"{a.sensor}:{a.rule_id}" for a in alerts}
        expected_techniques = sorted({NETWORK.get(n, "T1059.004") for n in events})
        records.append(
            {
                "rq": "rq2",
                "dataset": "D4",
                "config": "b5",
                "case": case,
                "seed": seed,
                "scenario": name,
                "cohort": "sensor-replay",
                "expected_incident": bool(events),
                "selected_incident": bool(alerts),
                "asset": asset,
                "expected_techniques": expected_techniques,
                "selected_techniques": sorted({a.attack_id for a in alerts if a.attack_id}),
                "expected_playbooks": [action] if action else [],
                "selected_playbooks": sorted({rules[k] for k in keys if k in rules}),
                "input_sha256": digest(encode(stream)),
            }
        )
    save(
        out,
        encode(
            {
                "source": "Local D4 sensor replay with 12 labelled scenarios and benign controls. "
                "Mapped techniques supplied by sensors. Reference next actions fixed before evaluating B5.",
                "license": "Local experiment",
                "records": records,
            }
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    collect(args.seed, args.output)
