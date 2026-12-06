"""F1 done-criterion: a lab attack produces a typed alert in the database in < 2 s.

The attacker container sends a SQL injection through the gateway with a unique nonce; latency is measured from the
send time (taken inside the attacker) to `alerts.ingested_at` (database clock). Both clocks are the same kernel
clock of the Docker VM. Measurements are written to experiments/results/f1/alert_latency.json.
"""

from __future__ import annotations

import json
import secrets
import statistics
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from stack import dexec, psql, require

pytestmark = pytest.mark.e2e

REPETITIONS = 10
BUDGET_S = 2.0
RESULTS = Path(__file__).resolve().parents[2] / "experiments" / "results" / "f1" / "alert_latency.json"


def _attack(nonce: str) -> float:
    url = f"http://gateway:8081/rest/products/search?q=%27%20OR%201%3D1--&n={nonce}"
    res = dexec("attacker", "sh", "-c", 'date +%s.%N; curl -s -o /dev/null -w "%{http_code}" "$0"', url)
    t0_line, status = res.stdout.split()
    assert status == "403", f"WAF should block the probe, got {status}"
    return float(t0_line)


def _alerts_for(nonce: str) -> list[dict[str, str]]:
    if not all(c in "0123456789abcdef" for c in nonce):
        raise ValueError("nonce must be lowercase hex")
    rows = psql(
        "SELECT a.sensor, a.rule_id, coalesce(s.name, ''), coalesce(a.attack_id, ''), "  # noqa: S608 - hex nonce
        "extract(epoch FROM a.ingested_at)::text "
        "FROM alerts a JOIN evidence e ON e.id = a.raw_evidence_id LEFT JOIN assets s ON s.id = a.asset_id "
        f"WHERE e.content LIKE '%{nonce}%'"
    )
    return [dict(zip(("sensor", "rule_id", "asset", "attack_id", "ingested_at"), r, strict=True)) for r in rows]


def test_attack_produces_typed_alert_under_budget() -> None:
    require("attacker", "gateway", "suricata", "fluent-bit", "ingest", "postgres")
    runs = []
    for _ in range(REPETITIONS):
        nonce = secrets.token_hex(6)
        t0 = _attack(nonce)
        deadline = time.monotonic() + 6
        alerts: list[dict[str, str]] = []
        while time.monotonic() < deadline:
            alerts = _alerts_for(nonce)
            if {a["sensor"] for a in alerts} >= {"modsecurity", "sigma", "suricata"}:
                break
            time.sleep(0.2)
        assert alerts, f"no alert for nonce {nonce}"
        per_sensor = {a["sensor"]: round(float(a["ingested_at"]) - t0, 3) for a in alerts}
        for a in alerts:
            assert a["asset"] == "juice-shop", a
            assert a["attack_id"] == "T1190", a  # requires `make sync-catalogs`
        runs.append({"nonce": nonce, "first_alert_s": min(per_sensor.values()), "per_sensor_s": per_sensor})
        time.sleep(1.1)  # space the samples so fluent-bit flushes and batches do not overlap

    firsts = sorted(r["first_alert_s"] for r in runs)
    summary = {
        "measured_at": datetime.now(UTC).isoformat(),
        "repetitions": REPETITIONS,
        "budget_s": BUDGET_S,
        "first_alert_s": {
            "min": firsts[0],
            "p50": statistics.median(firsts),
            "p95": firsts[min(len(firsts) - 1, round(0.95 * (len(firsts) - 1)))],
            "max": firsts[-1],
        },
        "runs": runs,
    }
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    assert firsts[-1] < BUDGET_S, summary["first_alert_s"]
