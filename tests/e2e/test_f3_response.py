"""D4-01: SQL injection from lab_edge is contained and automatically reversed."""

from __future__ import annotations

import json
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from stack import container, dexec, psql, require

pytestmark = pytest.mark.e2e


def _latest() -> list[str] | None:
    rows = psql(
        "SELECT a.id,a.status,EXTRACT(EPOCH FROM a.ttl)::int,i.status FROM actions a "
        "JOIN incidents i ON i.id=a.incident_id "
        "WHERE a.playbook_id='pb-block-ip' AND a.params->>'ip'='172.30.10.100' "
        "ORDER BY a.created_at DESC LIMIT 1"
    )
    return rows[0] if rows else None


def test_d4_01_block_then_ttl_rollback() -> None:
    require("postgres", "attacker", "gateway", "gateway-control", "ingest", "orchestrator", "broker")
    previous = _latest()
    baseline = dexec("attacker", "curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}",
                     "http://gateway:8081/rest/products/search?q=apple")
    assert baseline.returncode == 0 and baseline.stdout == "200", "attacker must initially reach the gateway"
    fixture = Path(__file__).resolve().parents[1] / "fixtures/sensors/modsec_sqli.json"
    event = json.loads(fixture.read_text())
    now = datetime.now(UTC)
    event["transaction"].update(time_stamp=now.strftime("%a %b %d %H:%M:%S %Y"), unique_id=uuid4().hex)
    probe = subprocess.run(["docker", "exec", "--user", "nginx", container("gateway"), "sh", "-c", 'printf "%s\\n" "$1" >> /var/log/vigia/modsec_audit.json',
                  "fixture", json.dumps(event)], capture_output=True, text=True, timeout=10, check=False)
    assert probe.returncode == 0, probe.stderr
    deadline = time.monotonic() + 20
    current: list[str] | None = None
    while time.monotonic() < deadline:
        current = _latest()
        if current and (previous is None or current[0] != previous[0]) and current[1] == "executed":
            break
        time.sleep(0.25)
    assert current and (previous is None or current[0] != previous[0]) and current[1] == "executed", f"containment absent: {current}"
    assert current[3] == "contained"
    ttl = int(current[2])
    assert ttl <= 30, "run with VIGIA_N1_TTL_SECONDS=5 to verify expiry promptly"
    blocked = dexec("gateway-control", "nft", "list", "set", "inet", "vigia", "block4")
    assert "172.30.10.100" in blocked.stdout
    denied = dexec("attacker", "curl", "-s", "--max-time", "2", "-o", "/dev/null",
                   "http://gateway:8081/rest/products/search?q=apple", timeout=5)
    assert denied.returncode == 28, "expected packet drop to time out"
    deadline = time.monotonic() + ttl + 10
    while time.monotonic() < deadline:
        current = _latest()
        if current and current[1] == "rolled_back":
            break
        time.sleep(0.25)
    assert current and current[1] == "rolled_back" and current[3] == "closed", f"TTL rollback absent: {current}"
    restored = dexec("attacker", "curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}",
                     "http://gateway:8081/rest/products/search?q=apple")
    assert restored.returncode == 0 and restored.stdout == baseline.stdout, "gateway access must be restored after TTL"
