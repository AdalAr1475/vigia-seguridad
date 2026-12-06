"""Sensor normalizers on real captured samples (tests/fixtures/sensors)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vigia.gcs.evidence import EvidenceKind
from vigia.ingest.normalize import (
    Normalizer,
    RawRecord,
    RawSource,
    Sensor,
    TypedAlert,
    normalize_falco,
    normalize_modsec,
    normalize_suricata,
)
from vigia.ingest.service import parse_fluentbit_payload, typed_message
from vigia.inventory import Inventory, load_inventory

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "sensors"


@pytest.fixture(scope="module")
def inventory() -> Inventory:
    return load_inventory(ROOT / "config")


@pytest.fixture(scope="module")
def normalizer(inventory: Inventory) -> Normalizer:
    return Normalizer(inventory, ROOT / "config" / "sigma")


def _rec(source: RawSource, name: str) -> RawRecord:
    return RawRecord(source, (FIXTURES / name).read_text(encoding="utf-8").strip(), f"{name}:0")


def _all_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _all_strings(v)]
    if isinstance(value, list | tuple):
        return [s for v in value for s in _all_strings(v)]
    return []


def assert_no_raw_text(alert: TypedAlert) -> None:
    """INV-1 guard: attacker-controlled strings must not leak into typed fields."""
    for s in _all_strings(alert.fields):
        assert "OR 1=1" not in s, s
        assert "%27" not in s, s
        assert "'" not in s, s
        assert len(s) <= 64, s


# ---------------------------------------------------------------------------------------------- ModSecurity
def test_modsec_sqli_blocked(inventory: Inventory) -> None:
    [alert] = normalize_modsec(_rec(RawSource.MODSEC, "modsec_sqli.json"), inventory)
    assert alert.sensor is Sensor.MODSECURITY
    assert alert.rule_id == "crs:942100"
    assert alert.asset == "juice-shop"
    assert alert.attack_id == "T1190"
    assert alert.confidence == pytest.approx(0.9)
    assert alert.fields["src_ip"] == "172.30.10.100"
    assert alert.fields["blocked"] is True
    assert alert.fields["categories"] == ["sqli"]
    assert alert.fields["cwe_hints"] == ["CWE-89"]
    assert alert.fields["route"] == "/rest/products/search"
    assert alert.fields["crs_rules"] == ["942100"]  # anomaly-evaluation rule 949110 excluded
    assert alert.evidence.kind is EvidenceKind.SENSOR_EVENT
    assert "OR 1=1" in alert.evidence.content
    assert_no_raw_text(alert)


def test_modsec_protocol_only_not_blocked_is_noise(inventory: Inventory) -> None:
    assert normalize_modsec(_rec(RawSource.MODSEC, "modsec_protocol_only.json"), inventory) == []


def test_modsec_garbage(inventory: Inventory) -> None:
    for line in ["", "not json", "[]", '{"transaction": 3}']:
        assert normalize_modsec(RawRecord(RawSource.MODSEC, line, "x:0"), inventory) == []


def test_modsec_route_outside_inventory_is_dropped(inventory: Inventory) -> None:
    data = json.loads((FIXTURES / "modsec_sqli.json").read_text(encoding="utf-8"))
    data["transaction"]["request"]["uri"] = "/admin'--/secret"
    [alert] = normalize_modsec(RawRecord(RawSource.MODSEC, json.dumps(data), "x:0"), inventory)
    assert alert.fields["route"] is None


# ---------------------------------------------------------------------------------------------- Sigma
def test_sigma_sqli_on_access_log(normalizer: Normalizer) -> None:
    alerts = normalizer.normalize(_rec(RawSource.ACCESS, "access_sqli.json"))
    assert [a.rule_id for a in alerts] == ["sigma:6f0c2a4e-3d1b-4c55-9a51-1f8e0b7c9a01"]
    [alert] = alerts
    assert alert.sensor is Sensor.SIGMA
    assert alert.asset == "juice-shop"
    assert alert.attack_id == "T1190"
    assert alert.confidence == pytest.approx(0.7)
    assert alert.fields["http_status"] == 403
    assert alert.fields["cwe_hints"] == ["CWE-89"]
    assert alert.evidence.kind is EvidenceKind.LOG_LINE
    assert_no_raw_text(alert)


def test_sigma_benign_request_no_alert(normalizer: Normalizer) -> None:
    assert normalizer.normalize(_rec(RawSource.ACCESS, "access_404.json")) == []


@pytest.mark.parametrize(
    ("query", "ua", "rule_suffix"),
    [
        ("q=%3Cscript%3Ealert(1)%3C/script%3E", "curl", "02"),
        ("file=../../../../etc/passwd", "curl", "03"),
        ("ip=127.0.0.1%3Bid", "curl", "04"),
        ("", "sqlmap/1.8#stable", "05"),
    ],
)
def test_sigma_rules_fire(normalizer: Normalizer, query: str, ua: str, rule_suffix: str) -> None:
    data = json.loads((FIXTURES / "access_404.json").read_text(encoding="utf-8"))
    data.update({"cs-uri-query": query, "cs-user-agent": ua})
    alerts = normalizer.normalize(RawRecord(RawSource.ACCESS, json.dumps(data), "x:0"))
    assert f"sigma:6f0c2a4e-3d1b-4c55-9a51-1f8e0b7c9a{rule_suffix}" in [a.rule_id for a in alerts]


# ---------------------------------------------------------------------------------------------- Suricata
def _eve_alert(**overrides: Any) -> str:
    eve = {
        "timestamp": "2026-12-06T01:05:50.123456+0000",
        "event_type": "alert",
        "src_ip": "172.30.10.100",
        "src_port": 53076,
        "dest_ip": "172.30.10.10",
        "dest_port": 8081,
        "proto": "TCP",
        "alert": {
            "signature_id": 9100001,
            "signature": "VIGIA WEB SQLi",
            "severity": 1,
            "metadata": {"mitre_technique_id": ["T1190"]},
        },
        "http": {"url": "/rest/products/search?q=' OR 1=1--", "http_method": "GET", "status": 403},
    }
    eve.update(overrides)
    return json.dumps(eve)


def test_suricata_alert_to_gateway_resolves_app(inventory: Inventory) -> None:
    [alert] = normalize_suricata(RawRecord(RawSource.SURICATA, _eve_alert(), "eve:1"), inventory)
    assert alert.rule_id == "sid:9100001"
    assert alert.asset == "juice-shop"
    assert alert.attack_id == "T1190"
    assert alert.confidence == pytest.approx(0.8)
    assert alert.fields["route"] == "/rest/products/search"
    assert_no_raw_text(alert)


def test_suricata_non_alert_events_ignored(inventory: Inventory) -> None:
    rec = RawRecord(RawSource.SURICATA, json.dumps({"event_type": "flow", "src_ip": "1.2.3.4"}), "eve:2")
    assert normalize_suricata(rec, inventory) == []


def test_suricata_direct_target(inventory: Inventory) -> None:
    rec = RawRecord(RawSource.SURICATA, _eve_alert(dest_ip="172.30.20.22", dest_port=80), "eve:3")
    [alert] = normalize_suricata(rec, inventory)
    assert alert.asset == "dvwa"


# ---------------------------------------------------------------------------------------------- Falco
def test_falco_event(inventory: Inventory) -> None:
    line = json.dumps(
        {
            "time": "2026-12-06T01:00:00.000000000Z",
            "rule": "Read sensitive file untrusted",
            "priority": "Warning",
            "tags": ["filesystem", "host", "maturity_stable", "mitre_credential_access", "T1555"],
            "output": "Sensitive file opened for reading ... file=/etc/shadow",
            "output_fields": {"container.id": "999183ec5c96", "container.name": "<NA>", "user.uid": 0},
        }
    )
    [alert] = normalize_falco(RawRecord(RawSource.FALCO, line, "falco:1"), inventory)
    assert alert.rule_id == "falco:Read sensitive file untrusted"
    assert alert.attack_id == "T1555"
    assert alert.asset is None  # names are resolved from the broker inventory in F3
    assert alert.fields["container_id"] == "999183ec5c96"
    assert alert.confidence == pytest.approx(0.6)
    assert "/etc/shadow" not in json.dumps(alert.fields)


# ---------------------------------------------------------------------------------------------- transport
def test_fluentbit_payload_formats() -> None:
    line = (FIXTURES / "access_sqli.json").read_text(encoding="utf-8").strip()
    rec = {"log": line + "\n", "path": "/var/log/vigia/gateway/access.json", "offset": 1234}
    for payload in ([[1796519150.28, rec]], [[[1796519150.28, {}], rec]], rec):
        [raw] = parse_fluentbit_payload("alerts.raw.access", json.dumps(payload).encode())
        assert raw.source is RawSource.ACCESS
        assert raw.line == line
        assert raw.locator == "/var/log/vigia/gateway/access.json:1234"


def test_fluentbit_unknown_subject_and_garbage() -> None:
    assert parse_fluentbit_payload("alerts.raw.unknown", b"[]") == []
    assert parse_fluentbit_payload("alerts.raw.access", b"\xff\xfe") == []
    assert parse_fluentbit_payload("alerts.raw.access", b'[[1, {"nolog": 1}]]') == []


def test_typed_message_has_no_raw_content(inventory: Inventory) -> None:
    from datetime import UTC, datetime
    from uuid import uuid4

    from vigia.ingest.store import StoredAlert

    [alert] = normalize_modsec(_rec(RawSource.MODSEC, "modsec_sqli.json"), inventory)
    msg = typed_message(StoredAlert(uuid4(), datetime.now(UTC), alert, uuid4(), "T1190"))
    dumped = json.dumps(msg)
    assert "OR 1=1" not in dumped
    assert "%27" not in dumped
    assert msg["evidence_id"] == alert.evidence.id
