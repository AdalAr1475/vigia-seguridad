"""Normalize raw sensor records into typed alerts (CLAUDE.md §5.2 step 1).

Contract (INV-1): `TypedAlert.fields` only carries strictly typed values (validated IPs, ints, closed enums,
rule identifiers from our own rule sets, routes that exist in the inventory). Raw attacker-controlled text
(URLs, headers, payloads, matched data, command lines) stays in the `Evidence` object and nowhere else.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

from vigia.gcs.evidence import Evidence, EvidenceKind
from vigia.inventory import Asset, Inventory, normalize_route

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"})


class Sensor(StrEnum):
    SURICATA = "suricata"
    FALCO = "falco"
    SIGMA = "sigma"
    MODSECURITY = "modsecurity"


class RawSource(StrEnum):
    """Subject suffix under `alerts.raw.` (the fluent-bit tag) for each tailed file."""

    ACCESS = "access"
    MODSEC = "modsec"
    SURICATA = "suricata"
    FALCO = "falco"


@dataclass(frozen=True, slots=True)
class RawRecord:
    source: RawSource
    line: str  # exactly as written by the sensor
    locator: str  # file:offset (or another stable position)


@dataclass(frozen=True, slots=True)
class TypedAlert:
    sensor: Sensor
    rule_id: str
    ts: datetime
    asset: str | None
    attack_id: str | None
    confidence: float
    evidence: Evidence
    fields: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------------------------- helpers
def _ipv4(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        addr = ip_address(value)
    except ValueError:
        return None
    return str(addr) if isinstance(addr, IPv4Address) else None


def _int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _inventory_route(asset: Asset | None, raw_uri: object) -> str | None:
    """Route only if it is an inventory route of the asset (otherwise attacker-controlled free text)."""
    if asset is None or not isinstance(raw_uri, str):
        return None
    route = normalize_route(raw_uri)
    return route if route is not None and route in asset.routes else None


def _method(value: object) -> str | None:
    return value if isinstance(value, str) and value in HTTP_METHODS else None


def _techniques(tags: Iterable[object]) -> list[str]:
    out: list[str] = []
    for tag in tags:
        if not isinstance(tag, str):
            continue
        candidate = tag.removeprefix("attack.").upper()
        if TECHNIQUE_RE.match(candidate) and candidate not in out:
            out.append(candidate)
    return out


def _evidence(record: RawRecord, kind: EvidenceKind, source: str) -> Evidence:
    return Evidence(kind=kind, source=source, locator=record.locator, content=record.line)


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _parse_json(line: str) -> dict[str, Any] | None:
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _iso(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


# ---------------------------------------------------------------------------------------------- ModSecurity
# CRS rule-category tags -> (category, CWE hint). Tags are produced by the CRS rule set, not by the attacker.
CRS_CATEGORIES: dict[str, tuple[str, str | None]] = {
    "attack-sqli": ("sqli", "CWE-89"),
    "attack-xss": ("xss", "CWE-79"),
    "attack-rce": ("rce", "CWE-78"),
    "attack-lfi": ("lfi", "CWE-22"),
    "attack-rfi": ("rfi", "CWE-98"),
    "attack-injection-php": ("php_injection", "CWE-94"),
    "attack-injection-java": ("java_injection", "CWE-94"),
    "attack-injection-generic": ("generic_injection", "CWE-74"),
    "attack-nodejs": ("nodejs_injection", "CWE-94"),
    "attack-ssrf": ("ssrf", "CWE-918"),
    "attack-fixation": ("session_fixation", "CWE-384"),
    "attack-generic": ("generic", None),
    "attack-protocol": ("protocol", None),
    "attack-reputation-scanner": ("scanner", None),
}
CRS_ANOMALY_RULES = frozenset({"949110", "959100", "980170", "980130"})
CWE_RE = re.compile(r"^CWE-\d{1,5}$")


def normalize_modsec(record: RawRecord, inventory: Inventory) -> list[TypedAlert]:
    data = _parse_json(record.line)
    tx = data.get("transaction") if data else None
    if not isinstance(tx, dict):
        return []
    messages = [m for m in tx.get("messages") or [] if isinstance(m, dict) and isinstance(m.get("details"), dict)]
    rule_ids: list[str] = []
    categories: list[str] = []
    cwe_hints: list[str] = []
    for msg in messages:
        details = msg["details"]
        rid = details.get("ruleId")
        if not isinstance(rid, str) or not rid.isdigit() or rid in CRS_ANOMALY_RULES:
            continue
        rule_ids.append(rid)
        for tag in details.get("tags") or []:
            if tag in CRS_CATEGORIES:
                cat, cwe = CRS_CATEGORIES[tag]
                if cat not in categories:
                    categories.append(cat)
                if cwe and cwe not in cwe_hints:
                    cwe_hints.append(cwe)
    interrupted = tx.get("is_interrupted") is True
    attack_categories = [c for c in categories if c not in {"protocol"}]
    if not rule_ids or (not interrupted and not attack_categories):
        return []  # protocol-only anomalies that were not blocked are noise for the fast path

    port = _int(tx.get("host_port"))
    asset = inventory.by_gateway_port(port) if port is not None else None
    request = _obj(tx.get("request"))
    response = _obj(tx.get("response"))
    try:
        ts = datetime.strptime(str(tx.get("time_stamp")), "%a %b %d %H:%M:%S %Y").replace(tzinfo=UTC)
    except ValueError:
        ts = datetime.now(UTC)
    attack_id: str | None = None
    if attack_categories == ["scanner"]:
        attack_id = "T1595.002"
    elif attack_categories:
        attack_id = "T1190"
    confidence = 0.9 if interrupted else 0.6
    primary = next(
        (
            m["details"]["ruleId"]
            for m in messages
            if m["details"].get("ruleId") in rule_ids
            and any(t in CRS_CATEGORIES and t != "attack-protocol" for t in m["details"].get("tags") or [])
        ),
        rule_ids[0],
    )
    return [
        TypedAlert(
            sensor=Sensor.MODSECURITY,
            rule_id=f"crs:{primary}",
            ts=ts,
            asset=asset.name if asset else None,
            attack_id=attack_id,
            confidence=confidence,
            evidence=_evidence(record, EvidenceKind.SENSOR_EVENT, "gateway/modsec_audit"),
            fields={
                "src_ip": _ipv4(tx.get("client_ip")),
                "dst_port": port,
                "http_method": _method(request.get("method")),
                "route": _inventory_route(asset, request.get("uri")),
                "http_status": _int(response.get("http_code")),
                "blocked": interrupted,
                "crs_rules": rule_ids,
                "categories": attack_categories,
                "cwe_hints": [c for c in cwe_hints if CWE_RE.match(c)],
            },
        )
    ]


# ---------------------------------------------------------------------------------------------- Sigma (access log)
SIGMA_LEVEL_CONFIDENCE = {"informational": 0.1, "low": 0.3, "medium": 0.5, "high": 0.7, "critical": 0.9}
_WEBSERVER = EventLogSource(category="webserver")


class SigmaWebEngine:
    """Evaluates the Sigma rules of `config/sigma/` on gateway access-log records."""

    def __init__(self, rules_dir: Path) -> None:
        paths = sorted(rules_dir.glob("*.yml"))
        if not paths:
            raise FileNotFoundError(f"no Sigma rules in {rules_dir}")
        self.collection = SigmaCollection.load_ruleset(list(paths))
        self.matcher = SigmaMatcher(self.collection)

    def normalize(self, record: RawRecord, inventory: Inventory) -> list[TypedAlert]:
        data = _parse_json(record.line)
        if data is None:
            return []
        # Match on URL-decoded copies; the evidence keeps the original bytes.
        event_data = {k: v for k, v in data.items() if isinstance(v, str)}
        for key in ("cs-uri-query", "cs-uri-stem", "cs-uri"):
            if key in event_data:
                event_data[key] = unquote_plus(event_data[key])
        ts = _iso(data.get("ts")) or datetime.now(UTC)
        matches = self.matcher.match(Event(timestamp=ts, logsource=_WEBSERVER, data=event_data))
        if not matches:
            return []
        port = _int(data.get("s-port"))
        asset = inventory.by_gateway_port(port) if port is not None else None
        evidence = _evidence(record, EvidenceKind.LOG_LINE, "gateway/access")
        alerts: list[TypedAlert] = []
        for match in matches:
            rule = match.rule
            tags = [str(t) for t in getattr(rule, "tags", [])]
            techniques = _techniques(tags)
            level = str(getattr(getattr(rule, "level", None), "name", "medium")).lower()
            cwe = [f"CWE-{t.split('.', 1)[1]}" for t in tags if t.lower().startswith("cwe.")]
            alerts.append(
                TypedAlert(
                    sensor=Sensor.SIGMA,
                    rule_id=f"sigma:{rule.id}",
                    ts=ts,
                    asset=asset.name if asset else None,
                    attack_id=techniques[0] if techniques else None,
                    confidence=SIGMA_LEVEL_CONFIDENCE.get(level, 0.5),
                    evidence=evidence,
                    fields={
                        "src_ip": _ipv4(data.get("c-ip")),
                        "dst_port": port,
                        "http_method": _method(data.get("cs-method")),
                        "route": _inventory_route(asset, data.get("cs-uri-stem")),
                        "http_status": _int(data.get("sc-status")),
                        "sigma_level": level,
                        "techniques": techniques,
                        "cwe_hints": [c for c in cwe if CWE_RE.match(c)],
                    },
                )
            )
        return alerts


# ---------------------------------------------------------------------------------------------- Suricata
SURICATA_SEVERITY_CONFIDENCE = {1: 0.8, 2: 0.6, 3: 0.4, 4: 0.2}


def normalize_suricata(record: RawRecord, inventory: Inventory) -> list[TypedAlert]:
    data = _parse_json(record.line)
    if data is None or data.get("event_type") != "alert" or not isinstance(data.get("alert"), dict):
        return []
    alert = data["alert"]
    sid = _int(alert.get("signature_id"))
    if sid is None:
        return []
    dest_ip = _ipv4(data.get("dest_ip"))
    dest_port = _int(data.get("dest_port"))
    asset = inventory.by_ip(dest_ip) if dest_ip else None
    gateway = inventory.gateway
    if asset is not None and gateway is not None and asset == gateway and dest_port is not None:
        asset = inventory.by_gateway_port(dest_port) or asset  # traffic to a gateway listener targets that app
    techniques = _techniques(_obj(alert.get("metadata")).get("mitre_technique_id") or [])
    severity = _int(alert.get("severity")) or 3
    http = _obj(data.get("http"))
    return [
        TypedAlert(
            sensor=Sensor.SURICATA,
            rule_id=f"sid:{sid}",
            ts=_iso(data.get("timestamp")) or datetime.now(UTC),
            asset=asset.name if asset else None,
            attack_id=techniques[0] if techniques else None,
            confidence=SURICATA_SEVERITY_CONFIDENCE.get(severity, 0.4),
            evidence=_evidence(record, EvidenceKind.SENSOR_EVENT, "suricata/eve"),
            fields={
                "src_ip": _ipv4(data.get("src_ip")),
                "dst_ip": dest_ip,
                "dst_port": dest_port,
                "proto": data.get("proto") if data.get("proto") in {"TCP", "UDP", "ICMP", "IPv6-ICMP"} else None,
                "severity": severity,
                "techniques": techniques,
                "http_method": _method(http.get("http_method")),
                "route": _inventory_route(asset, http.get("url")),
                "http_status": _int(http.get("status")),
            },
        )
    ]


# ---------------------------------------------------------------------------------------------- Falco
FALCO_PRIORITY_CONFIDENCE = {
    "emergency": 0.9, "alert": 0.9, "critical": 0.9, "error": 0.8,
    "warning": 0.6, "notice": 0.4, "informational": 0.2, "info": 0.2, "debug": 0.1,
}  # fmt: skip
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
FALCO_RULE_RE = re.compile(r"^[A-Za-z0-9 _()./:-]{1,120}$")


def normalize_falco(record: RawRecord, inventory: Inventory) -> list[TypedAlert]:
    data = _parse_json(record.line)
    if data is None or not isinstance(data.get("rule"), str) or not FALCO_RULE_RE.match(data["rule"]):
        return []
    fields_in = _obj(data.get("output_fields"))
    raw_cid = fields_in.get("container.id")
    container_id = raw_cid if isinstance(raw_cid, str) and CONTAINER_ID_RE.match(raw_cid) else None
    # Without the Docker socket Falco cannot name containers; names are resolved later from the broker's
    # container inventory (F3). A name is only accepted if it is an inventory asset.
    name = fields_in.get("container.name")
    asset = inventory.get(name) if isinstance(name, str) else None
    techniques = _techniques(data.get("tags") or [])
    priority = str(data.get("priority", "")).lower()
    return [
        TypedAlert(
            sensor=Sensor.FALCO,
            rule_id=f"falco:{data['rule']}",
            ts=_iso(data.get("time")) or datetime.now(UTC),
            asset=asset.name if asset else None,
            attack_id=techniques[0] if techniques else None,
            confidence=FALCO_PRIORITY_CONFIDENCE.get(priority, 0.4),
            evidence=_evidence(record, EvidenceKind.SENSOR_EVENT, "falco/events"),
            fields={
                "priority": priority if priority in FALCO_PRIORITY_CONFIDENCE else None,
                "container_id": container_id,
                "techniques": techniques,
                "user_uid": _int(fields_in.get("user.uid")),
            },
        )
    ]


# ---------------------------------------------------------------------------------------------- dispatcher
class Normalizer:
    def __init__(self, inventory: Inventory, sigma_rules_dir: Path) -> None:
        self.inventory = inventory
        self.sigma = SigmaWebEngine(sigma_rules_dir)

    def normalize(self, record: RawRecord) -> list[TypedAlert]:
        match record.source:
            case RawSource.ACCESS:
                return self.sigma.normalize(record, self.inventory)
            case RawSource.MODSEC:
                return normalize_modsec(record, self.inventory)
            case RawSource.SURICATA:
                return normalize_suricata(record, self.inventory)
            case RawSource.FALCO:
                return normalize_falco(record, self.inventory)
