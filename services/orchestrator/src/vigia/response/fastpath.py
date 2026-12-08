"""Closed rule mapping and N1 gate used before any broker request."""

from __future__ import annotations

import json
from dataclasses import dataclass
from ipaddress import IPv4Address, ip_address, ip_network
from pathlib import Path
from typing import Any

import yaml

from vigia.config import VigiaConfig
from vigia.inventory import ProtectedAssets


@dataclass(frozen=True)
class FastpathDecision:
    playbook_id: str
    status: str
    params: dict[str, str]
    reason: str


def load_catalog(config_dir: Path) -> dict[str, dict[str, Any]]:
    catalog: dict[str, dict[str, Any]] = {}
    for path in (config_dir / "playbooks").glob("*.json"):
        item = json.loads(path.read_text(encoding="utf-8"))
        if item["id"] != path.stem or item["level"] not in {"N0", "N1", "N2"}:
            raise ValueError(f"invalid playbook {path}")
        catalog[item["id"]] = item
    return catalog


def load_map(config_dir: Path, catalog: dict[str, dict[str, Any]]) -> dict[str, str]:
    data = yaml.safe_load((config_dir / "fastpath_map.yaml").read_text(encoding="utf-8"))
    rules: dict[str, str] = data["rules"]
    if any(value not in catalog or catalog[value]["level"] != "N1" for value in rules.values()):
        raise ValueError("fast path may select only catalogued N1 playbooks")
    return rules


def decide(
    *, sensor: str, rule_id: str, src_ip: object, asset: str | None, criticality: float,
    confidence: float, rules: dict[str, str], protected: ProtectedAssets, config: VigiaConfig,
    global_count: int, target_count: int,
) -> FastpathDecision | None:
    playbook = rules.get(f"{sensor}:{rule_id}")
    if playbook is None:
        return None
    reason = ""
    ip: str | None = None
    try:
        if not isinstance(src_ip, str):
            raise ValueError("missing typed source IP")
        address = ip_address(src_ip)
        if not isinstance(address, IPv4Address) or str(address) != src_ip:
            raise ValueError("source must be canonical IPv4")
        if address not in ip_network("172.30.10.0/24"):
            raise ValueError("source outside lab_edge")
        if protected.is_protected_ip(address):
            raise ValueError("protected source IP")
        ip = src_ip
    except ValueError as exc:
        reason = str(exc)
    if asset is None or protected.is_protected_asset(asset) or criticality >= 0.8:
        reason = reason or "missing or protected target asset"
    if confidence < config.tau_level.N1:
        reason = reason or "below N1 confidence threshold"
    if global_count >= config.budget.N1_global_per_10min or target_count >= config.budget.N1_per_target_per_10min:
        reason = reason or "N1 sliding-window budget exhausted"
    return FastpathDecision(playbook, "pending_human" if reason else "auto_approved", {"ip": ip} if ip else {}, reason)
