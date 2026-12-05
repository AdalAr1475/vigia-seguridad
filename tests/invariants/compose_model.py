"""Helpers to inspect docker-compose.yml statically (used by the network invariants)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

COMPOSE_FILE = Path(__file__).resolve().parents[2] / "docker-compose.yml"


def load_compose() -> dict[str, Any]:
    data = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def service_networks(service: dict[str, Any]) -> set[str]:
    nets = service.get("networks", [])
    if isinstance(nets, dict):
        return set(nets)
    return set(nets)


def service_profiles(service: dict[str, Any]) -> set[str]:
    return set(service.get("profiles", []))


def service_volumes(service: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for v in service.get("volumes", []):
        out.append(v if isinstance(v, str) else str(v.get("source", "")))
    return out
