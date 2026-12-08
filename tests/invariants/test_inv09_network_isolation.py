"""INV-9 — Isolated lab: internal networks have no Internet egress; only profile `sync` jobs reach the Internet.

Static checks run anywhere (they parse docker-compose.yml). The dynamic egress probe runs only inside the stack
(`make test`, env VIGIA_IN_STACK=1) because on the host the Internet is reachable by design.
F1 adds `lab_target` (internal: true, bridge br-lab) checks and probes from the lab containers.
"""

from __future__ import annotations

import os
import socket

import pytest

from compose_model import load_compose, service_networks, service_profiles

pytestmark = pytest.mark.invariant("INV-9")

EGRESS_NETWORKS = {"egress"}


def test_every_network_except_egress_is_internal() -> None:
    networks = load_compose()["networks"]
    for name, spec in networks.items():
        if name in EGRESS_NETWORKS:
            continue
        assert (spec or {}).get("internal") is True, f"network {name!r} must be internal: true"


def test_only_sync_profile_services_touch_egress() -> None:
    for name, svc in load_compose()["services"].items():
        if service_networks(svc) & EGRESS_NETWORKS:
            assert service_profiles(svc) == {"sync"}, f"{name} is on an egress network outside profile sync"


def test_sync_jobs_are_not_on_internal_networks() -> None:
    for name, svc in load_compose()["services"].items():
        if "sync" in service_profiles(svc):
            assert service_networks(svc) <= EGRESS_NETWORKS, f"sync job {name} must not bridge into internal networks"


def test_no_service_uses_host_network_except_allowed() -> None:
    allowed = {"suricata"}  # CLAUDE.md §2.1: Suricata sniffs br-lab from the host namespace (sensor only)
    for name, svc in load_compose()["services"].items():
        if svc.get("network_mode") == "host":
            assert name in allowed, f"{name} must not use network_mode: host"


LAB_TARGETS = {"juice-shop", "dvwa", "vulnapp"}
LAB_NETWORKS = {"lab_edge", "lab_target"}


def test_lab_target_is_internal_bridge_br_lab() -> None:
    spec = load_compose()["networks"]["lab_target"]
    assert spec["internal"] is True
    assert spec["driver_opts"]["com.docker.network.bridge.name"] == "br-lab"


def test_targets_live_only_on_lab_target() -> None:
    services = load_compose()["services"]
    for name in LAB_TARGETS:
        assert service_networks(services[name]) == {"lab_target"}, name


def test_gateway_is_the_only_bridge_between_edge_and_targets() -> None:
    for name, svc in load_compose()["services"].items():
        if service_networks(svc) >= LAB_NETWORKS:
            assert name == "gateway", f"{name} bridges lab_edge and lab_target"


def test_attacker_never_reaches_targets_or_core() -> None:
    assert service_networks(load_compose()["services"]["attacker"]) == {"lab_edge"}


def test_no_lab_service_touches_core() -> None:
    for name, svc in load_compose()["services"].items():
        nets = service_networks(svc)
        if nets & LAB_NETWORKS:
            assert "core" not in nets, f"{name} joins a lab network and core"


def test_ollama_cloud_routing_disabled() -> None:
    env = load_compose()["services"]["llm-cpu"]["environment"]
    assert env.get("OLLAMA_NO_CLOUD") == "1"
    assert env.get("OLLAMA_REMOTES") == ""


@pytest.mark.skipif(os.environ.get("VIGIA_IN_STACK") != "1", reason="dynamic probe runs only inside the core network")
@pytest.mark.parametrize(("host", "port"), [("1.1.1.1", 443), ("8.8.8.8", 53), ("hub.docker.com", 443)])
def test_core_network_has_no_internet_egress(host: str, port: int) -> None:
    # Any OSError is a pass: unreachable network, DNS failure (gaierror) or timeout all mean "no egress".
    with pytest.raises(OSError):  # noqa: PT011
        socket.create_connection((host, port), timeout=3).close()


# ---------------------------------------------------------------- F2: detection services (D-020)
def test_scanner_lives_only_on_tools() -> None:
    assert service_networks(load_compose()["services"]["scanner"]) == {"tools"}


def test_zap_reaches_the_lab_only_through_the_edge() -> None:
    nets = service_networks(load_compose()["services"]["zap"])
    assert nets == {"tools", "lab_edge"}
    assert "lab_target" not in nets  # targets are reached only via the gateway DAST listeners


def test_scan_job_has_no_lab_network() -> None:
    nets = service_networks(load_compose()["services"]["scan"])
    assert nets == {"core", "tools"}


def test_zap_api_is_bound_to_tools_and_keyed() -> None:
    cmd = load_compose()["services"]["zap"]["command"]
    assert cmd[cmd.index("-host") + 1].startswith("172.30.30.")
    assert any(str(c).startswith("api.key=") for c in cmd)


def test_grype_db_sync_is_an_egress_only_sync_job() -> None:
    svc = load_compose()["services"]["grype-db-sync"]
    assert service_profiles(svc) == {"sync"}
    assert service_networks(svc) == EGRESS_NETWORKS
