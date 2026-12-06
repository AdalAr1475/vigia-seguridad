"""INV-9 (dynamic, lab side): the lab has no Internet, targets are reachable only through the gateway,
and the lab cannot reach the VIGÍA core."""

from __future__ import annotations

import pytest

from stack import dexec, require

pytestmark = [pytest.mark.e2e, pytest.mark.invariant("INV-9")]

# Python one-liner available in attacker and vulnapp: exit 0 if the TCP connection succeeds.
PROBE = "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3).close()"


def _reachable(service: str, host: str, port: int) -> bool:
    return dexec(service, "python", "-c", PROBE, host, str(port), timeout=15).returncode == 0


@pytest.mark.parametrize(
    ("host", "port"),
    [("juice-shop", 3000), ("172.30.20.21", 3000), ("172.30.20.22", 80), ("172.30.20.23", 8000)],
)
def test_attacker_cannot_reach_targets_directly(host: str, port: int) -> None:
    require("attacker")
    assert not _reachable("attacker", host, port)


def test_attacker_reaches_targets_through_gateway() -> None:
    require("attacker", "gateway")
    assert _reachable("attacker", "gateway", 8081)


@pytest.mark.parametrize("service", ["attacker", "vulnapp"])
@pytest.mark.parametrize(("host", "port"), [("1.1.1.1", 443), ("8.8.8.8", 53), ("hub.docker.com", 443)])
def test_lab_has_no_internet(service: str, host: str, port: int) -> None:
    require(service)
    assert not _reachable(service, host, port)


@pytest.mark.parametrize(("host", "port"), [("postgres", 5432), ("nats", 4222), ("llm", 11434)])
def test_lab_cannot_reach_core(host: str, port: int) -> None:
    require("attacker", "vulnapp")
    assert not _reachable("attacker", host, port)
    assert not _reachable("vulnapp", host, port)


def test_gateway_has_no_internet() -> None:
    require("gateway")
    res = dexec("gateway", "curl", "-s", "-m", "3", "-o", "/dev/null", "https://1.1.1.1", timeout=15)
    assert res.returncode != 0
