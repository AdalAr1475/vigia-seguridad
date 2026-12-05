"""INV-4 — Actuation monopoly: only the broker path holds actuation credentials; nothing else reaches the Docker socket.

Static part from F0: no service except `docker-socket-proxy` may mount the Docker socket, and no service is privileged
except the sensors that require it. F3 adds the network test proving the orchestrator cannot reach the socket proxy.
"""

from __future__ import annotations

import pytest

from compose_model import load_compose, service_volumes

pytestmark = pytest.mark.invariant("INV-4")

SOCKET_HOLDERS = {"docker-socket-proxy"}
PRIVILEGED_ALLOWED = {"falco"}  # CLAUDE.md §2.1


def test_only_socket_proxy_mounts_docker_socket() -> None:
    for name, svc in load_compose()["services"].items():
        if any("docker.sock" in v for v in service_volumes(svc)):
            assert name in SOCKET_HOLDERS, f"{name} must not mount the Docker socket"


def test_no_unexpected_privileged_services() -> None:
    for name, svc in load_compose()["services"].items():
        if svc.get("privileged"):
            assert name in PRIVILEGED_ALLOWED, f"{name} must not be privileged"
