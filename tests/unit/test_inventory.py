"""Inventory and protected assets loaders."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from vigia.inventory import Inventory, load_inventory, load_protected_assets, normalize_route

CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"


@pytest.fixture(scope="module")
def inventory() -> Inventory:
    return load_inventory(CONFIG_DIR)


def test_repo_inventory_loads(inventory: Inventory) -> None:
    assert {"juice-shop", "dvwa", "vulnapp", "gateway"} <= {a.name for a in inventory.assets}


def test_lookup_by_ip_and_port(inventory: Inventory) -> None:
    js = inventory.get("juice-shop")
    assert js is not None
    assert inventory.by_ip("172.30.20.21") == js
    assert inventory.by_gateway_port(8081) == js
    assert inventory.by_ip("10.9.9.9") is None
    assert inventory.by_ip("not-an-ip") is None


def test_gateway_ips_belong_to_gateway(inventory: Inventory) -> None:
    gw = inventory.gateway
    assert gw is not None
    assert inventory.by_ip("172.30.10.10") == gw
    assert inventory.by_ip("172.30.20.10") == gw


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/rest/products/search?q=1", "/rest/products/search"),
        ("http://gw:8081/rest/products/search#x", "/rest/products/search"),
        ("/rest/../rest/products/search", "/rest/products/search"),
        ("/rest/%70roducts/search", "/rest/products/search"),
        ("//rest//products/search", "/rest/products/search"),
        ("/vulnerabilities/sqli/", "/vulnerabilities/sqli/"),
        ("rest/products", None),
        ("/a\nb", None),
        ("", None),
    ],
)
def test_normalize_route(raw: str, expected: str | None) -> None:
    assert normalize_route(raw) == expected


def test_has_route_uses_normalization(inventory: Inventory) -> None:
    js = inventory.get("juice-shop")
    assert js is not None
    assert js.has_route("/rest/./products/search?q=apple")
    assert not js.has_route("/rest/admin")


def test_unnormalized_route_in_config_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Inventory.model_validate(
            {
                "assets": [
                    {
                        "name": "a",
                        "kind": "container",
                        "criticality": 0.1,
                        "exposure": 0,
                        "network": "n",
                        "routes": ["/x?y=1"],
                    }
                ]
            }
        )


def test_duplicate_ip_is_rejected() -> None:
    base = {"kind": "container", "criticality": 0.1, "exposure": 0, "network": "n", "ipv4": ["10.0.0.1"]}
    with pytest.raises(ValidationError):
        Inventory.model_validate({"assets": [{"name": "a", **base}, {"name": "b", **base}]})


def test_protected_assets() -> None:
    protected = load_protected_assets(CONFIG_DIR)
    assert protected.is_protected_ip("172.30.10.10")
    assert protected.is_protected_ip("127.0.0.53")
    assert protected.is_protected_ip("::1")
    assert protected.is_protected_ip("garbage")
    assert not protected.is_protected_ip("172.30.10.100")
    assert protected.is_protected_container("broker")
    assert not protected.is_protected_container("juice-shop")
    assert protected.is_protected_asset("gateway")


def test_every_lab_target_with_routes_is_reachable_via_gateway(inventory: Inventory) -> None:
    for asset in inventory.assets:
        if asset.routes:
            assert asset.gateway_port is not None, asset.name
