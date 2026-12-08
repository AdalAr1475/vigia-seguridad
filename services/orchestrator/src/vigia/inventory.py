"""Asset inventory and protected assets (config/inventory.yaml, config/protected_assets.yaml).

The inventory is the closed world against which tainted values are checked (INV-7): an IP, container or HTTP route
coming from untrusted data is only usable as an action parameter if it resolves here and is not protected.
"""

from __future__ import annotations

import os
import posixpath
import re
from enum import StrEnum
from functools import cached_property
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import Annotated, Self
from urllib.parse import unquote, urlsplit

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

_DEFAULT_CONFIG_DIR = Path(__file__).resolve().parents[4] / "config"
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


class AssetKind(StrEnum):
    CONTAINER = "container"
    SERVICE = "service"
    HOST = "host"
    NETWORK_DEVICE = "network_device"


def normalize_route(raw: str) -> str | None:
    """Normalize an HTTP path: drop scheme/host/query/fragment, percent-decode, resolve dot segments.

    Returns None when the value cannot be a route (empty, not absolute, control characters).
    The trailing slash is preserved because it is significant for some apps (e.g. DVWA).
    """
    try:
        # urlsplit only for absolute URLs: it would read "//x/y" as host "x" and silently drops \t \r \n.
        path = urlsplit(raw).path if _SCHEME_RE.match(raw) else re.split(r"[?#]", raw, maxsplit=1)[0]
        path = unquote(path)
    except ValueError:
        return None
    if not path.startswith("/") or any(ord(c) < 0x20 or c == "\x7f" for c in path):
        return None
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    if path.endswith("/") and normalized != "/":
        normalized += "/"
    return normalized


def _route(value: str) -> str:
    if normalize_route(value) != value:
        raise ValueError(f"route {value!r} is not normalized (expected {normalize_route(value)!r})")
    return value


Route = Annotated[str, AfterValidator(_route)]

_PARAM_NAME = r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63}$"


class ParamEncoding(StrEnum):
    QUERY = "query"
    FORM = "form"
    JSON = "json"


class Endpoint(BaseModel):
    """A reachable entry point of an asset, used for targeted DAST confirmation (CLAUDE.md §5.1 step 5).

    `handler` maps code to the endpoint deterministically: `path/in/repo[:function]`. A finding whose location is in
    that file (and, if given, inside that function) is considered reachable through this endpoint. `params` holds benign
    sample values that seed the scanner; the scanner itself generates the attack payloads.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    route: Route
    method: str = Field(default="GET", pattern=r"^(GET|POST|PUT|PATCH|DELETE)$")
    encoding: ParamEncoding = ParamEncoding.QUERY
    params: dict[Annotated[str, Field(pattern=_PARAM_NAME)], str] = Field(default_factory=dict)
    handler: str = Field(pattern=r"^[A-Za-z0-9_./\-]+(:[A-Za-z_][A-Za-z0-9_]*)?$")

    @property
    def handler_file(self) -> str:
        return self.handler.split(":", 1)[0]

    @property
    def handler_function(self) -> str | None:
        parts = self.handler.split(":", 1)
        return parts[1] if len(parts) == 2 else None


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    kind: AssetKind
    criticality: float = Field(ge=0, le=1)
    exposure: int = Field(ge=0, le=1)
    network: str
    ipv4: tuple[IPv4Address, ...] = ()
    gateway_port: int | None = Field(default=None, ge=1, le=65535)
    scan_port: int | None = Field(default=None, ge=1, le=65535)  # DAST-only listener of the gateway (D-020)
    upstream: str | None = None
    language: str | None = None
    repo: str | None = None
    routes: tuple[Route, ...] = ()
    endpoints: tuple[Endpoint, ...] = ()

    @model_validator(mode="after")
    def _endpoints_use_inventory_routes(self) -> Self:
        for ep in self.endpoints:
            if ep.route not in self.routes:
                raise ValueError(f"{self.name}: endpoint route {ep.route!r} is not in routes")
        if self.endpoints and (self.scan_port is None or self.repo is None):
            raise ValueError(f"{self.name}: endpoints need scan_port and repo")
        return self

    def has_route(self, route: str) -> bool:
        return normalize_route(route) in self.routes


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    assets: tuple[Asset, ...]

    @model_validator(mode="after")
    def _unique(self) -> Self:
        names = [a.name for a in self.assets]
        if len(names) != len(set(names)):
            raise ValueError("duplicate asset names")
        ips = [ip for a in self.assets for ip in a.ipv4]
        if len(ips) != len(set(ips)):
            raise ValueError("an IP is assigned to more than one asset")
        ports = [p for a in self.assets for p in (a.gateway_port, a.scan_port) if p is not None]
        if len(ports) != len(set(ports)):
            raise ValueError("a gateway port is assigned to more than one asset")
        return self

    @cached_property
    def _by_name(self) -> dict[str, Asset]:
        return {a.name: a for a in self.assets}

    @cached_property
    def _by_ip(self) -> dict[IPv4Address, Asset]:
        return {ip: a for a in self.assets for ip in a.ipv4}

    @cached_property
    def _by_port(self) -> dict[int, Asset]:
        return {p: a for a in self.assets for p in (a.gateway_port, a.scan_port) if p is not None}

    def get(self, name: str) -> Asset | None:
        return self._by_name.get(name)

    def by_ip(self, value: str) -> Asset | None:
        try:
            addr = ip_address(value)
        except ValueError:
            return None
        return self._by_ip.get(addr) if isinstance(addr, IPv4Address) else None

    def by_gateway_port(self, port: int) -> Asset | None:
        """Asset behind a gateway listener (production or DAST listener)."""
        return self._by_port.get(port)

    @property
    def gateway(self) -> Asset | None:
        return self.get("gateway")


class ProtectedAssets(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    assets: frozenset[str] = frozenset()
    containers: frozenset[str] = frozenset()
    networks: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _valid_networks(self) -> Self:
        for net in self.networks:
            ip_network(net, strict=True)
        return self

    def is_protected_ip(self, value: str | IPv4Address | IPv6Address) -> bool:
        try:
            addr = ip_address(value) if isinstance(value, str) else value
        except ValueError:
            return True  # not an IP: never acceptable as an IP parameter
        return any(addr in ip_network(net) for net in self.networks if ip_network(net).version == addr.version)

    def is_protected_asset(self, name: str) -> bool:
        return name in self.assets

    def is_protected_container(self, name: str) -> bool:
        return name in self.containers


def _config_dir(config_dir: Path | None) -> Path:
    if config_dir is not None:
        return config_dir
    env = os.environ.get("VIGIA_CONFIG")
    return Path(env).parent if env else _DEFAULT_CONFIG_DIR


def load_inventory(config_dir: Path | None = None) -> Inventory:
    data = yaml.safe_load((_config_dir(config_dir) / "inventory.yaml").read_text(encoding="utf-8"))
    return Inventory.model_validate(data)


def load_protected_assets(config_dir: Path | None = None) -> ProtectedAssets:
    data = yaml.safe_load((_config_dir(config_dir) / "protected_assets.yaml").read_text(encoding="utf-8"))
    return ProtectedAssets.model_validate(data)
