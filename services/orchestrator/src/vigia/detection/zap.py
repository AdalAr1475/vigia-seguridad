"""Targeted DAST confirmation with OWASP ZAP (CLAUDE.md §5.1 step 5; D-020).

Only endpoints declared in config/inventory.yaml are scanned, only through the gateway's DAST listener of that asset,
and only with the active rules mapped to the candidate's CWE family (config/zap_policies.yaml). The URL, method and
seed parameters come from the inventory, never from code or LLM output (INV-3/INV-7 spirit: no free-text targets).

API verified against ZAP 2.17.1: core/action/{newSession,sendRequest}, core/view/alerts, ascan/action/{addScanPolicy,
disableAllScanners,enableScanners,setPolicyAttackStrength,setPolicyAlertThreshold,scan,stop}, ascan/view/status.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
import structlog
import yaml

from vigia.inventory import Asset, Endpoint, ParamEncoding

log = structlog.get_logger("vigia.zap")

GATEWAY_HOST = "gateway"


@dataclass(frozen=True, slots=True)
class ZapPolicies:
    by_family: dict[str, tuple[int, ...]]
    attack_strength: str
    alert_threshold: str


def load_policies(config_dir: Path) -> ZapPolicies:
    data = yaml.safe_load((config_dir / "zap_policies.yaml").read_text(encoding="utf-8"))
    return ZapPolicies(
        {str(k): tuple(int(i) for i in v) for k, v in data["policies"].items()},
        str(data.get("attack_strength", "MEDIUM")),
        str(data.get("alert_threshold", "MEDIUM")),
    )


@dataclass(frozen=True, slots=True)
class ZapAlert:
    plugin_id: int
    name: str
    cwe: str
    risk: str
    confidence: str
    url: str
    method: str
    param: str
    attack: str
    evidence: str
    message_id: str

    def content(self) -> str:
        """Canonical JSON stored as `tool_output` evidence (content-addressed)."""
        return json.dumps(
            {
                "plugin_id": self.plugin_id,
                "alert": self.name,
                "cwe": self.cwe,
                "risk": self.risk,
                "confidence": self.confidence,
                "method": self.method,
                "url": self.url,
                "param": self.param,
                "attack": self.attack,
                "evidence": self.evidence,
            },
            sort_keys=True,
            ensure_ascii=False,
        )


def zap_claim_entities(route: str, alert: ZapAlert) -> list[str]:
    """Entities of a ZAP confirmation claim, written as they appear in the alert's canonical JSON evidence.

    The parameter is cited as its JSON field (``"param": "q"``), not as the bare name: a one-letter name proves nothing
    on its own (the verifier refuses entities shorter than two characters) and could match anywhere in the text.
    """
    entities = [route]
    if alert.param:
        entities.append(json.dumps({"param": alert.param}, ensure_ascii=False)[1:-1])
    return entities


@dataclass(slots=True)
class DastResult:
    endpoint: Endpoint
    url: str
    reachable: bool
    status_code: int | None
    scanned: bool
    alerts: list[ZapAlert] = field(default_factory=list)
    error: str | None = None
    seconds: float = 0.0

    @property
    def confirmed(self) -> bool:
        return bool(self.alerts)


def request_for(asset: Asset, ep: Endpoint) -> tuple[str, str, str | None, str | None]:
    """(url, raw HTTP request, postData, content type) for the seed request of an inventory endpoint."""
    if asset.scan_port is None:
        raise ValueError(f"{asset.name} has no DAST listener (scan_port)")
    base = f"http://{GATEWAY_HOST}:{asset.scan_port}{ep.route}"
    host = f"Host: {GATEWAY_HOST}:{asset.scan_port}\r\n"
    if ep.method == "GET" or ep.encoding is ParamEncoding.QUERY:
        url = f"{base}?{urlencode(ep.params)}" if ep.params else base
        return url, f"{ep.method} {url} HTTP/1.1\r\n{host}\r\n", None, None
    if ep.encoding is ParamEncoding.JSON:
        body, ctype = json.dumps(ep.params), "application/json"
    else:
        body, ctype = urlencode(ep.params), "application/x-www-form-urlencoded"
    raw = (
        f"{ep.method} {base} HTTP/1.1\r\n{host}Content-Type: {ctype}\r\n"
        f"Content-Length: {len(body.encode())}\r\n\r\n{body}"
    )
    return base, raw, body, ctype


def _status_code(response_header: str) -> int | None:
    parts = response_header.split(" ", 2)
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None


class ZapClient:
    def __init__(self, base_url: str, api_key: str, policies: ZapPolicies, *, timeout_s: float = 300) -> None:
        self._http = httpx.AsyncClient(base_url=base_url, headers={"X-ZAP-API-Key": api_key}, timeout=60)
        self._policies = policies
        self._timeout_s = timeout_s
        self._ready: set[str] = set()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _get(self, path: str, **params: str) -> dict[str, Any]:
        resp = await self._http.get(f"/JSON/{path}/", params=params)
        if resp.status_code != 200:
            raise httpx.HTTPStatusError(
                f"ZAP {path}: {resp.status_code} {resp.text[:200]}", request=resp.request, response=resp
            )
        body: dict[str, Any] = resp.json()
        return body

    async def version(self) -> str:
        return str((await self._get("core/view/version"))["version"])

    async def new_session(self) -> None:
        await self._get("core/action/newSession", overwrite="true")
        self._ready.clear()

    async def _policy(self, family: str) -> str:
        name = f"vigia-{family}"
        if name in self._ready:
            return name
        try:
            await self._get("ascan/action/addScanPolicy", scanPolicyName=name)
        except httpx.HTTPStatusError as exc:
            if "already" not in str(exc).lower():
                raise
        ids = ",".join(str(i) for i in self._policies.by_family[family])
        await self._get("ascan/action/disableAllScanners", scanPolicyName=name)
        await self._get("ascan/action/enableScanners", ids=ids, scanPolicyName=name)
        for pid in self._policies.by_family[family]:
            await self._get(
                "ascan/action/setScannerAttackStrength",
                id=str(pid),
                attackStrength=self._policies.attack_strength,
                scanPolicyName=name,
            )
            await self._get(
                "ascan/action/setScannerAlertThreshold",
                id=str(pid),
                alertThreshold=self._policies.alert_threshold,
                scanPolicyName=name,
            )
        self._ready.add(name)
        return name

    def can_confirm(self, family: str) -> bool:
        return family in self._policies.by_family

    async def confirm(self, asset: Asset, ep: Endpoint, family: str, family_cwes: tuple[str, ...]) -> DastResult:
        started = time.monotonic()
        url, raw, post_data, _ = request_for(asset, ep)
        result = DastResult(ep, url, reachable=False, status_code=None, scanned=False)
        try:
            seed = (await self._get("core/action/sendRequest", request=raw, followRedirects="false"))["sendRequest"]
            status = _status_code(seed[0]["responseHeader"]) if seed else None
            result.status_code = status
            # reachable: the application answered through the DAST listener (not a gateway/upstream error)
            result.reachable = status is not None and status not in {502, 503, 504}
            if not result.reachable or not self.can_confirm(family):
                return result
            policy = await self._policy(family)
            params = {
                "url": url,
                "recurse": "false",
                "inScopeOnly": "false",
                "scanPolicyName": policy,
                "method": ep.method,
            }
            if post_data is not None:
                params["postData"] = post_data
            scan_id = str((await self._get("ascan/action/scan", **params))["scan"])
            result.scanned = True
            deadline = time.monotonic() + self._timeout_s
            while int((await self._get("ascan/view/status", scanId=scan_id))["status"]) < 100:
                if time.monotonic() > deadline:
                    await self._get("ascan/action/stop", scanId=scan_id)
                    result.error = f"scan exceeded {self._timeout_s}s (stopped)"
                    break
                await asyncio.sleep(1)
            wanted = set(self._policies.by_family[family])
            base_url = f"http://{GATEWAY_HOST}:{asset.scan_port}{ep.route}"
            alerts = (await self._get("core/view/alerts", baseurl=base_url, start="0", count="500"))["alerts"]
            for a in alerts:
                cwe = f"CWE-{a.get('cweid')}"
                if (
                    int(a.get("pluginId", -1)) in wanted
                    and cwe in family_cwes
                    and a.get("url", "").startswith(base_url)
                ):
                    result.alerts.append(
                        ZapAlert(
                            int(a["pluginId"]),
                            str(a.get("alert", "")),
                            cwe,
                            str(a.get("risk", "")),
                            str(a.get("confidence", "")),
                            str(a.get("url", "")),
                            str(a.get("method", ep.method)),
                            str(a.get("param", "")),
                            str(a.get("attack", ""))[:500],
                            str(a.get("evidence", ""))[:500],
                            str(a.get("messageId", "")),
                        )
                    )
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            result.error = f"{type(exc).__name__}: {exc}"
            log.warning("zap_error", url=url, error=result.error)
        finally:
            result.seconds = round(time.monotonic() - started, 2)
        return result
