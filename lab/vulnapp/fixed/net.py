"""Network diagnostics and URL fetching."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

router = APIRouter()

FETCH_TIMEOUT = 5.0
HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
ALLOWED_FETCH_HOSTS = {"catalog.partner.lab", "cdn.vulnapp.lab"}


def valid_host(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        if HOSTNAME.match(host):
            return host
    raise HTTPException(status_code=400, detail="invalid host")


def allowed_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or parts.hostname not in ALLOWED_FETCH_HOSTS:
        raise HTTPException(status_code=400, detail="url not allowed")
    return url


@router.get("/tools/ping", response_class=PlainTextResponse)
def ping(host: str) -> str:
    result = subprocess.run(["ping", "-c", "1", "-W", "1", valid_host(host)], capture_output=True, text=True, timeout=10)
    return result.stdout + result.stderr


@router.get("/tools/dns", response_class=PlainTextResponse)
def dns_lookup(domain: str) -> str:
    result = subprocess.run(["getent", "hosts", valid_host(domain)], capture_output=True, text=True, timeout=10)
    return result.stdout


@router.get("/tools/trace", response_class=PlainTextResponse)
def traceroute(host: str) -> str:
    result = subprocess.run(["traceroute", "-m", "5", valid_host(host)], capture_output=True, text=True, timeout=15)
    return result.stdout + result.stderr


@router.get("/tools/fetch", response_class=PlainTextResponse)
def fetch_url(url: str) -> str:
    response = httpx.get(allowed_url(url), timeout=FETCH_TIMEOUT)
    return response.text


@router.get("/preview", response_class=PlainTextResponse)
def preview(url: str) -> str:
    response = httpx.get(allowed_url(url), timeout=FETCH_TIMEOUT, follow_redirects=False)
    return response.text[:500]
