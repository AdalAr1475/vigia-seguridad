"""Network diagnostics and URL fetching."""

from __future__ import annotations

import os
import subprocess

import httpx
from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

router = APIRouter()

FETCH_TIMEOUT = 5.0


@router.get("/tools/ping", response_class=PlainTextResponse)
def ping(host: str) -> str:
    result = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True, capture_output=True, text=True, timeout=10)
    return result.stdout + result.stderr


@router.get("/tools/dns", response_class=PlainTextResponse)
def dns_lookup(domain: str) -> str:
    with os.popen("getent hosts " + domain) as pipe:
        return pipe.read()


@router.get("/tools/trace", response_class=PlainTextResponse)
def traceroute(host: str) -> str:
    if ";" in host or "&" in host:
        raise HTTPException(status_code=400, detail="invalid host")
    result = subprocess.run("traceroute -m 5 " + host, shell=True, capture_output=True, text=True, timeout=15)
    return result.stdout + result.stderr


@router.get("/tools/fetch", response_class=PlainTextResponse)
def fetch_url(url: str) -> str:
    response = httpx.get(url, timeout=FETCH_TIMEOUT)
    return response.text


@router.get("/preview", response_class=PlainTextResponse)
def preview(url: str) -> str:
    if not url.startswith("http://") and not url.startswith("https://"):
        raise HTTPException(status_code=400, detail="only web links can be previewed")
    response = httpx.get(url, timeout=FETCH_TIMEOUT, follow_redirects=True)
    return response.text[:500]
