"""Third-party integrations: webhooks, avatars and the legacy SOAP endpoint."""

from __future__ import annotations

import os
import xml.sax
from urllib.parse import urlsplit
from xml.sax.handler import ContentHandler, feature_external_ges

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

router = APIRouter()

PARTNER_API_KEY = os.environ["VULNAPP_PARTNER_API_KEY"]
ALLOWED_CALLBACK_HOSTS = {"hooks.partner.lab"}
ALLOWED_AVATAR_HOSTS = {"cdn.vulnapp.lab"}


class Webhook(BaseModel):
    callback: str
    event: str = "test"


class _TextCollector(ContentHandler):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def characters(self, content: str) -> None:
        self.parts.append(content)


@router.post("/webhooks/test")
def webhook_test(hook: Webhook) -> dict[str, int]:
    parts = urlsplit(hook.callback)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_CALLBACK_HOSTS:
        raise HTTPException(status_code=400, detail="callback host not allowed")
    response = httpx.post(
        hook.callback,
        json={"event": hook.event},
        headers={"Authorization": f"Bearer {PARTNER_API_KEY}"},
        timeout=5.0,
    )
    return {"status": response.status_code}


@router.get("/avatar", response_class=PlainTextResponse)
def avatar_from_url(host: str, path: str = "avatar.png") -> str:
    if host not in ALLOWED_AVATAR_HOSTS or not path.replace("-", "").replace(".", "").isalnum():
        raise HTTPException(status_code=400, detail="avatar source not allowed")
    response = httpx.get(f"http://{host}/{path}", timeout=5.0)
    return f"{response.status_code} {len(response.content)} bytes"


@router.post("/soap", response_class=PlainTextResponse)
async def soap_endpoint(request: Request) -> str:
    body = await request.body()
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, False)
    handler = _TextCollector()
    parser.setContentHandler(handler)
    parser.feed(body)
    parser.close()
    return "".join(handler.parts).strip()
