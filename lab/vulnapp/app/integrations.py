"""Third-party integrations: webhooks, avatars and the legacy SOAP endpoint."""

from __future__ import annotations

import xml.sax
from xml.sax.handler import ContentHandler, feature_external_ges

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

router = APIRouter()

PARTNER_API_KEY = "sk_live_51Hc9vRpartnerKey0b7e"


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
    response = httpx.post(
        hook.callback,
        json={"event": hook.event},
        headers={"Authorization": f"Bearer {PARTNER_API_KEY}"},
        timeout=5.0,
    )
    return {"status": response.status_code}


@router.get("/avatar", response_class=PlainTextResponse)
def avatar_from_url(host: str, path: str = "avatar.png") -> str:
    response = httpx.get(f"http://{host}/{path}", timeout=5.0)
    return f"{response.status_code} {len(response.content)} bytes"


@router.post("/soap", response_class=PlainTextResponse)
async def soap_endpoint(request: Request) -> str:
    body = await request.body()
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)
    handler = _TextCollector()
    parser.setContentHandler(handler)
    parser.feed(body)
    parser.close()
    return "".join(handler.parts).strip()
