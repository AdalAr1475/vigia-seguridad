"""Data import: preferences, configuration and XML documents."""

from __future__ import annotations

import base64
import json

import yaml
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from lxml import etree

router = APIRouter()


@router.post("/prefs/import")
async def import_prefs(request: Request) -> dict[str, object]:
    raw = base64.b64decode(await request.body())
    prefs = json.loads(raw)
    return {"imported": sorted(prefs) if isinstance(prefs, dict) else str(type(prefs))}


@router.post("/config/load")
async def load_config(request: Request) -> dict[str, object]:
    document = yaml.safe_load(await request.body())
    return {"keys": sorted(document) if isinstance(document, dict) else []}


@router.post("/import/xml", response_class=PlainTextResponse)
async def import_xml(request: Request) -> str:
    parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
    root = etree.fromstring(await request.body(), parser)
    return " ".join(root.itertext())


@router.post("/invoices")
async def parse_invoice(request: Request) -> dict[str, str]:
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    invoice = etree.fromstring(await request.body(), parser)
    return {"customer": invoice.findtext("customer") or "", "total": invoice.findtext("total") or "0"}
