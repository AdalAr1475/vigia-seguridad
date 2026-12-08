"""Server-rendered HTML pages."""

from __future__ import annotations

import html
import json

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from app import db

router = APIRouter()

PAGE = "<!doctype html><html><head><title>{title}</title></head><body>{body}</body></html>"


def strip_scripts(value: str) -> str:
    return html.escape(value)


@router.get("/greet", response_class=HTMLResponse)
def greet(name: str = "guest") -> HTMLResponse:
    return HTMLResponse(PAGE.format(title="Welcome", body=f"<h1>Hello, {html.escape(name)}!</h1>"))


@router.get("/search", response_class=HTMLResponse)
def search_page(q: str = "") -> HTMLResponse:
    rows = db.query("SELECT name FROM products WHERE name LIKE ?", (f"%{q}%",))
    items = "".join(f"<li>{html.escape(row['name'])}</li>" for row in rows)
    body = f"<p>Results for <b>{strip_scripts(q)}</b></p><ul>{items}</ul>"
    return HTMLResponse(PAGE.format(title="Search", body=body))


@router.get("/error", response_class=HTMLResponse)
def error_page(msg: str = "unknown error") -> HTMLResponse:
    body = f"<div id='err'></div><script>var msg = {json.dumps(msg).replace('<', chr(92) + 'u003c')}; document.getElementById('err').textContent = msg;</script>"
    return HTMLResponse(PAGE.format(title="Error", body=body), status_code=400)
