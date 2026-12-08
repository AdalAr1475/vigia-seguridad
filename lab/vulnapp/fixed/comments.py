"""Product comments (stored and rendered as HTML)."""

from __future__ import annotations

import html

from fastapi import APIRouter, Form
from fastapi.responses import HTMLResponse

from app import db

router = APIRouter()


@router.post("/comments")
def post_comment(author: str = Form(...), body: str = Form(...)) -> dict[str, str]:
    db.execute("INSERT INTO comments (author, body) VALUES (?, ?)", (author, body))
    return {"status": "stored"}


@router.get("/comments", response_class=HTMLResponse)
def list_comments() -> HTMLResponse:
    rows = db.query("SELECT author, body FROM comments ORDER BY id DESC LIMIT 50")
    items = "".join(f"<li><b>{html.escape(row['author'])}</b>: {html.escape(row['body'])}</li>" for row in rows)
    return HTMLResponse(f"<!doctype html><html><body><h1>Comments</h1><ul>{items}</ul></body></html>")
