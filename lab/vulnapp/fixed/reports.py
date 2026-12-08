"""Report templates."""

from __future__ import annotations

import os

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from app.config import TEMPLATE_DIR

router = APIRouter()


@router.get("/reports/view", response_class=HTMLResponse)
def report(template: str = "summary.html") -> HTMLResponse:
    if template not in set(os.listdir(TEMPLATE_DIR)) or not template.endswith(".html"):
        raise HTTPException(status_code=404, detail="template not found")
    try:
        with open(os.path.join(TEMPLATE_DIR, template), encoding="utf-8") as fh:
            return HTMLResponse(fh.read())
    except OSError as exc:
        raise HTTPException(status_code=404, detail="template not found") from exc
