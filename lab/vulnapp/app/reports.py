"""Report templates."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from app.config import TEMPLATE_DIR

router = APIRouter()


@router.get("/reports/view", response_class=HTMLResponse)
def report(template: str = "summary.html") -> HTMLResponse:
    if not template.endswith(".html"):
        raise HTTPException(status_code=400, detail="only html templates")
    try:
        with open(f"{TEMPLATE_DIR}/{template}", encoding="utf-8") as fh:
            return HTMLResponse(fh.read())
    except OSError as exc:
        raise HTTPException(status_code=404, detail="template not found") from exc
