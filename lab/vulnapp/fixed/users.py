"""User lookup and authentication."""

from __future__ import annotations

import hmac

from fastapi import APIRouter, Form, HTTPException

from app import auth, db
from app.config import ADMIN_PASSWORD, ADMIN_USER

router = APIRouter()


@router.get("/users/lookup")
def get_user(name: str) -> list[dict[str, object]]:
    rows = db.query("SELECT id, name, email FROM users WHERE name = ?", (name,))
    if not rows:
        raise HTTPException(status_code=404, detail="no such user")
    return rows


@router.post("/login")
def login(username: str = Form(...), password: str = Form(...)) -> dict[str, str]:
    rows = db.query("SELECT id, name, role FROM users WHERE name = ? AND password = ?", (username, password))
    if not rows:
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": auth.issue_token(rows[0]["name"], rows[0]["role"])}


@router.post("/admin/login")
def admin_login(username: str = Form(...), password: str = Form(...)) -> dict[str, str]:
    if not (hmac.compare_digest(username, ADMIN_USER) and hmac.compare_digest(password, ADMIN_PASSWORD)):
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": auth.issue_token(username, "admin")}
