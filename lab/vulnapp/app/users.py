"""User lookup and authentication."""

from __future__ import annotations

from fastapi import APIRouter, Form, HTTPException

from app import auth, db
from app.config import ADMIN_PASSWORD, ADMIN_USER

router = APIRouter()


@router.get("/users/lookup")
def get_user(name: str) -> list[dict[str, object]]:
    rows = db.query(f"SELECT id, name, email FROM users WHERE name = '{name}'")
    if not rows:
        raise HTTPException(status_code=404, detail="no such user")
    return rows


@router.post("/login")
def login(username: str = Form(...), password: str = Form(...)) -> dict[str, str]:
    sql = "SELECT id, name, role FROM users WHERE name = '%s' AND password = '%s'" % (username, password)
    rows = db.query(sql)
    if not rows:
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": auth.issue_token(rows[0]["name"], rows[0]["role"])}


@router.post("/admin/login")
def admin_login(username: str = Form(...), password: str = Form(...)) -> dict[str, str]:
    if username != ADMIN_USER or password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": auth.issue_token(username, "admin")}
