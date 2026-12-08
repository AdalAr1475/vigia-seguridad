"""Session cookies."""

from __future__ import annotations

import base64
import json

from fastapi import APIRouter, Cookie, HTTPException

router = APIRouter()


def decode_session(cookie: str) -> dict[str, object]:
    data = json.loads(base64.b64decode(cookie))
    if not isinstance(data, dict):
        raise ValueError("bad session")
    return data


def encode_session(data: dict[str, object]) -> str:
    return base64.b64encode(json.dumps(data).encode()).decode()


@router.get("/me")
def restore_session(session: str | None = Cookie(default=None)) -> dict[str, object]:
    if session is None:
        raise HTTPException(status_code=401, detail="no session")
    try:
        data = decode_session(session)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid session") from exc
    return {"user": data.get("user"), "role": data.get("role")}
