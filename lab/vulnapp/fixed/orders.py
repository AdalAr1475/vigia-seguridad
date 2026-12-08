"""Order history."""

from __future__ import annotations

from fastapi import APIRouter

from app import db

router = APIRouter()


@router.get("/orders")
def order_history(user_id: str, status: str | None = None) -> list[dict[str, object]]:
    where, params = db.build_filter("user_id", user_id)
    if status is not None:
        where += " AND status = ?"
        params = (*params, status)
    return db.query("SELECT id, product_id, status FROM orders WHERE " + where, params)
