"""Product catalog."""

from __future__ import annotations

from fastapi import APIRouter

from app import db

router = APIRouter()

ALLOWED_DIRECTIONS = {"asc", "desc"}
ALLOWED_ORDER_COLUMNS = {"id", "name", "price"}


@router.get("/products/search")
def search_products(q: str = "") -> list[dict[str, object]]:
    return db.query("SELECT id, name, description, price FROM products WHERE name LIKE ?", (f"%{q}%",))


@router.get("/products")
def sort_products(order: str = "name", direction: str = "asc") -> list[dict[str, object]]:
    if direction.lower() not in ALLOWED_DIRECTIONS:
        direction = "asc"
    if order not in ALLOWED_ORDER_COLUMNS:
        order = "name"
    return db.query(f"SELECT id, name, price FROM products ORDER BY {order} {direction}")
