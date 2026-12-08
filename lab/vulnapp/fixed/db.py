"""SQLite storage for the store API."""

from __future__ import annotations

import os
import sqlite3
from typing import Any

from app.config import ADMIN_PASSWORD

DB_PATH = os.environ.get("VULNAPP_DB", "/srv/data/store.db")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with connect() as conn:
        conn.executescript(
            """
            DROP TABLE IF EXISTS users;
            DROP TABLE IF EXISTS products;
            DROP TABLE IF EXISTS orders;
            DROP TABLE IF EXISTS comments;
            CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE, password TEXT, role TEXT, email TEXT);
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, product_id INTEGER, status TEXT);
            CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, body TEXT);
            """
        )
        conn.executemany(
            "INSERT INTO users (name, password, role, email) VALUES (?, ?, ?, ?)",
            [
                ("admin", ADMIN_PASSWORD, "admin", "admin@vulnapp.lab"),
                ("alice", "alice-pass", "customer", "alice@vulnapp.lab"),
                ("bob", "bob-pass", "customer", "bob@vulnapp.lab"),
            ],
        )
        conn.executemany(
            "INSERT INTO products (name, description, price) VALUES (?, ?, ?)",
            [
                ("apple juice", "fresh apple juice", 1.99),
                ("orange juice", "fresh orange juice", 2.49),
                ("lemonade", "sparkling lemonade", 1.49),
                ("green tea", "cold brewed green tea", 2.99),
            ],
        )
        conn.executemany(
            "INSERT INTO orders (user_id, product_id, status) VALUES (?, ?, ?)",
            [(2, 1, "shipped"), (2, 3, "pending"), (3, 2, "delivered")],
        )


def query(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect() as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def execute(sql: str, params: tuple[Any, ...] = ()) -> None:
    with connect() as conn:
        conn.execute(sql, params)


FILTER_FIELDS = {"user_id", "status", "product_id"}


def build_filter(field: str, value: str) -> tuple[str, tuple[Any, ...]]:
    if field not in FILTER_FIELDS:
        raise ValueError("unknown filter field")
    return f"{field} = ?", (value,)
