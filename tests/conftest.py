"""Shared fixtures."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest

from vigia.config import VigiaConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
IN_STACK = os.environ.get("VIGIA_IN_STACK") == "1"


def _connect(user_var: str, password_var: str) -> psycopg.Connection:
    if not IN_STACK:
        pytest.skip("needs the running stack (run via `make test`)")
    return psycopg.connect(
        host=os.environ.get("POSTGRES_HOST", "postgres"),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ[user_var],
        password=os.environ[password_var],
        connect_timeout=5,
    )


@pytest.fixture
def owner_db() -> Iterator[psycopg.Connection]:
    """Connection as the database owner. Every test runs in a transaction that is rolled back."""
    conn = _connect("POSTGRES_USER", "POSTGRES_PASSWORD")
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


@pytest.fixture
def app_db() -> Iterator[psycopg.Connection]:
    """Connection as the restricted application role (vigia_app), rolled back at the end."""
    conn = _connect("VIGIA_APP_DB_USER", "VIGIA_APP_DB_PASSWORD")
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


@pytest.fixture(scope="session")
def config_path() -> Path:
    return REPO_ROOT / "config" / "vigia.yaml"


@pytest.fixture
def config(config_path: Path, monkeypatch: pytest.MonkeyPatch) -> VigiaConfig:
    monkeypatch.delenv("VIGIA_LLM_BACKEND", raising=False)
    return load_config(config_path)
