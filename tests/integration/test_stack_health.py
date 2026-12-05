"""Core data plane is reachable and correctly configured."""

from __future__ import annotations

import os

import nats
import psycopg
import pytest

pytestmark = pytest.mark.integration


def _dsn() -> str:
    return (
        f"host={os.environ['POSTGRES_HOST']} dbname={os.environ['POSTGRES_DB']} "
        f"user={os.environ['POSTGRES_USER']} password={os.environ['POSTGRES_PASSWORD']} connect_timeout=5"
    )


def test_postgres_has_pgvector_available() -> None:
    with psycopg.connect(_dsn()) as conn:
        version = conn.execute("SHOW server_version").fetchone()
        ext = conn.execute("SELECT default_version FROM pg_available_extensions WHERE name = 'vector'").fetchone()
    assert version is not None
    assert version[0].startswith("16.")
    assert ext is not None, "pgvector extension not available"


async def test_nats_jetstream_enabled() -> None:
    nc = await nats.connect(os.environ["NATS_URL"], connect_timeout=5)
    try:
        info = await nc.jetstream().account_info()
        assert info is not None
    finally:
        await nc.close()
