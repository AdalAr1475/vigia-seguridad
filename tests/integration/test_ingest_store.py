"""Ingest persistence against the real database, as the restricted app role (rolled back)."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

import psycopg
import pytest

from vigia.gcs.assets import sync_inventory
from vigia.ingest.normalize import Normalizer, RawRecord, RawSource
from vigia.ingest.store import load_techniques, store_alerts
from vigia.inventory import load_inventory

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "sensors"


@pytest.fixture
async def aconn() -> AsyncIterator[psycopg.AsyncConnection]:
    if os.environ.get("VIGIA_IN_STACK") != "1":
        pytest.skip("needs the running stack")
    conn = await psycopg.AsyncConnection.connect(
        host=os.environ.get("POSTGRES_HOST", "postgres"),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["VIGIA_APP_DB_USER"],
        password=os.environ["VIGIA_APP_DB_PASSWORD"],
    )
    await conn.execute("SELECT 1")  # open the outer transaction: inner blocks become savepoints
    try:
        yield conn
    finally:
        await conn.rollback()
        await conn.close()


def _modsec_alerts(suffix: str) -> list:  # type: ignore[type-arg]
    inventory = load_inventory(ROOT / "config")
    normalizer = Normalizer(inventory, ROOT / "config" / "sigma")
    line = (FIXTURES / "modsec_sqli.json").read_text(encoding="utf-8").strip()
    return normalizer.normalize(RawRecord(RawSource.MODSEC, line, f"test-store-{suffix}:0"))


async def test_store_is_idempotent_and_resolves_assets(aconn: psycopg.AsyncConnection) -> None:
    asset_ids = await sync_inventory(aconn, load_inventory(ROOT / "config"))
    techniques = await load_techniques(aconn)
    alerts = _modsec_alerts("idem")
    first = await store_alerts(aconn, alerts, asset_ids, techniques)
    again = await store_alerts(aconn, alerts, asset_ids, techniques)
    assert len(first) == 1
    assert again == []  # re-delivery is a no-op
    assert first[0].asset_id == asset_ids["juice-shop"]
    if "T1190" in techniques:  # catalog loaded (make sync-catalogs)
        assert first[0].attack_id == "T1190"


async def test_unknown_technique_is_not_invented(aconn: psycopg.AsyncConnection) -> None:
    asset_ids = await sync_inventory(aconn, load_inventory(ROOT / "config"))
    [stored] = await store_alerts(aconn, _modsec_alerts("unknown"), asset_ids, frozenset())
    assert stored.attack_id is None
    cur = await aconn.execute(
        "SELECT attack_id, fields->>'attack_id_unresolved' FROM alerts WHERE id = %s", (stored.id,)
    )
    assert await cur.fetchone() == (None, "T1190")
