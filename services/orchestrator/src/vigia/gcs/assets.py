"""Synchronize the asset inventory into the `assets` table (upsert by name)."""

from __future__ import annotations

from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from vigia.inventory import Inventory

_UPSERT = """
INSERT INTO assets (name, kind, criticality, exposure, network, metadata)
VALUES (%(name)s, %(kind)s, %(criticality)s, %(exposure)s, %(network)s, %(metadata)s)
ON CONFLICT (name) DO UPDATE SET
    kind = EXCLUDED.kind, criticality = EXCLUDED.criticality, exposure = EXCLUDED.exposure,
    network = EXCLUDED.network, metadata = EXCLUDED.metadata
RETURNING id
"""


async def sync_inventory(conn: psycopg.AsyncConnection, inventory: Inventory) -> dict[str, UUID]:
    """Upsert every inventory asset in one transaction; returns name -> id."""
    ids: dict[str, UUID] = {}
    async with conn.transaction():
        for asset in inventory.assets:
            metadata = {
                "ipv4": [str(ip) for ip in asset.ipv4],
                "gateway_port": asset.gateway_port,
                "upstream": asset.upstream,
                "language": asset.language,
                "repo": asset.repo,
                "routes": list(asset.routes),
            }
            cur = await conn.execute(
                _UPSERT,
                {
                    "name": asset.name,
                    "kind": str(asset.kind),
                    "criticality": asset.criticality,
                    "exposure": asset.exposure,
                    "network": asset.network,
                    "metadata": Jsonb(metadata),
                },
            )
            row = await cur.fetchone()
            if row is None:  # pragma: no cover - RETURNING always yields a row
                raise RuntimeError(f"upsert of asset {asset.name} returned nothing")
            ids[asset.name] = row[0]
    return ids
