"""Persist typed alerts: evidence first (content-addressed, insert-only), then the alert row (idempotent)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from vigia.ingest.normalize import TypedAlert

_INSERT_EVIDENCE = """
INSERT INTO evidence (id, kind, content, source, locator) VALUES (%s, %s, %s, %s, %s)
ON CONFLICT (id) DO NOTHING
"""

_INSERT_ALERT = """
INSERT INTO alerts (sensor, rule_id, asset_id, attack_id, confidence, ts, raw_evidence_id, fields)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (raw_evidence_id, sensor, rule_id) DO NOTHING
RETURNING id, ingested_at
"""


@dataclass(frozen=True, slots=True)
class StoredAlert:
    id: UUID
    ingested_at: datetime
    alert: TypedAlert
    asset_id: UUID | None
    attack_id: str | None


async def load_techniques(conn: psycopg.AsyncConnection) -> frozenset[str]:
    cur = await conn.execute("SELECT attack_id FROM techniques")
    return frozenset(r[0] for r in await cur.fetchall())


async def store_alerts(
    conn: psycopg.AsyncConnection,
    alerts: list[TypedAlert],
    asset_ids: dict[str, UUID],
    techniques: frozenset[str],
) -> list[StoredAlert]:
    """Insert evidence + alerts in one transaction. Re-deliveries are no-ops (returns only new rows).

    A technique unknown to the catalog (catalog not synced yet, or a tag typo) is not invented: the alert is
    stored with attack_id NULL and the raw technique kept in fields.attack_id_unresolved.
    """
    stored: list[StoredAlert] = []
    async with conn.transaction():
        for alert in alerts:
            ev = alert.evidence
            await conn.execute(_INSERT_EVIDENCE, (ev.id, str(ev.kind), ev.content, ev.source, ev.locator))
            fields = dict(alert.fields)
            attack_id = alert.attack_id
            if attack_id is not None and attack_id not in techniques:
                fields["attack_id_unresolved"] = attack_id
                attack_id = None
            asset_id = asset_ids.get(alert.asset) if alert.asset else None
            cur = await conn.execute(
                _INSERT_ALERT,
                (
                    str(alert.sensor),
                    alert.rule_id,
                    asset_id,
                    attack_id,
                    alert.confidence,
                    alert.ts,
                    ev.id,
                    Jsonb(fields),
                ),
            )
            row = await cur.fetchone()
            if row is not None:
                stored.append(StoredAlert(row[0], row[1], alert, asset_id, attack_id))
    return stored
