"""Ingest service: alerts.raw.* (fluent-bit) -> normalize -> evidence + alerts (PostgreSQL) -> alerts.typed.*.

Runs with the restricted DB role and without LLM or actuation access. Messages are acked only after the database
transaction commits, so a crash re-delivers instead of losing an alert (the alerts_dedup index makes it idempotent).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import time
from pathlib import Path
from typing import Any

import nats
import psycopg
import structlog
from nats.aio.msg import Msg

from vigia.bus import ensure_streams
from vigia.gcs.assets import sync_inventory
from vigia.ingest.normalize import Normalizer, RawRecord, RawSource
from vigia.ingest.store import StoredAlert, load_techniques, store_alerts
from vigia.inventory import load_inventory

log = structlog.get_logger("vigia.ingest")

RAW_PREFIX = "alerts.raw."
TYPED_PREFIX = "alerts.typed."
HEARTBEAT = Path(os.environ.get("VIGIA_HEARTBEAT", "/tmp/vigia-ingest.alive"))  # noqa: S108 - container-local


def parse_fluentbit_payload(subject: str, payload: bytes) -> list[RawRecord]:
    """Decode one fluent-bit NATS message: a JSON array of `[timestamp, record]` entries.

    The timestamp may be a number or `[number, metadata]` (fluent-bit ≥ 2 event format). Each record carries the
    raw line under `log` (no parser is applied, so the evidence is byte-exact) plus `path` and `offset`.
    """
    try:
        source = RawSource(subject.removeprefix(RAW_PREFIX))
    except ValueError:
        log.warning("unknown_raw_subject", subject=subject)
        return []
    try:
        entries = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError):
        log.warning("undecodable_payload", subject=subject, size=len(payload))
        return []
    if isinstance(entries, dict):
        entries = [entries]
    records: list[RawRecord] = []
    for entry in entries if isinstance(entries, list) else []:
        rec: Any = entry[-1] if isinstance(entry, list) and entry else entry
        if not isinstance(rec, dict) or not isinstance(rec.get("log"), str):
            continue
        path = rec.get("path") if isinstance(rec.get("path"), str) else source.value
        offset = rec.get("offset")
        locator = f"{path}:{offset}" if isinstance(offset, int) else f"{path}:?"
        records.append(RawRecord(source=source, line=rec["log"].rstrip("\n"), locator=locator))
    return records


def typed_message(stored: StoredAlert) -> dict[str, Any]:
    """The planner-facing view of an alert: typed fields only, never raw text (INV-1)."""
    a = stored.alert
    return {
        "alert_id": str(stored.id),
        "sensor": str(a.sensor),
        "rule_id": a.rule_id,
        "asset": a.asset,
        "asset_id": str(stored.asset_id) if stored.asset_id else None,
        "attack_id": stored.attack_id,
        "confidence": a.confidence,
        "ts": a.ts.isoformat(),
        "ingested_at": stored.ingested_at.isoformat(),
        "evidence_id": a.evidence.id,
        "fields": a.fields,
    }


class IngestService:
    def __init__(self) -> None:
        config_dir = Path(os.environ.get("VIGIA_CONFIG", "/app/config/vigia.yaml")).parent
        self.inventory = load_inventory(config_dir)
        self.normalizer = Normalizer(self.inventory, config_dir / "sigma")
        self.techniques: frozenset[str] = frozenset()
        self.techniques_loaded_at = 0.0
        self.asset_ids: dict[str, Any] = {}
        self._stop = asyncio.Event()

    async def _db(self) -> psycopg.AsyncConnection:
        return await psycopg.AsyncConnection.connect(
            host=os.environ.get("POSTGRES_HOST", "postgres"),
            dbname=os.environ["POSTGRES_DB"],
            user=os.environ["VIGIA_APP_DB_USER"],
            password=os.environ["VIGIA_APP_DB_PASSWORD"],
            autocommit=True,
            connect_timeout=10,
        )

    async def _refresh_techniques(self, conn: psycopg.AsyncConnection) -> None:
        if time.monotonic() - self.techniques_loaded_at > 300:
            self.techniques = await load_techniques(conn)
            self.techniques_loaded_at = time.monotonic()

    async def run(self) -> None:
        conn = await self._db()
        self.asset_ids = await sync_inventory(conn, self.inventory)
        await self._refresh_techniques(conn)
        log.info("ingest_ready", assets=len(self.asset_ids), techniques=len(self.techniques))

        nc = await nats.connect(os.environ.get("NATS_URL", "nats://nats:4222"), name="vigia-ingest")
        js = nc.jetstream()
        await ensure_streams(js)

        async def handle(msg: Msg) -> None:
            records = parse_fluentbit_payload(msg.subject, msg.data)
            alerts = [a for r in records for a in self.normalizer.normalize(r)]
            if alerts:
                await self._refresh_techniques(conn)
                stored = await store_alerts(conn, alerts, self.asset_ids, self.techniques)
                for s in stored:
                    await js.publish(f"{TYPED_PREFIX}{s.alert.sensor}", json.dumps(typed_message(s)).encode())
                    log.info("alert", sensor=str(s.alert.sensor), rule=s.alert.rule_id, asset=s.alert.asset,
                             attack_id=s.attack_id)  # fmt: skip
            await msg.ack()

        await js.subscribe(f"{RAW_PREFIX}>", durable="ingest", cb=handle, manual_ack=True)
        while not self._stop.is_set():
            HEARTBEAT.touch()  # noqa: ASYNC240 - tmpfs touch every 5 s, negligible
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=5)
        await nc.drain()
        await conn.close()

    def stop(self) -> None:
        self._stop.set()


def main() -> None:
    structlog.configure(processors=[structlog.processors.TimeStamper(fmt="iso"), structlog.processors.JSONRenderer()])
    service = IngestService()
    loop = asyncio.new_event_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, service.stop)
    loop.run_until_complete(service.run())


if __name__ == "__main__":
    main()
