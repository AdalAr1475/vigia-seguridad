"""Consume typed alerts, correlate incidents and request broker execution."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
import nats
import psycopg
import structlog
from nats.aio.msg import Msg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict

from vigia.config import load_config
from vigia.coupling import Correlation, correlate
from vigia.inventory import load_protected_assets
from vigia.response.fastpath import decide, load_catalog, load_map

log = structlog.get_logger("vigia.response")
CONFIG_DIR = Path(os.environ.get("VIGIA_CONFIG", "/app/config/vigia.yaml")).parent


class AlertRef(BaseModel):
    model_config = ConfigDict(extra="ignore")
    alert_id: UUID


async def _connect() -> psycopg.AsyncConnection:
    return await psycopg.AsyncConnection.connect(
        host=os.environ.get("POSTGRES_HOST", "postgres"), dbname=os.environ["POSTGRES_DB"],
        user=os.environ["VIGIA_APP_DB_USER"], password=os.environ["VIGIA_APP_DB_PASSWORD"],
        autocommit=True, connect_timeout=5,
    )


async def process(conn: psycopg.AsyncConnection, alert_id: UUID) -> UUID | None:
    """Use only the persisted typed alert; message fields are never authoritative."""
    config = load_config()
    protected = load_protected_assets(CONFIG_DIR)
    catalog = load_catalog(CONFIG_DIR)
    rules = load_map(CONFIG_DIR, catalog)
    action_id: UUID | None = None
    async with conn.transaction():
        row = await (await conn.execute(
            """SELECT a.sensor,a.rule_id,a.asset_id,a.attack_id,a.confidence,a.ts,a.raw_evidence_id,a.fields,
                      s.name,s.criticality
               FROM alerts a LEFT JOIN assets s ON s.id=a.asset_id WHERE a.id=%s""", (alert_id,)
        )).fetchone()
        if row is None:
            raise ValueError("typed alert absent from database")
        sensor, rule_id, asset_id, attack_id, confidence, ts, evidence_id, fields, asset, criticality = row
        await conn.execute("SELECT pg_advisory_xact_lock(731089)")
        linked = await (await conn.execute("SELECT incident_id FROM incident_alerts WHERE alert_id=%s", (alert_id,))).fetchone()
        if linked is not None:
            pending = await (await conn.execute(
                "SELECT id FROM actions WHERE incident_id=%s AND status='auto_approved' "
                "AND playbook_id='pb-block-ip' LIMIT 1", (linked[0],)
            )).fetchone()
            return pending[0] if pending else None
        existing = await (await conn.execute(
            """SELECT i.id FROM incidents i JOIN incident_alerts ia ON ia.incident_id=i.id
               JOIN alerts a ON a.id=ia.alert_id
               WHERE i.asset_id IS NOT DISTINCT FROM %s AND a.attack_id IS NOT DISTINCT FROM %s
               AND i.status IN ('open','investigating','contained','pending_human')
               AND i.window_start <= %s + interval '5 minutes' AND i.window_end >= %s - interval '5 minutes' ORDER BY i.window_end DESC LIMIT 1""",
            (asset_id, attack_id, ts, ts),
        )).fetchone()
        if existing:
            incident_id = existing[0]
            await conn.execute(
                "UPDATE incidents SET window_start=LEAST(window_start,%s),window_end=GREATEST(window_end,%s) "
                "WHERE id=%s", (ts, ts, incident_id)
            )
        else:
            report = {"nist_800_61r3": {"detection": {"first_observed": ts.isoformat(),
                      "sensor": sensor, "rule_id": rule_id, "technique": attack_id,
                      "evidence_ids": [evidence_id]}, "analysis": {"asset": asset},
                      "containment": {"status": "not_started"}, "recovery": {"status": "not_started"}}}
            incident_id = (await (await conn.execute(
                "INSERT INTO incidents(asset_id,status,priority,window_start,window_end,report_json) "
                "VALUES (%s,'open',%s,%s,%s,%s) RETURNING id",
                (asset_id, confidence, ts, ts, Jsonb(report)),
            )).fetchone())[0]
        await conn.execute("INSERT INTO incident_alerts(incident_id,alert_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
                           (incident_id, alert_id))
        records = await (await conn.execute(
            "SELECT a.id,a.ts,a.raw_evidence_id,a.fields->>'src_ip',a.confidence FROM incident_alerts ia "
            "JOIN alerts a ON a.id=ia.alert_id WHERE ia.incident_id=%s ORDER BY a.ts,a.id", (incident_id,)
        )).fetchall()
        findings = await (await conn.execute(
            "SELECT id FROM findings WHERE asset_id=%s AND status IN ('reachable','confirmed') ORDER BY id",
            (asset_id,)
        )).fetchall()
        analysis = {"asset": asset, "finding_ids": [str(f[0]) for f in findings],
                    "timeline": [{"alert_id": str(a), "observed_at": t.isoformat(), "evidence_id": e,
                                  "src_ip": ip} for a, t, e, ip, _ in records]}
        coupling: Correlation = await correlate(conn, asset_id, attack_id, config) if asset_id else {
            "matches": [], "variants": [], "recommended_playbooks": []
        }
        analysis["coupling"] = coupling
        u1, u2, u3 = config.weights_incident
        q = max(item[4] for item in records)
        peak = max((m["priority"] for m in coupling["matches"]), default=0)
        priority = min(1.0, u1 * q + u2 * peak + u3 * (criticality or 0))
        await conn.execute(
            "UPDATE incidents SET priority=CASE WHEN jsonb_path_exists(report_json,"
            "'$.investigations.*.injection_evidence_id') THEN 1 ELSE %s END, "
            "report_json=jsonb_set(report_json,'{nist_800_61r3,analysis}',%s) WHERE id=%s",
            (priority, Jsonb(analysis), incident_id)
        )
        if asset_id is None:
            return None
        counts = await (await conn.execute(
            """SELECT count(*),count(*) FILTER (WHERE i.asset_id=%s)
               FROM actions x JOIN incidents i ON i.id=x.incident_id
               WHERE x.level='N1' AND x.status IN ('auto_approved','executed','rolled_back')
               AND x.created_at >= clock_timestamp() - interval '10 minutes'""", (asset_id,)
        )).fetchone()
        decision = decide(
            sensor=sensor, rule_id=rule_id, src_ip=fields.get("src_ip"), asset=asset,
            criticality=criticality, confidence=confidence, rules=rules, protected=protected,
            config=config, global_count=counts[0], target_count=counts[1],
        )
        if decision is None:
            return None
        # Multiple sensors on one request must not each create an N1 action for the same incident.
        prior = await (await conn.execute(
            "SELECT id FROM actions WHERE incident_id=%s AND playbook_id=%s AND taint ? 'ip' LIMIT 1", (incident_id, decision.playbook_id)
        )).fetchone()
        if prior is not None:
            return None
        ttl_seconds = int(os.environ.get("VIGIA_N1_TTL_SECONDS") or config.ttl_minutes.N1 * 60)
        if not 1 <= ttl_seconds <= 3600:
            raise ValueError("invalid N1 TTL")
        action_id = (await (await conn.execute(
            """INSERT INTO actions(playbook_id,level,params,taint,confidence,status,ttl,incident_id)
               VALUES (%s,'N1',%s,%s,%s,%s,%s,%s) RETURNING id""",
            (decision.playbook_id, Jsonb(decision.params), Jsonb({"ip": "alert.fields.src_ip", "alert_id": str(alert_id)}),
             confidence, decision.status, timedelta(seconds=ttl_seconds), incident_id),
        )).fetchone())[0]
        if decision.status == "pending_human":
            await conn.execute("UPDATE incidents SET status='pending_human' WHERE id=%s", (incident_id,))
            log.warning("action_pending_human", action_id=str(action_id), reason=decision.reason)
            return None
    return action_id


async def investigate_loop() -> None:
    from vigia.llm.client import LLMClient
    from vigia.response.investigation import investigate_pending

    config = load_config()
    from vigia.governance.audit import queue_call

    async with LLMClient(config, recorder=queue_call) as client:
        while True:
            try:
                async with await _connect() as conn:
                    while True:
                        if not await investigate_pending(conn, client, config, CONFIG_DIR):
                            await asyncio.sleep(1)
            except psycopg.Error as exc:
                log.error("investigation_store_error", error=str(exc))
                await asyncio.sleep(5)


async def run() -> None:
    conn = await _connect()
    nc = await nats.connect(os.environ.get("NATS_URL", "nats://nats:4222"), name="vigia-response")
    js = nc.jetstream()
    lock = asyncio.Lock()

    async def handle(msg: Msg) -> None:
        try:
            alert_id = AlertRef.model_validate_json(msg.data).alert_id
            async with lock:
                action_id = await process(conn, alert_id)
            if action_id:
                async with httpx.AsyncClient(timeout=10) as client:
                    result = await client.post(os.environ.get("BROKER_URL", "http://broker:8092") + "/execute",
                                               json={"action_id": str(action_id)})
                    result.raise_for_status()
                log.info("action_executed", action_id=str(action_id))
            await msg.ack()
        except (ValueError, psycopg.Error, httpx.HTTPError) as exc:
            log.error("response_failed", error=str(exc))
            await msg.nak(delay=5)

    await js.subscribe("alerts.typed.>", durable="response", cb=handle, manual_ack=True)
    await investigate_loop()


if __name__ == "__main__":
    structlog.configure(processors=[structlog.processors.TimeStamper(fmt="iso"), structlog.processors.JSONRenderer()])
    asyncio.run(run())
