"""Exercise both feedback directions locally or through the deployed JetStream consumer."""

import asyncio
import json
import os
from contextlib import AsyncExitStack
from datetime import UTC, datetime, timedelta
from math import exp
from uuid import uuid4

import nats
import pytest
from psycopg.types.json import Jsonb

from vigia.coupling import score_findings
from vigia.gcs.evidence import Evidence, EvidenceKind
from vigia.gcs.findings import insert_evidence
from vigia.response.__main__ import _connect, process

pytestmark = [pytest.mark.e2e, pytest.mark.skipif(os.getenv("VIGIA_IN_STACK") != "1", reason="run in testrunner")]


async def test_coupling_both_directions(config):
    conn = await _connect()
    async with conn, AsyncExitStack() as stack:
        bus = None
        if os.environ.get("VIGIA_F5_LIVE") == "1":
            bus = await nats.connect(os.environ["NATS_URL"])
            stack.push_async_callback(bus.close)
        else:
            await stack.enter_async_context(conn.transaction(force_rollback=True))

        async def scalar(query, args=()):
            return (await (await conn.execute(query, args)).fetchone())[0]

        async def asset():
            return await scalar(
                "INSERT INTO assets(name,kind,criticality,exposure,network) "
                "VALUES (%s,'service',0.5,1,'test') RETURNING id",
                (f"test-f5-{uuid4()}",),
            )

        target, control = await asset(), await asset()
        if bus is not None:
            print(f"F5 target={target} control={control}")
        scan = await scalar("INSERT INTO scans(asset_id) VALUES (%s) RETURNING id", (target,))

        async def finding(path, status, rule):
            return await scalar(
                """INSERT INTO findings(asset_id,source,rule_id,location,cwe,status,fingerprint,scan_id)
                VALUES (%s,'semgrep',%s,%s,'CWE-89',%s,%s,%s) RETURNING id""",
                (target, rule, Jsonb({"path": path, "start_line": 1}), status, str(uuid4()), scan),
            )

        async def alert(on_asset, age=0):
            ev = Evidence(EvidenceKind.LOG_LINE, "test-f5", str(uuid4()), "Synthetic typed observation")
            await insert_evidence(conn, [ev])
            return await scalar(
                """INSERT INTO alerts(asset_id,sensor,rule_id,confidence,ts,attack_id,raw_evidence_id)
                VALUES (%s,'sigma','test-f5',0.8,%s,'T1190',%s) RETURNING id""",
                (on_asset, datetime.now(UTC) - timedelta(hours=age), ev.id),
            )

        async def handle(ref):
            if bus is None:
                await process(conn, ref)
            else:
                await bus.jetstream().publish("alerts.typed.sigma", json.dumps({"alert_id": str(ref)}).encode())
                async with asyncio.timeout(30):
                    # The remote consumer signals completion by committing the incident link.
                    while not await scalar("SELECT EXISTS(SELECT FROM incident_alerts WHERE alert_id=%s)", (ref,)):  # noqa: ASYNC110
                        await asyncio.sleep(0.1)
            return await (
                await conn.execute(
                    """SELECT i.priority,i.report_json #> '{nist_800_61r3,analysis,coupling}'
                FROM incidents i JOIN incident_alerts ia ON ia.incident_id=i.id WHERE ia.alert_id=%s""",
                    (ref,),
                )
            ).fetchone()

        origin = await finding("a.py", "confirmed", "sql-sink")
        variant = await finding("b.py", "candidate", "sql-sink")
        await finding("c.py", "candidate", "different-sink")
        await alert(target, age=config.delta_t_hours + 1)
        baseline, empty = await handle(await alert(control))
        assert empty["matches"] == []
        assert baseline == pytest.approx(0.405)
        async with conn.transaction():
            await score_findings(conn, target, config)
        assert await scalar("SELECT priority FROM findings WHERE id=%s", (origin,)) == pytest.approx(0.4)
        for n in range(1, 4):
            ref = await alert(target)
            priority, report = await handle(ref)
            (match,) = report["matches"]
            expected = 0.4 + 0.2 * (1 - exp(-n / 3))
            assert match["observations"] == n
            assert match["id"] == str(origin)
            assert match["escalated"] == (n == 3)
            assert await scalar("SELECT priority FROM findings WHERE id=%s", (origin,)) == pytest.approx(expected)
            assert priority == pytest.approx(baseline + 0.4 * expected)
            assert report["recommended_playbooks"] == ["pb-waf-virtual-patch", "pb-rotate-db-credentials"]
            assert report["variants"] == ([{"origin": str(origin), "candidate": str(variant)}] if n == 3 else [])
            assert await handle(ref) == (priority, report)
        assert (
            await scalar(
                "SELECT count(*) FROM actions x JOIN incidents i ON i.id=x.incident_id WHERE i.asset_id=%s "
                "AND x.status IN ('executed','auto_approved')",
                (target,),
            )
            == 0
        )
