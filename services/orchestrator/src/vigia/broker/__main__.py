"""Execute approved, catalogued N1 actions and reconcile TTL expiry."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from uuid import UUID

import httpx
import psycopg

from vigia.governance import audit, policy
from vigia.config import load_config
from vigia.inventory import load_protected_assets

GATEWAY_URL = os.environ.get("GATEWAY_CONTROL_URL", "http://172.30.40.10:8091")
CONFIG_DIR = Path(os.environ.get("VIGIA_CONFIG", "/app/config/vigia.yaml")).parent


def _db() -> psycopg.Connection:
    return psycopg.connect(
        host=os.environ.get("POSTGRES_HOST", "postgres"),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["VIGIA_APP_DB_USER"],
        password=os.environ["VIGIA_APP_DB_PASSWORD"],
        connect_timeout=5,
    )


def _allowed_ip(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("ip must be a string")
    ip = ip_address(value)
    if str(ip) != value or ip not in ip_network("172.30.10.0/24"):
        raise ValueError("ip is outside lab_edge")
    if load_protected_assets(CONFIG_DIR).is_protected_ip(ip):
        raise ValueError("protected IP")
    return value


def execute(action_id: UUID) -> dict[str, object]:
    """The request carries only an ID. The authoritative proposal is read under DB lock."""
    config = load_config()
    with _db() as conn, conn.transaction():
        row = conn.execute(
            """SELECT a.playbook_id, a.level, a.params, a.confidence, a.status, a.ttl,
                      i.asset_id, s.criticality, s.name
               FROM actions a JOIN incidents i ON i.id=a.incident_id
               JOIN assets s ON s.id=i.asset_id WHERE a.id=%s FOR UPDATE OF a""",
            (action_id,),
        ).fetchone()
        if row is None:
            raise ValueError("unknown action")
        playbook, level, params, confidence, status, ttl, asset_id, criticality, asset_name = row
        if level == "N2":
            return policy.dispatch(conn,action_id,CONFIG_DIR)
        if status == "executed":
            return {"action_id": str(action_id), "blocked": True, "duplicate": True}
        if (playbook, level, status) != ("pb-block-ip", "N1", "auto_approved"):
            raise ValueError("action has no N1 authorization")
        if policy.load_catalog(CONFIG_DIR).get(playbook, {}).get("action") != "block_ip":
            raise ValueError("playbook absent from active catalog")
        if load_protected_assets(CONFIG_DIR).is_protected_asset(asset_name):
            raise ValueError("protected asset")
        if criticality >= 0.8 or confidence is None or confidence < config.tau_level.N1:
            raise ValueError("action fails broker policy")
        if not isinstance(params, dict) or set(params) != {"ip"}:
            raise ValueError("invalid action parameters")
        ip = _allowed_ip(params["ip"])
        conn.execute("SELECT pg_advisory_xact_lock(731089)")
        source = conn.execute("""
            SELECT a.sensor,a.rule_id FROM actions x JOIN incident_alerts ia ON ia.incident_id=x.incident_id
            JOIN alerts a ON ia.alert_id=a.id AND a.id::text=x.taint->>'alert_id'
            WHERE x.id=%s AND a.asset_id=%s AND a.fields->>'src_ip'=%s AND a.confidence >= %s
        """, (action_id,asset_id,ip,config.tau_level.N1)).fetchone()
        from vigia.response.fastpath import load_map
        rules = load_map(CONFIG_DIR,policy.load_catalog(CONFIG_DIR))
        if not source or rules.get(f"{source[0]}:{source[1]}") != playbook:
            raise ValueError("source IP is not grounded in the incident alert")
        total, per_asset = conn.execute("""
            SELECT count(*),count(*) FILTER (WHERE i.asset_id=%s) FROM actions x
            JOIN incidents i ON i.id=x.incident_id WHERE x.level='N1'
            AND x.status IN ('executed','rolled_back') AND x.created_at>=now()-interval '10 minutes'
        """, (asset_id,)).fetchone()
        if total>=config.budget.N1_global_per_10min or per_asset>=config.budget.N1_per_target_per_10min:
            raise ValueError("N1 budget exhausted")
        if not isinstance(ttl, timedelta) or not 1 <= ttl.total_seconds() <= 3600:
            raise ValueError("invalid action TTL")
        # One active block per IP; a later expiry must never undo a newer block.
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (ip,))
        active = conn.execute(
            "SELECT id FROM actions WHERE playbook_id='pb-block-ip' AND status='executed' "
            "AND params->>'ip'=%s AND id<>%s LIMIT 1",
            (ip, action_id),
        ).fetchone()
        if active is not None:
            raise ValueError("IP already has an active action")
        response = httpx.post(
            f"{GATEWAY_URL}/block", json={"ip": ip, "ttl_seconds": int(ttl.total_seconds())}, timeout=5
        )
        response.raise_for_status()
        if response.json().get("blocked") is not True:
            raise RuntimeError("gateway did not confirm containment")
        check = httpx.get(f"{GATEWAY_URL}/status", params={"ip": ip}, timeout=5)
        check.raise_for_status()
        if check.json().get("blocked") is not True:
            raise RuntimeError("containment postcondition failed")
        conn.execute("UPDATE actions SET status='executed', updated_at=clock_timestamp() WHERE id=%s", (action_id,))
        conn.execute("UPDATE incidents SET status='contained', report_json=jsonb_set(report_json,'{nist_800_61r3,containment,status}',to_jsonb('verified'::text)) WHERE id=(SELECT incident_id FROM actions WHERE id=%s)",
                     (action_id,))
        conn.execute("""
            UPDATE incidents i SET report_json=jsonb_set(i.report_json,'{fastpath_latency_ms}',
                to_jsonb(EXTRACT(EPOCH FROM (x.updated_at-a.ingested_at))*1000))
            FROM actions x JOIN alerts a ON a.id::text=x.taint->>'alert_id'
            WHERE x.id=%s AND i.id=x.incident_id
        """, (action_id,))
        audit.append(conn, {"event":"containment_verified","action_id":str(action_id),"ip":ip})
        return {"action_id": str(action_id), "blocked": True, "duplicate": False}


def reconcile() -> None:
    """The kernel expires the element; the broker verifies expiry and records rollback."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, params->>'ip' FROM actions WHERE playbook_id='pb-block-ip' AND status='executed' "
            "AND updated_at + ttl <= clock_timestamp()"
        ).fetchall()
        for action_id, ip in rows:
            try:
                response = httpx.get(f"{GATEWAY_URL}/status", params={"ip": ip}, timeout=5)
                response.raise_for_status()
                if response.json().get("blocked"):
                    response = httpx.post(f"{GATEWAY_URL}/unblock", json={"ip": ip}, timeout=5)
                    response.raise_for_status()
                with conn.transaction():
                    audit.append(conn, {"event":"recovery_verified","action_id":str(action_id),"ip":ip})
                    conn.execute("UPDATE actions SET status='rolled_back', updated_at=clock_timestamp() "
                                 "WHERE id=%s AND status='executed'", (action_id,))
                    conn.execute(
                        "UPDATE incidents SET status='closed', report_json=jsonb_set(report_json,'{nist_800_61r3,recovery,status}',to_jsonb('verified'::text)) WHERE id=(SELECT incident_id FROM actions WHERE id=%s) "
                        "AND NOT EXISTS (SELECT 1 FROM actions WHERE incident_id=(SELECT incident_id FROM actions WHERE id=%s) "
                        "AND status='executed')", (action_id, action_id)
                    )
            except (httpx.HTTPError, ValueError):
                # Keep executed so the next reconciliation checks again.
                continue


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/execute":
            self._send(404, {"error": "not found"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size < 128:
                raise ValueError("invalid body")
            action_id = UUID(json.loads(self.rfile.read(size))["action_id"])
            self._send(200, execute(action_id))
        except (KeyError, TypeError, ValueError, RuntimeError, psycopg.Error, httpx.HTTPError) as exc:
            self._send(400, {"error": str(exc)})

    def _send(self, status: int, data: dict[str, object]) -> None:
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _sweep() -> None:
    while True:
        try:
            reconcile()
            with _db() as conn:
                audit.drain_calls(conn)
        except (psycopg.Error, httpx.HTTPError):
            pass
        time.sleep(1)


if __name__ == "__main__":
    threading.Thread(target=_sweep, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8092), Handler).serve_forever()  # noqa: S104 - internal core network
