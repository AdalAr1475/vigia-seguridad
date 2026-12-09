"""Verify immutable analyst decisions and execute the approved N2 container operation."""

from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import psycopg

from vigia.governance.audit import append, canonical, verify
from vigia.inventory import load_inventory, load_protected_assets
from vigia.response.fastpath import load_catalog


def proposal(conn: psycopg.Connection, action_id: UUID) -> tuple[dict[str, Any], str]:
    row = conn.execute(
        """SELECT a.playbook_id,a.level,a.params,a.incident_id,a.status,s.name
        FROM actions a JOIN incidents i ON i.id=a.incident_id JOIN assets s ON s.id=i.asset_id
        WHERE a.id=%s FOR UPDATE OF a,i""",
        (action_id,),
    ).fetchone()
    if not row:
        raise ValueError("unknown action or target")
    pb, level, params, incident, status, asset = row
    return {
        "action_id": str(action_id),
        "incident_id": str(incident),
        "asset": asset,
        "playbook_id": pb,
        "level": level,
        "params": params,
    }, status


def target(snapshot: dict[str, Any], directory: Path) -> str:
    pb = snapshot["playbook_id"]
    item = load_catalog(directory).get(pb, {})
    if (pb, item.get("level"), item.get("action"), snapshot["level"]) != (
        "pb-pause-container",
        "N2",
        "pause_container",
        "N2",
    ):
        raise ValueError("unsupported catalog operation")
    name = snapshot["asset"]
    if not isinstance(name, str):
        raise ValueError("invalid asset")
    asset = load_inventory(directory).get(name)
    protected = load_protected_assets(directory)
    if (
        not asset
        or asset.kind != "container"
        or asset.criticality >= 0.8
        or protected.is_protected_asset(name)
        or protected.is_protected_container(name)
        or snapshot["params"] != {"container": name}
    ):
        raise ValueError("invalid or protected container")
    return name


def dispatch(conn: psycopg.Connection, action_id: UUID, directory: Path) -> dict[str, object]:
    snapshot, status = proposal(conn, action_id)
    name = target(snapshot, directory)
    row = conn.execute(
        """SELECT decision,analyst,justification,decision_envelope,signature
        FROM approvals WHERE action_id=%s ORDER BY ts DESC,id DESC LIMIT 1""",
        (action_id,),
    ).fetchone()
    if not row or not row[3]:
        raise ValueError("signed analyst decision required")
    decision, analyst, reason, envelope, signature = row
    from cryptography.exceptions import InvalidSignature

    try:
        verify("approval", canonical(envelope), signature)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ValueError("invalid decision signature") from exc
    operation = envelope.get("operation")
    if (
        envelope != {"snapshot": snapshot, "operation": operation, "analyst": analyst, "justification": reason}
        or decision != "approve"
        or operation not in ("pause", "unpause")
    ):
        raise ValueError("decision does not authorize this action")
    expected, final = ("approved", "executed") if operation == "pause" else ("executed", "rolled_back")
    if status == final:
        return {"status": status}
    if conn.execute(
        """SELECT 1 FROM audit_log WHERE record->>'signature'=%s
        AND record->>'event'=%s LIMIT 1""",
        (signature, operation),
    ).fetchone():
        raise ValueError("approval already consumed")
    if status != expected:
        raise ValueError("action is not in the authorized state")
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("pause:" + name,))
    if (
        operation == "pause"
        and conn.execute(
            """SELECT 1 FROM actions WHERE id<>%s AND status='executed'
        AND playbook_id='pb-pause-container' AND params->>'container'=%s""",
            (action_id, name),
        ).fetchone()
    ):
        raise ValueError("target has another active pause")
    result = httpx.post(
        f"http://docker-socket-proxy:8080/{operation}/{name}", headers={"X-Vigia-Action": str(action_id)}, timeout=15
    )
    result.raise_for_status()
    if result.json().get("paused") is not (operation == "pause"):
        raise RuntimeError("container postcondition failed")
    conn.execute("UPDATE actions SET status=%s,updated_at=clock_timestamp() WHERE id=%s", (final, action_id))
    append(conn, {"event": operation, "approval": envelope, "signature": signature, "status": final})
    return {"status": final}
