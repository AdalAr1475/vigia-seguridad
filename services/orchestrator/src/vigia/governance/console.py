"""Operator console. Access is through Docker exec/run by the local lab operator."""

import argparse
import hashlib
import json
from uuid import UUID

import httpx
from psycopg.types.json import Jsonb

from vigia.broker.__main__ import CONFIG_DIR, _db
from vigia.governance.audit import append, canonical, sign
from vigia.governance.policy import proposal, target


def review(action_id: UUID, operation: str, analyst: str, reason: str, preview: str | None = None) -> None:
    if not analyst.strip() or not reason.strip():
        raise ValueError("analyst and justification required")
    with _db() as conn:
        snapshot, status = proposal(conn, action_id)
        if preview and hashlib.sha256(canonical(snapshot)).hexdigest() != preview:
            raise ValueError("proposal changed since review")
        if operation not in {"pause", "unpause", "reject"}:
            raise ValueError("invalid operator decision")
        if operation != "reject":
            target(snapshot, CONFIG_DIR)
        expected = "executed" if operation == "unpause" else "pending_human"
        if status != expected:
            raise ValueError(f"expected {expected}, found {status}")
        envelope = {"snapshot": snapshot, "operation": operation, "analyst": analyst, "justification": reason}
        decision = "reject" if operation == "reject" else "approve"
        conn.execute(
            """INSERT INTO approvals(action_id,analyst,decision,justification,decision_envelope,signature)
            VALUES (%s,%s,%s,%s,%s,%s)""",
            (action_id, analyst, decision, reason, Jsonb(envelope), sign("approval", canonical(envelope))),
        )
        append(conn, {"event": "operator_decision", "decision": decision, "envelope": envelope}, role="approval")
        if operation != "unpause":
            conn.execute(
                "UPDATE actions SET status=%s,updated_at=clock_timestamp() WHERE id=%s",
                ("rejected" if decision == "reject" else "approved", action_id),
            )
    if decision == "approve":
        response = httpx.post("http://broker:8092/execute", json={"action_id": str(action_id)}, timeout=25)
        response.raise_for_status()
        print(response.json())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["list", "show", "pause", "reject", "unpause", "retry"])
    parser.add_argument("id", nargs="?", type=UUID)
    parser.add_argument("--analyst")
    parser.add_argument("--reason")
    args = parser.parse_args()
    with _db() as conn:
        if args.operation == "list":
            for row in conn.execute(
                "SELECT id,playbook_id,status,params FROM actions WHERE status IN "
                "('pending_human','approved','executed') ORDER BY created_at"
            ):
                print(row)
            return
        if args.id is None:
            parser.error("action UUID required")
        snapshot, status = proposal(conn, args.id)
        print(json.dumps({"action": snapshot, "status": status}, ensure_ascii=True))
        if args.operation == "show":
            report = conn.execute(
                "SELECT report_json FROM incidents WHERE id=%s", (snapshot["incident_id"],)
            ).fetchone()
            print(json.dumps(report[0] if report else {}, ensure_ascii=True))
            return
    if args.operation == "retry":
        reply = httpx.post("http://broker:8092/execute", json={"action_id": str(args.id)}, timeout=25)
        reply.raise_for_status()
        print(reply.json())
        return
    if not args.analyst or not args.reason:
        parser.error("--analyst and --reason required")
    review(args.id, args.operation, args.analyst, args.reason, hashlib.sha256(canonical(snapshot)).hexdigest())


if __name__ == "__main__":
    main()
