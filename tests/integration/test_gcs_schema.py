"""GCS schema (migration 0001) against the real PostgreSQL. Every test is rolled back."""

from __future__ import annotations

from pathlib import Path

import psycopg
import pytest
from psycopg import errors

from vigia.gcs.evidence import Evidence, EvidenceKind

pytestmark = pytest.mark.integration
REPO_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_TABLES = {
    "assets",
    "components",
    "asset_components",
    "findings",
    "vulnerabilities",
    "finding_vulnerabilities",
    "techniques",
    "cwe_technique_map",
    "evidence",
    "alerts",
    "incidents",
    "incident_alerts",
    "claims",
    "actions",
    "approvals",
    "audit_log",
}


def _insert_evidence(conn: psycopg.Connection, ev: Evidence, ev_id: str | None = None) -> None:
    conn.execute(
        "INSERT INTO evidence (id, kind, content, source, locator) VALUES (%s, %s, %s, %s, %s)",
        (ev_id or ev.id, str(ev.kind), ev.content, ev.source, ev.locator),
    )


def test_migration_head_and_tables(owner_db: psycopg.Connection) -> None:
    heads = sorted(p.name.split("_", 1)[0] for p in (REPO_ROOT / "db" / "migrations" / "versions").glob("0*.py"))
    assert owner_db.execute("SELECT version_num FROM alembic_version").fetchone() == (heads[-1],)
    rows = owner_db.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").fetchall()
    assert {r[0] for r in rows} >= EXPECTED_TABLES


def test_python_and_db_evidence_ids_agree(app_db: psycopg.Connection) -> None:
    content = "GET /rest/products/search?q=' OR 1=1-- " + chr(0x02C6) + " josé"
    ev = Evidence(EvidenceKind.LOG_LINE, "gateway", "access.json:42", content)
    _insert_evidence(app_db, ev)
    assert app_db.execute("SELECT count(*) FROM evidence WHERE id = %s", (ev.id,)).fetchone() == (1,)


def test_evidence_with_forged_id_is_rejected(app_db: psycopg.Connection) -> None:
    ev = Evidence(EvidenceKind.LOG_LINE, "gateway", "x", "real content")
    forged = Evidence(EvidenceKind.LOG_LINE, "gateway", "x", "other content").id
    with pytest.raises(errors.CheckViolation):
        _insert_evidence(app_db, ev, forged)


def test_action_level_n3_does_not_exist(app_db: psycopg.Connection) -> None:
    with pytest.raises(errors.CheckViolation):
        app_db.execute("INSERT INTO actions (playbook_id, level, params) VALUES ('pb-x', 'N3', '{}')")


def test_verified_claim_needs_evidence(app_db: psycopg.Connection) -> None:
    with pytest.raises(errors.CheckViolation):
        app_db.execute(
            "INSERT INTO claims (subject_type, subject_id, statement, evidence_ids, verified) "
            "VALUES ('finding', gen_random_uuid(), 's', '{}', true)"
        )


def test_alert_confidence_out_of_range_rejected(app_db: psycopg.Connection) -> None:
    ev = Evidence(EvidenceKind.SENSOR_EVENT, "suricata", "eve.json:1", "{}")
    _insert_evidence(app_db, ev)
    with pytest.raises(errors.CheckViolation):
        app_db.execute(
            "INSERT INTO alerts (sensor, rule_id, confidence, ts, raw_evidence_id) "
            "VALUES ('suricata', 'r', 1.5, now(), %s)",
            (ev.id,),
        )


def test_app_role_cannot_change_schema(app_db: psycopg.Connection) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute("CREATE TABLE should_not_exist (id int)")


def test_app_role_cannot_delete_alerts(app_db: psycopg.Connection) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute("DELETE FROM alerts")
