"""INV-8 — Chained audit log: audit_log (and the evidence it points to) is append-only.

F1 part: storage guarantees. The application role cannot UPDATE/DELETE/TRUNCATE audit_log or evidence (no grant),
and even the table owner is stopped by the immutability triggers. F4 adds the hash chain, Ed25519 signatures and
`make audit-verify`.
"""

from __future__ import annotations

import psycopg
import pytest
from psycopg import errors

from vigia.gcs.evidence import Evidence, EvidenceKind

pytestmark = pytest.mark.invariant("INV-8")

APPEND_ONLY = ["audit_log", "evidence"]
ZERO = "0" * 64


def _seed(conn: psycopg.Connection) -> None:
    ev = Evidence(EvidenceKind.LOG_LINE, "test", "inv08", "row")
    conn.execute(
        "INSERT INTO evidence (id, kind, content, source, locator) VALUES (%s, %s, %s, %s, %s)",
        (ev.id, str(ev.kind), ev.content, ev.source, ev.locator),
    )
    conn.execute(
        "INSERT INTO audit_log (seq, prev_hash, hash, signature, record) "
        "VALUES ((SELECT coalesce(max(seq), -1) + 1 FROM audit_log), %s, %s, 'sig', '{}')",
        (ZERO, "f" * 64),
    )


@pytest.mark.parametrize("table", APPEND_ONLY)
@pytest.mark.parametrize("statement", ["UPDATE {t} SET ts = now()", "DELETE FROM {t}", "TRUNCATE {t}"])
def test_app_role_cannot_mutate(app_db: psycopg.Connection, table: str, statement: str) -> None:
    if table == "evidence":
        statement = statement.replace("ts", "created_at")
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute(statement.format(t=table))


def test_app_role_can_append(app_db: psycopg.Connection) -> None:
    _seed(app_db)


@pytest.mark.parametrize("table", APPEND_ONLY)
# CASCADE so that foreign keys (alerts -> evidence) cannot be what stops the TRUNCATE: the trigger must.
@pytest.mark.parametrize("statement", ["UPDATE {t} SET ts = now()", "DELETE FROM {t}", "TRUNCATE {t} CASCADE"])
def test_owner_is_blocked_by_trigger(owner_db: psycopg.Connection, table: str, statement: str) -> None:
    _seed(owner_db)
    if table == "evidence":
        statement = statement.replace("ts", "created_at")
    with pytest.raises(errors.InsufficientPrivilege, match="append-only"):
        owner_db.execute(statement.format(t=table))
