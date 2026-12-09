"""Data access for the detection pipeline: scans, findings, slices, claims, components and CVEs.

Parameterized SQL only, executed as the restricted application role. Evidence is insert-only and content-addressed;
claims are append-only history (a re-adjudication adds new claims, it never edits old ones).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from vigia.gcs.evidence import Evidence


def _row[R](row: R | None) -> R:
    if row is None:  # INSERT ... RETURNING always yields a row; anything else is a broken invariant
        raise RuntimeError("statement returned no row")
    return row


@dataclass(frozen=True, slots=True)
class ClaimRow:
    subject_id: UUID
    statement: str
    entities: Sequence[str]
    evidence_ids: Sequence[str]
    verified: bool
    rejected_reason: str | None


async def asset_id(conn: psycopg.AsyncConnection, name: str) -> UUID:
    cur = await conn.execute("SELECT id FROM assets WHERE name = %s", (name,))
    row = await cur.fetchone()
    if row is None:
        raise LookupError(f"asset {name!r} is not in the database (inventory not synced)")
    value: UUID = row[0]
    return value


async def start_scan(conn: psycopg.AsyncConnection, asset: UUID, versions: dict[str, Any]) -> UUID:
    cur = await conn.execute(
        "INSERT INTO scans (asset_id, tool_versions) VALUES (%s, %s) RETURNING id", (asset, Jsonb(versions))
    )
    row = _row(await cur.fetchone())
    value: UUID = row[0]
    return value


async def finish_scan(conn: psycopg.AsyncConnection, scan: UUID, status: str, summary: dict[str, Any]) -> None:
    await conn.execute(
        "UPDATE scans SET status = %s, summary = %s, finished_at = now() WHERE id = %s", (status, Jsonb(summary), scan)
    )


async def update_scan_versions(conn: psycopg.AsyncConnection, scan: UUID, versions: dict[str, Any]) -> None:
    await conn.execute("UPDATE scans SET tool_versions = %s WHERE id = %s", (Jsonb(versions), scan))


_UPSERT_FINDING = """
INSERT INTO findings (asset_id, source, rule_id, location, cwe, status, fingerprint, scan_id)
VALUES (%(asset)s, %(source)s, %(rule)s, %(location)s, %(cwe)s, 'candidate', %(fp)s, %(scan)s)
ON CONFLICT (asset_id, source, fingerprint) DO UPDATE SET
    rule_id = EXCLUDED.rule_id, location = EXCLUDED.location, cwe = EXCLUDED.cwe, scan_id = EXCLUDED.scan_id,
    status = 'candidate', r_level = NULL, priority = NULL, verdict_json = NULL, updated_at = now()
RETURNING id
"""


async def upsert_finding(
    conn: psycopg.AsyncConnection,
    *,
    asset: UUID,
    source: str,
    rule_id: str,
    location: dict[str, Any],
    cwe: str | None,
    fingerprint: str,
    scan: UUID,
) -> UUID:
    """Insert a candidate or reset an existing one (same asset, tool and fingerprint) for re-adjudication."""
    cur = await conn.execute(
        _UPSERT_FINDING,
        {
            "asset": asset,
            "source": source,
            "rule": rule_id,
            "location": Jsonb(location),
            "cwe": cwe,
            "fp": fingerprint,
            "scan": scan,
        },
    )
    row = _row(await cur.fetchone())
    await conn.execute("DELETE FROM finding_evidence WHERE finding_id = %s", (row[0],))
    value: UUID = row[0]
    return value


async def insert_evidence(conn: psycopg.AsyncConnection, items: Sequence[Evidence]) -> None:
    for ev in items:
        await conn.execute(
            "INSERT INTO evidence (id, kind, content, source, locator) VALUES (%s, %s, %s, %s, %s) "
            "ON CONFLICT (id) DO NOTHING",
            (ev.id, str(ev.kind), ev.content, ev.source, ev.locator),
        )


async def link_slice(conn: psycopg.AsyncConnection, finding: UUID, items: Sequence[tuple[str, str]]) -> None:
    """items: (evidence_id, role) in slice order."""
    for ordinal, (ev_id, role) in enumerate(items, start=1):
        await conn.execute(
            "INSERT INTO finding_evidence (finding_id, evidence_id, ordinal, role) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (finding_id, evidence_id) DO NOTHING",
            (finding, ev_id, ordinal, role),
        )


async def link_evidence(conn: psycopg.AsyncConnection, finding: UUID, evidence_id: str, role: str) -> None:
    """Attach one more evidence object after the slice (the ordinal continues the sequence)."""
    await conn.execute(
        "INSERT INTO finding_evidence (finding_id, evidence_id, ordinal, role) "
        "SELECT %s, %s, COALESCE(MAX(ordinal), 0) + 1, %s FROM finding_evidence WHERE finding_id = %s "
        "ON CONFLICT (finding_id, evidence_id) DO NOTHING",
        (finding, evidence_id, role, finding),
    )


async def slice_evidence_ids(conn: psycopg.AsyncConnection, finding: UUID) -> list[str]:
    cur = await conn.execute(
        "SELECT evidence_id FROM finding_evidence WHERE finding_id = %s ORDER BY ordinal", (finding,)
    )
    return [r[0].strip() for r in await cur.fetchall()]


async def set_status(
    conn: psycopg.AsyncConnection,
    finding: UUID,
    status: str,
    r_level: float | None,
    verdict: dict[str, Any] | None,
) -> None:
    await conn.execute(
        "UPDATE findings SET status = %s, r_level = %s, verdict_json = %s, updated_at = now() WHERE id = %s",
        (status, r_level, Jsonb(verdict) if verdict is not None else None, finding),
    )


async def insert_claim(conn: psycopg.AsyncConnection, claim: ClaimRow) -> UUID:
    cur = await conn.execute(
        "INSERT INTO claims (subject_type, subject_id, statement, entities, evidence_ids, verified, rejected_reason) "
        "VALUES ('finding', %s, %s, %s, %s, %s, %s) RETURNING id",
        (
            claim.subject_id,
            claim.statement,
            Jsonb(list(claim.entities)),
            list(claim.evidence_ids),
            claim.verified,
            claim.rejected_reason,
        ),
    )
    row = _row(await cur.fetchone())
    value: UUID = row[0]
    return value


async def evidence_exists(conn: psycopg.AsyncConnection, ids: Sequence[str]) -> set[str]:
    cur = await conn.execute("SELECT id FROM evidence WHERE id = ANY(%s)", (list(ids),))
    return {r[0].strip() for r in await cur.fetchall()}


# ------------------------------------------------------------------------------------------------ SCA
async def upsert_component(conn: psycopg.AsyncConnection, asset: UUID, purl: str, name: str, version: str) -> UUID:
    cur = await conn.execute(
        "INSERT INTO components (purl, name, version) VALUES (%s, %s, %s) "
        "ON CONFLICT (purl) DO UPDATE SET name = EXCLUDED.name RETURNING id",
        (purl, name, version or None),
    )
    row = _row(await cur.fetchone())
    await conn.execute(
        "INSERT INTO asset_components (asset_id, component_id) VALUES (%s, %s) ON CONFLICT DO NOTHING", (asset, row[0])
    )
    value: UUID = row[0]
    return value


async def upsert_vulnerability(conn: psycopg.AsyncConnection, cve: str, cvss: float | None, epss: float | None) -> UUID:
    cur = await conn.execute(
        "INSERT INTO vulnerabilities (cve, cvss, epss) VALUES (%s, %s, %s) ON CONFLICT (cve) DO UPDATE SET "
        "cvss = COALESCE(EXCLUDED.cvss, vulnerabilities.cvss), epss = COALESCE(EXCLUDED.epss, vulnerabilities.epss) "
        "RETURNING id",
        (cve, cvss, epss),
    )
    row = _row(await cur.fetchone())
    value: UUID = row[0]
    return value


async def link_vulnerability(conn: psycopg.AsyncConnection, finding: UUID, vuln: UUID) -> None:
    await conn.execute(
        "INSERT INTO finding_vulnerabilities (finding_id, vulnerability_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
        (finding, vuln),
    )
