"""Cross-reference typed GCS observations and the repository-wide static finding index."""

from datetime import timedelta
from math import exp
from typing import TypedDict
from uuid import UUID

import psycopg

from vigia.config import VigiaConfig


class Match(TypedDict):
    id: str
    cwe: str
    status: str
    priority: float
    observations: int
    observed: float
    escalated: bool


class Correlation(TypedDict):
    matches: list[Match]
    variants: list[dict[str, str]]
    recommended_playbooks: list[str]


async def score_findings(
    conn: psycopg.AsyncConnection, asset: UUID, config: VigiaConfig, technique: str | None = None
) -> list[Match]:
    """Refresh the asset at processing time. Multiple CAPEC paths count each alert once."""
    await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 5))", (str(asset),))
    rows = await (
        await conn.execute(
            """
        WITH observations AS (
            SELECT m.cwe, count(DISTINCT a.id) AS n
            FROM alerts a JOIN cwe_technique_map m USING (attack_id)
            WHERE a.asset_id=%s AND a.ts BETWEEN statement_timestamp() - %s AND statement_timestamp()
            GROUP BY m.cwe
        )
        SELECT f.id, f.cwe, f.status, s.exposure, coalesce(o.n,0),
               coalesce(max(v.cvss),0), coalesce(max(v.epss),0),
               EXISTS (SELECT FROM cwe_technique_map m WHERE m.cwe=f.cwe AND m.attack_id=%s)
        FROM findings f JOIN assets s ON s.id=f.asset_id
        LEFT JOIN observations o ON o.cwe=f.cwe
        LEFT JOIN finding_vulnerabilities fv ON fv.finding_id=f.id
        LEFT JOIN vulnerabilities v ON v.id=fv.vulnerability_id AND v.status='open'
        WHERE f.asset_id=%s AND f.status IN ('adjudicated','reachable','confirmed')
        GROUP BY f.id,s.exposure,o.n ORDER BY f.id
        """,
            (asset, timedelta(hours=config.delta_t_hours), technique, asset),
        )
    ).fetchall()
    matches: list[Match] = []
    updates = []
    for fid, cwe, status, exposure, n, cvss, epss, compatible in rows:
        observed = 1 - exp(-n / config.kappa)
        reach = {"adjudicated": 0.5, "reachable": 0.75, "confirmed": 1.0}[status]
        factors = (cvss / 10, epss, reach, exposure, observed)
        priority = min(1.0, sum(w * x for w, x in zip(config.weights_vuln, factors, strict=True)))
        updates.append((priority, fid, status, priority))
        if compatible:
            matches.append(
                {
                    "id": str(fid),
                    "cwe": cwe,
                    "status": status,
                    "priority": priority,
                    "observations": n,
                    "observed": observed,
                    "escalated": observed >= config.theta_o,
                }
            )
    if updates:
        async with conn.cursor() as cur:
            await cur.executemany(
                "UPDATE findings SET priority=%s WHERE id=%s AND status=%s AND priority IS DISTINCT FROM %s", updates
            )
    return matches


async def correlate(
    conn: psycopg.AsyncConnection, asset: UUID, technique: str | None, config: VigiaConfig
) -> Correlation:
    matches = await score_findings(conn, asset, config, technique)
    escalated = [UUID(m["id"]) for m in matches if m["escalated"]]
    variants = []
    if escalated:
        # A SARIF rule is the scanner's sink pattern. Search its other indexed sites in the same repository scan.
        rows = await (
            await conn.execute(
                """SELECT f.id,v.id FROM findings f JOIN findings v
               ON v.asset_id=f.asset_id AND v.scan_id=f.scan_id AND v.source=f.source
               AND v.rule_id=f.rule_id AND v.cwe=f.cwe
               WHERE f.id=ANY(%s) AND f.source IN ('semgrep','codeql')
               AND (v.location->>'path',v.location->>'start_line') IS DISTINCT FROM
                   (f.location->>'path',f.location->>'start_line')
               AND v.status <> 'discarded' ORDER BY f.id,v.id""",
                (escalated,),
            )
        ).fetchall()
        variants = [{"origin": str(origin), "candidate": str(candidate)} for origin, candidate in rows]
    sql_confirmed = any(m["status"] == "confirmed" and m["cwe"] == "CWE-89" for m in matches)
    playbooks = []
    if sql_confirmed:
        playbooks = ["pb-waf-virtual-patch", "pb-rotate-db-credentials"]
    elif any(m["status"] == "confirmed" for m in matches):
        playbooks = ["pb-forensic-capture"]
    return {"matches": matches, "variants": variants, "recommended_playbooks": playbooks}
