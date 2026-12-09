"""Recalculate two counterfactuals from saved F2/F5 evidence without changing the GCS."""

import asyncio
import json

from experiments.run import ROOT, digest, encode, save
from vigia.config import load_config
from vigia.response.__main__ import _connect


def dynamic_confirmation():
    records = []
    for path in sorted((ROOT / "experiments/results/f2").glob("*/*.json")):
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        scan = json.loads(raw)
        status = scan["sast_groups_by_status"]
        # Only these two states are assigned by the dynamic stage, following adjudication.
        confirmed = status.get("confirmed", 0)
        reachable = status.get("reachable", 0)
        if confirmed != scan["dast"].get("confirmed", 0) or reachable != scan["dast"].get("reachable", 0):
            raise ValueError("inconsistent F2 scan summary")
        alternative = dict(status)
        alternative.pop("confirmed", None)
        alternative.pop("reachable", None)
        alternative["adjudicated"] = alternative.get("adjudicated", 0) + confirmed + reachable
        if sum(status.values()) != sum(alternative.values()):
            raise ValueError("counterfactual changed number of SAST groups")
        records.append(
            {
                "asset": scan["asset"],
                "scan": scan["scan_id"],
                "observed": status,
                "without_dynamic_confirmation": alternative,
                "sha256": digest(raw),
            }
        )
    return records


async def curated():
    base = json.loads((ROOT / "experiments/datasets/coupling.json").read_bytes())["records"][0]
    cfg = load_config()
    conn = await _connect()
    async with conn, conn.transaction():
        await conn.execute("SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ")
        edges = await (
            await conn.execute(
                "SELECT source,count(*) FROM cwe_technique_map WHERE cwe='CWE-89' AND attack_id='T1190' GROUP BY source"
            )
        ).fetchall()
        if not edges or any(source != "curated" for source, _ in edges):
            raise ValueError("catalog changed: the no-match counterfactual needs re-evaluation")
        scores = []
        for asset, original in zip(base["assets"], base["scores"], strict=True):
            rows = await (
                await conn.execute(
                    """
                SELECT i.priority,s.criticality,max(a.confidence),i.report_json #> '{nist_800_61r3,analysis,coupling}'
                FROM incidents i JOIN assets s ON s.id=i.asset_id
                JOIN incident_alerts ia ON ia.incident_id=i.id JOIN alerts a ON a.id=ia.alert_id
                WHERE s.id=%s GROUP BY i.id,s.id""",
                    (asset,),
                )
            ).fetchall()
            if len(rows) != 1 or abs(rows[0][0] - original) > 1e-8:
                raise ValueError("archived F5 incident mismatch")
            _, criticality, q, analysis = rows[0]
            if any(m["cwe"] != "CWE-89" for m in analysis["matches"]):
                raise ValueError("unexpected matching CWE")
            scores.append(cfg.weights_incident[0] * q + cfg.weights_incident[2] * criticality)
    return {
        "source": "F5 archived controlled pair, production incident scores and catalog provenance",
        "license": "VIGÍA local measurements",
        "edges_CWE_89_T1190": dict(edges),
        "records": [dict(base, scores=scores, config="minus-curated")],
    }


if __name__ == "__main__":
    out = ROOT / "experiments/datasets/protocol"
    save(out / "curated.json", encode(asyncio.run(curated())))
    save(ROOT / "experiments/analysis/dynamic_confirmation.json", encode(dynamic_confirmation()))
