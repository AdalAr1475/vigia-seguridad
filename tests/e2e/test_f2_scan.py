"""F2 done-criterion: `make scan` publishes findings with verified claims, abstentions and ≥ 1 dynamic confirmation.

Checks the latest completed scan of each lab target in the database (run `make scan TARGET=...` first; on the CPU
profile a full vulnapp scan takes ~45 min, so this test does not launch scans). The criterion is evaluated over those
scans together: vulnapp's candidates are seeded vulnerabilities, so abstentions are expected on the other targets.
Every published claim is re-checked against the stored evidence.
"""

from __future__ import annotations

import json
import uuid

import pytest

from stack import psql, require
from vigia.verify.claims import entity_present

pytestmark = pytest.mark.e2e
SEP = "\x1f"


@pytest.fixture(scope="module")
def scans() -> dict[str, str]:
    require("postgres")
    rows = psql(
        "SELECT DISTINCT ON (a.name) a.name, s.id FROM scans s JOIN assets a ON a.id = s.asset_id "
        "WHERE s.status = 'completed' ORDER BY a.name, s.finished_at DESC"
    )
    if not rows:
        pytest.skip("no completed scan: run `make scan TARGET=vulnapp`")
    return {name: str(uuid.UUID(sid)) for name, sid in rows}  # uuid.UUID validates before interpolation


def _in(scans: dict[str, str]) -> str:
    return ", ".join(f"'{s}'" for s in scans.values())


def test_scans_publish_verified_claims_abstentions_and_a_confirmation(scans: dict[str, str]) -> None:
    by_status = dict(
        psql(f"SELECT status, count(*) FROM findings WHERE scan_id IN ({_in(scans)}) GROUP BY status")  # noqa: S608
    )
    assert int(by_status.get("abstained", 0)) >= 1, by_status
    assert int(by_status.get("confirmed", 0)) >= 1, by_status
    verified = psql(
        "SELECT count(*) FROM claims c JOIN findings f ON f.id = c.subject_id "  # noqa: S608 - validated uuids
        f"WHERE f.scan_id IN ({_in(scans)}) AND c.verified"
    )
    assert int(verified[0][0]) >= 1


def test_published_claims_cite_stored_evidence_containing_their_entities(scans: dict[str, str]) -> None:
    rows = psql(
        "SELECT c.entities::text, ("  # noqa: S608 - validated uuids
        "  SELECT json_agg(e.content)::text FROM evidence e WHERE e.id = ANY(c.evidence_ids)"
        "), cardinality(c.evidence_ids) FROM claims c JOIN findings f ON f.id = c.subject_id "
        f"WHERE f.scan_id IN ({_in(scans)}) AND c.verified",
        sep=SEP,
    )
    assert rows
    for entities_json, contents_json, n_ids in rows:
        contents = json.loads(contents_json) if contents_json else []
        assert int(n_ids) >= 1
        assert len(contents) == int(n_ids), "every cited evidence id must exist (INV-5)"
        for entity in json.loads(entities_json):
            assert entity_present(entity, contents), entity  # re-run the verifier's rule on the stored evidence


def test_confirmed_findings_have_r1_and_zap_evidence(scans: dict[str, str]) -> None:
    rows = psql(
        "SELECT f.r_level, (SELECT count(*) FROM claims c JOIN evidence e ON e.id = ANY(c.evidence_ids) "  # noqa: S608
        "  WHERE c.subject_id = f.id AND c.verified AND e.kind = 'tool_output' AND e.source = 'zap') "
        f"FROM findings f WHERE f.scan_id IN ({_in(scans)}) AND f.status = 'confirmed'"
    )
    assert rows
    for r_level, zap_evidence in rows:
        assert float(r_level) == 1.0
        assert int(zap_evidence) >= 1


def test_abstentions_go_to_human_review(scans: dict[str, str]) -> None:
    rows = psql(
        "SELECT f.verdict_json->>'human_review' FROM findings f "  # noqa: S608 - validated uuids
        f"WHERE f.scan_id IN ({_in(scans)}) AND f.status = 'abstained' AND f.source <> 'grype'"
    )
    assert all(review == "true" for (review,) in rows)


def test_rejected_claims_are_recorded_but_never_published(scans: dict[str, str]) -> None:
    rows = psql(
        "SELECT count(*) FILTER (WHERE c.rejected_reason IS NULL) FROM claims c "  # noqa: S608 - validated uuids
        f"JOIN findings f ON f.id = c.subject_id WHERE f.scan_id IN ({_in(scans)}) AND NOT c.verified"
    )
    assert rows[0][0] == "0", "an unverified claim must carry its rejection reason"
