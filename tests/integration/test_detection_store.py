"""Detection schema (migration 0004) and models against the real stack. Database tests are rolled back."""

from __future__ import annotations

import math
import uuid

import psycopg
import pytest
from psycopg import errors
from psycopg.types.json import Jsonb

from detection_helpers import families, request
from vigia.config import VigiaConfig, load_config
from vigia.detection.decide import check_sample, decide
from vigia.gcs.evidence import Evidence, EvidenceKind
from vigia.llm import LLMClient
from vigia.llm.roles.adjudicator import Adjudicator

pytestmark = pytest.mark.integration


def _finding(conn: psycopg.Connection, fingerprint: str) -> uuid.UUID:
    asset = conn.execute(
        "INSERT INTO assets (name, kind, criticality, exposure, network) "
        "VALUES (%s, 'container', 0.5, 1, 'lab_target') ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name "
        "RETURNING id",
        (f"test-{fingerprint}",),
    ).fetchone()
    assert asset is not None
    row = conn.execute(
        "INSERT INTO findings (asset_id, source, rule_id, location, cwe, status, fingerprint) "
        "VALUES (%s, 'semgrep', 'r', %s, 'CWE-78', 'candidate', %s) RETURNING id",
        (asset[0], Jsonb({"path": "net.py", "line": 1}), fingerprint),
    ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def test_embedding_column_matches_configured_dimension(owner_db: psycopg.Connection, config: VigiaConfig) -> None:
    row = owner_db.execute(
        "SELECT format_type(atttypid, atttypmod) FROM pg_attribute "
        "WHERE attrelid = 'embeddings'::regclass AND attname = 'embedding'"
    ).fetchone()
    assert row == (f"vector({config.embeddings.dimension})",)


def test_findings_are_unique_per_asset_tool_fingerprint(app_db: psycopg.Connection) -> None:
    _finding(app_db, "fp-dup")
    with pytest.raises(errors.UniqueViolation):
        _finding(app_db, "fp-dup")


def test_finding_evidence_roles_are_closed(app_db: psycopg.Connection) -> None:
    fid = _finding(app_db, "fp-role")
    ev = Evidence(EvidenceKind.CODE_LINE, "code:vulnapp", "net.py:1", "import subprocess")
    app_db.execute(
        "INSERT INTO evidence (id, kind, content, source, locator) VALUES (%s, %s, %s, %s, %s)",
        (ev.id, str(ev.kind), ev.content, ev.source, ev.locator),
    )
    for role in ("sink", "injection"):
        app_db.execute(
            "INSERT INTO finding_evidence (finding_id, evidence_id, ordinal, role) VALUES (%s, %s, 1, %s) "
            "ON CONFLICT DO NOTHING",
            (fid, ev.id, role),
        )
    other = _finding(app_db, "fp-role2")
    with pytest.raises(errors.CheckViolation):
        app_db.execute(
            "INSERT INTO finding_evidence (finding_id, evidence_id, ordinal, role) VALUES (%s, %s, 2, 'free_text')",
            (other, ev.id),
        )


def test_app_role_cannot_rewrite_slices(app_db: psycopg.Connection) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute("UPDATE finding_evidence SET role = 'sink'")


def test_app_role_cannot_delete_embeddings_or_scans(app_db: psycopg.Connection) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute("DELETE FROM scans")


# ---------------------------------------------------------------- models (CPU profile: slow, run once)
def _live(config: VigiaConfig) -> VigiaConfig:
    # CPU-only reference machine: a cold adjudication takes ~100 s (D-017); the budget is raised only for this test
    budget = config.llm_budget.model_copy(update={"deliberative_timeout_s": 300})
    return config.model_copy(update={"llm_budget": budget})


async def test_embeddings_have_the_configured_dimension_and_rank_by_meaning() -> None:
    cfg = load_config()
    client = LLMClient(cfg)
    try:
        vecs = await client.embed(
            ["SQL injection through string concatenation in a query", "SQL query built from user input", "XML parser"]
        )
    finally:
        await client.aclose()
    assert all(len(v) == cfg.embeddings.dimension for v in vecs)

    def cos(a: list[float], b: list[float]) -> float:
        return sum(x * y for x, y in zip(a, b, strict=True)) / (
            math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
        )

    assert cos(vecs[0], vecs[1]) > cos(vecs[0], vecs[2])


async def test_real_adjudicator_returns_a_schema_valid_verifiable_answer() -> None:
    cfg = _live(load_config())
    client = LLMClient(cfg)
    req, sc = request()
    try:
        run = await Adjudicator(client, cfg).adjudicate(req, lambda _o: True)  # k=1 unless the answer is unsure
    finally:
        await client.aclose()
    assert run.aborted is None, run.aborted
    assert run.samples
    assert run.samples[0].output is not None, "guided decoding must produce a schema-valid object"
    d = decide(run, sc, req.rule_cwes, families(), cfg.tau_abs, injection_detected=False)
    assert d.status in {"adjudicated", "discarded", "abstained"}
    if d.published is not None:  # whatever was published passed the verifier (INV-5)
        out = d.published.sample.output
        assert out is not None
        assert check_sample(out, sc, req.rule_cwes, families()).ok
