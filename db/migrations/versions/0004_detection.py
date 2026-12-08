"""Detection (F2): embeddings knowledge base, scans, finding slices and idempotent findings.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-06

- `embeddings` (CLAUDE.md §4): the vector dimension comes from `embeddings.dimension` in config/vigia.yaml. The text
  that was embedded is kept next to the vector (`content`) so that retrieval returns citable catalog text; `model`
  records which embedding model produced it (vectors of different models are never compared).
- `scans`: one row per `make scan` run with tool versions and summary counts (reproducibility, R6).
- `finding_evidence`: the code slice of each finding (evidence ids with their order). The verifier checks that every
  line cited by the adjudicator belongs to this slice (CLAUDE.md §5.1 step 4).
- `findings.fingerprint`: stable identity of a candidate across re-scans (unique per asset and tool), so that a
  re-scan updates instead of duplicating.
"""

import os
from pathlib import Path

import yaml
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

APP_ROLE = "vigia_app"

SCHEMA = """
        CREATE TABLE embeddings (
            id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            kind       text NOT NULL CHECK (kind IN ('cwe', 'technique', 'playbook', 'cve_fix')),
            ref        text NOT NULL,
            model      text NOT NULL,
            content    text NOT NULL,
            embedding  vector(__DIM__) NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (kind, ref, model)
        );
        CREATE INDEX embeddings_hnsw ON embeddings USING hnsw (embedding vector_cosine_ops);

        CREATE TABLE scans (
            id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            asset_id      uuid NOT NULL REFERENCES assets(id),
            started_at    timestamptz NOT NULL DEFAULT now(),
            finished_at   timestamptz,
            status        text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed')),
            tool_versions jsonb NOT NULL DEFAULT '{}'::jsonb,
            summary       jsonb NOT NULL DEFAULT '{}'::jsonb
        );

        ALTER TABLE findings ADD COLUMN fingerprint text;
        ALTER TABLE findings ADD COLUMN scan_id uuid REFERENCES scans(id);
        UPDATE findings SET fingerprint = id::text WHERE fingerprint IS NULL;
        ALTER TABLE findings ALTER COLUMN fingerprint SET NOT NULL;
        CREATE UNIQUE INDEX findings_identity ON findings (asset_id, source, fingerprint);

        CREATE TABLE finding_evidence (
            finding_id   uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
            evidence_id  char(64) NOT NULL REFERENCES evidence(id),
            ordinal      integer NOT NULL CHECK (ordinal >= 1),
            role         text NOT NULL CHECK (role IN ('source', 'step', 'sink', 'context', 'caller', 'import',
                                                       'injection')),
            PRIMARY KEY (finding_id, evidence_id)
        );
        """


def _dimension() -> int:
    candidates = [os.environ.get("VIGIA_CONFIG"), "/app/config/vigia.yaml",
                  str(Path(__file__).resolve().parents[3] / "config" / "vigia.yaml")]  # fmt: skip
    for path in candidates:
        if path and Path(path).is_file():
            cfg = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
            dim = int(cfg["embeddings"]["dimension"])
            if not 0 < dim <= 4096:
                raise ValueError(f"embeddings.dimension out of range: {dim}")
            return dim
    raise RuntimeError("config/vigia.yaml not found: cannot size the embeddings vector column")


def upgrade() -> None:
    dim = _dimension()
    op.execute(SCHEMA.replace("__DIM__", str(dim)))  # only an int validated by _dimension() is substituted
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON embeddings, scans TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, DELETE ON finding_evidence TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS finding_evidence")
    op.execute("DROP INDEX IF EXISTS findings_identity")
    op.execute("ALTER TABLE findings DROP COLUMN IF EXISTS scan_id")
    op.execute("ALTER TABLE findings DROP COLUMN IF EXISTS fingerprint")
    op.execute("DROP TABLE IF EXISTS scans")
    op.execute("DROP TABLE IF EXISTS embeddings")
