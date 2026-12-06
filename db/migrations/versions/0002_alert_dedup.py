"""Idempotent alert ingestion: one alert per (raw evidence, sensor, rule).

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-05

JetStream delivers at least once; with this unique index a re-delivered record is a no-op (ON CONFLICT DO NOTHING).
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE UNIQUE INDEX alerts_dedup ON alerts (raw_evidence_id, sensor, rule_id)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS alerts_dedup")
