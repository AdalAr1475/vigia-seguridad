"""Provenance of each CWE -> ATT&CK edge: capec | attack | curated (D-015).

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-05
"""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE cwe_technique_map ADD COLUMN source text NOT NULL DEFAULT 'capec' "
        "CHECK (source IN ('capec', 'attack', 'curated'))"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE cwe_technique_map DROP COLUMN source")
