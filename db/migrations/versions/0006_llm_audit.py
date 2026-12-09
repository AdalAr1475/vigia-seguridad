"""Queue model-call metadata until the broker signs it."""

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE TABLE llm_audit_queue (call_id uuid PRIMARY KEY, metadata jsonb NOT NULL)")
    op.execute("GRANT SELECT,INSERT,DELETE ON llm_audit_queue TO vigia_app")


def downgrade():
    op.execute("DROP TABLE llm_audit_queue")
