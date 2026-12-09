"""F4 signed approval envelope."""

from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TABLE approvals ADD COLUMN decision_envelope jsonb, ADD COLUMN signature text")
    op.execute(
        "CREATE TRIGGER approvals_immutable BEFORE UPDATE OR DELETE ON approvals "
        "FOR EACH ROW EXECUTE FUNCTION vigia_reject_mutation()"
    )


def downgrade():
    op.execute("DROP TRIGGER approvals_immutable ON approvals")
    op.execute("ALTER TABLE approvals DROP COLUMN decision_envelope, DROP COLUMN signature")
