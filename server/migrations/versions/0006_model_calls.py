"""record of every call to the model server"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import TIMESTAMP

revision = "0006"
down_revision = "0005"


def upgrade() -> None:
    op.create_table(
        "model_calls",
        sa.Column("id", sa.BigInteger, primary_key=True),
        sa.Column("at", TIMESTAMP(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("source", sa.String(30), nullable=False),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id")),
        sa.Column("run_id", sa.BigInteger, sa.ForeignKey("runs.id")),
        sa.Column("model", sa.String(100), nullable=False),
        sa.Column("status", sa.Integer, nullable=False),
        sa.Column("reason", sa.String(40), server_default="", nullable=False),
        sa.Column("tries", sa.Integer, nullable=False),
        sa.Column("waited_ms", sa.Integer, nullable=False),
        sa.Column("delay_ms", sa.Integer, nullable=False),
        sa.Column("tokens_in", sa.Integer, server_default="0", nullable=False),
        sa.Column("tokens_out", sa.Integer, server_default="0", nullable=False),
        sa.Column("cost", sa.Numeric(12, 6), server_default="0", nullable=False))
    op.create_index("ix_model_calls_at", "model_calls", ["at"])
    op.create_index("ix_model_calls_run", "model_calls", ["run_id"])
    op.execute("ALTER TABLE model_calls ENABLE ROW LEVEL SECURITY")
    # Calls of the practice agents belong to no project, so only the admin of all projects sees them.
    op.execute("CREATE POLICY own_projects ON model_calls TO proving_ground_app USING (pg_sees(project_id) OR current_setting('pg.projects', true) = '*')")
    op.execute("GRANT SELECT ON model_calls TO proving_ground_app")


def downgrade() -> None:
    op.drop_table("model_calls")
