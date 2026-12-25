"""planted keys, alarms, and a signed message to any other system"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0012"
down_revision = "0011"

API, WORKER, GATEWAY, APP = "proving_ground_api", "proving_ground_worker", "proving_ground_gateway", "proving_ground_app"


def upgrade() -> None:
    now = lambda name, **kw: sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False, **kw)  # noqa: E731
    op.create_table("decoys", sa.Column("id", sa.Integer, primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False), sa.Column("name", sa.String(100), nullable=False),
                    sa.Column("place", sa.String(100), nullable=False), sa.Column("hash", sa.String(64), nullable=False, unique=True), sa.Column("created_by", sa.String(100), nullable=False), now("created_at"),
                    sa.Column("retired_at", sa.DateTime(timezone=True)))
    op.create_table("alarms", sa.Column("id", sa.BigInteger, primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id")), sa.Column("run_id", sa.BigInteger, sa.ForeignKey("runs.id")),
                    sa.Column("decoy_id", sa.Integer, sa.ForeignKey("decoys.id"), index=True), sa.Column("kind", sa.String(10), nullable=False), sa.Column("title", sa.String(300), nullable=False),
                    sa.Column("detail", JSONB, server_default="{}", nullable=False), now("at"), sa.Column("told_at", sa.DateTime(timezone=True)), sa.Column("sent_to", sa.Integer, server_default="0", nullable=False), sa.Column("seen_at", sa.DateTime(timezone=True)),
                    sa.Column("seen_by", sa.String(100), server_default="", nullable=False), sa.Column("seen_note", sa.Text, server_default="", nullable=False),
                    sa.CheckConstraint("kind IN ('decoy', 'sandbox', 'sign-in')", name="ck_alarms_kind"))
    op.alter_column("outbox", "project_id", nullable=True)  # an alarm about sign-ins belongs to no project
    op.drop_constraint("ck_outbox_channel", "outbox")
    op.create_check_constraint("ck_outbox_channel", "outbox", "channel IN ('slack', 'email', 'jira', 'github', 'webhook')")

    op.execute("ALTER TABLE decoys ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE alarms ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY own_projects ON decoys TO {APP} USING (pg_sees(project_id)) WITH CHECK (pg_sees(project_id))")
    op.execute(f"CREATE POLICY own_projects ON alarms TO {APP} USING (pg_sees(project_id)) WITH CHECK (pg_sees(project_id))")
    op.execute(f"CREATE POLICY services ON decoys FOR SELECT TO {API}, {GATEWAY} USING (true)")
    op.execute(f"CREATE POLICY services ON alarms TO {API}, {WORKER}, {GATEWAY} USING (true) WITH CHECK (true)")
    op.execute(f"GRANT SELECT, INSERT, UPDATE (retired_at) ON decoys TO {APP}")
    op.execute(f"GRANT SELECT, UPDATE (seen_at, seen_by, seen_note) ON alarms TO {APP}")
    op.execute(f"GRANT SELECT (id, project_id, name, hash, created_at, retired_at) ON decoys TO {GATEWAY}")
    op.execute(f"GRANT SELECT ON decoys TO {API}")
    op.execute(f"GRANT SELECT, INSERT ON alarms TO {API}, {WORKER}, {GATEWAY}")
    op.execute(f"GRANT UPDATE (told_at, sent_to) ON alarms TO {WORKER}")
    op.execute(f"GRANT USAGE ON SEQUENCE alarms_id_seq TO {API}, {WORKER}, {GATEWAY}")
    op.execute(f"GRANT USAGE ON SEQUENCE decoys_id_seq TO {APP}")


def downgrade() -> None:
    op.drop_table("alarms")
    op.drop_table("decoys")
    op.execute("DELETE FROM outbox WHERE channel = 'webhook' OR project_id IS NULL")
    op.drop_constraint("ck_outbox_channel", "outbox")
    op.create_check_constraint("ck_outbox_channel", "outbox", "channel IN ('slack', 'email', 'jira', 'github')")
    op.alter_column("outbox", "project_id", nullable=False)
