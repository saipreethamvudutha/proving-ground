"""own test suites per product, retired tests, removed evidence files, severities set by a person"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, TIMESTAMP

revision = "0009"
down_revision = "0008"

TS, now = TIMESTAMP(timezone=True), sa.func.now()


def upgrade() -> None:
    op.create_table("suites", sa.Column("id", sa.BigInteger, primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
                    sa.Column("product", sa.String(100), nullable=False), sa.Column("kind", sa.String(20), nullable=False), sa.Column("version", sa.Integer, nullable=False),
                    sa.Column("cases", JSONB, nullable=False), sa.Column("note", sa.Text, server_default="", nullable=False), sa.Column("created_by", sa.String(100), nullable=False),
                    sa.Column("created_by_id", sa.Integer, sa.ForeignKey("users.id")), sa.Column("approved_by", sa.String(100), server_default="", nullable=False),
                    sa.Column("at", TS, server_default=now, nullable=False), sa.CheckConstraint("kind IN ('quality', 'security')", name="ck_suites_kind"),
                    sa.UniqueConstraint("project_id", "product", "kind", "version", name="uq_suites_version"))
    op.create_table("retired_cases", sa.Column("regression_id", sa.BigInteger, sa.ForeignKey("regression_cases.id"), primary_key=True), sa.Column("reason", sa.Text, nullable=False),
                    sa.Column("actor", sa.String(100), nullable=False), sa.Column("at", TS, server_default=now, nullable=False))
    op.create_table("evidence_removed", sa.Column("evidence_id", sa.BigInteger, sa.ForeignKey("evidence.id"), primary_key=True), sa.Column("at", TS, server_default=now, nullable=False))
    op.add_column("findings", sa.Column("rated_by", sa.String(100), server_default="", nullable=False))
    op.add_column("targets", sa.Column("changed_at", TS))
    op.add_column("regression_cases", sa.Column("product", sa.String(100), server_default="", nullable=False))
    op.execute("ALTER TABLE regression_cases DISABLE TRIGGER append_only")
    op.execute("UPDATE regression_cases c SET product = t.product FROM results r JOIN runs x ON x.id = r.run_id JOIN targets t ON t.id = x.target_id WHERE r.id = c.result_id")
    op.execute("ALTER TABLE regression_cases ENABLE TRIGGER append_only")
    op.execute("CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON retired_cases FOR EACH STATEMENT EXECUTE FUNCTION pg_append_only()")
    op.execute("CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON evidence_removed FOR EACH STATEMENT EXECUTE FUNCTION pg_append_only()")
    op.execute("ALTER TABLE suites ENABLE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY own_projects ON suites TO proving_ground_app USING (pg_sees(project_id)) WITH CHECK (pg_sees(project_id))")
    op.execute("ALTER TABLE retired_cases ENABLE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY own_projects ON retired_cases TO proving_ground_app USING (EXISTS (SELECT 1 FROM regression_cases c WHERE c.id = regression_id))
                  WITH CHECK (EXISTS (SELECT 1 FROM regression_cases c WHERE c.id = regression_id))""")
    op.execute("ALTER TABLE evidence_removed ENABLE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY own_projects ON evidence_removed TO proving_ground_app USING (EXISTS (SELECT 1 FROM evidence e WHERE e.id = evidence_id))
                  WITH CHECK (EXISTS (SELECT 1 FROM evidence e WHERE e.id = evidence_id))""")
    op.execute("GRANT SELECT, INSERT, UPDATE (approved_by) ON suites TO proving_ground_app")  # the questions of a version never change
    op.execute("GRANT SELECT, INSERT ON retired_cases TO proving_ground_app")
    op.execute("GRANT SELECT ON evidence_removed TO proving_ground_app")  # only python -m pg.prune removes files
    op.execute("GRANT UPDATE ON projects TO proving_ground_app")
    op.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO proving_ground_app")


def downgrade() -> None:
    op.execute("REVOKE UPDATE ON projects FROM proving_ground_app")
    op.drop_column("regression_cases", "product")
    op.drop_column("targets", "changed_at")
    op.drop_column("findings", "rated_by")
    for t in ("evidence_removed", "retired_cases", "suites"):
        op.drop_table(t)
