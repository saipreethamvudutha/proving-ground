"""suggested changes for findings"""
import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"

API, WORKER, APP = "proving_ground_api", "proving_ground_worker", "proving_ground_app"
STATES = ("drafting", "checking", "ready", "approved", "open", "merged", "done", "rejected", "failed")


def upgrade() -> None:
    word = lambda name, size: sa.Column(name, sa.String(size), server_default="", nullable=False)  # noqa: E731
    text = lambda name: sa.Column(name, sa.Text, server_default="", nullable=False)  # noqa: E731
    number = lambda name: sa.Column(name, sa.Integer, server_default="0", nullable=False)  # noqa: E731
    run = lambda name: sa.Column(name, sa.BigInteger, sa.ForeignKey("runs.id"))  # noqa: E731
    op.create_table("fixes", sa.Column("id", sa.BigInteger, primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
                    sa.Column("finding_id", sa.BigInteger, sa.ForeignKey("findings.id"), nullable=False, index=True), sa.Column("state", sa.String(10), nullable=False), sa.Column("source", sa.String(10), nullable=False),
                    word("file", 400), number("first"), number("last"), text("old"), text("new"), text("why"), word("sha256", 64), text("note"),
                    run("draft_run_id"), run("check_run_id"), run("retest_run_id"), number("number"), word("link", 500), word("commit", 40), number("tries"),
                    sa.Column("created_by", sa.String(100), nullable=False), sa.Column("created_by_id", sa.Integer, sa.ForeignKey("users.id")), sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
                    word("decided_by", 100), sa.Column("decided_at", sa.DateTime(timezone=True)), sa.Column("next_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
                    sa.CheckConstraint(f"state IN {STATES}", name="ck_fixes_state"), sa.CheckConstraint("source IN ('rule', 'model', 'person')", name="ck_fixes_source"),
                    sa.CheckConstraint("state NOT IN ('approved', 'open', 'merged', 'done') OR decided_by <> ''", name="ck_fixes_approved"))
    op.execute("ALTER TABLE fixes ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY own_projects ON fixes TO {APP} USING (pg_sees(project_id)) WITH CHECK (pg_sees(project_id))")
    op.execute(f"CREATE POLICY services ON fixes TO {API}, {WORKER} USING (true) WITH CHECK (true)")
    op.execute(f"GRANT SELECT, INSERT, UPDATE (state, note, draft_run_id, check_run_id, decided_by, decided_at, next_at) ON fixes TO {APP}")
    op.execute(f"GRANT SELECT ON fixes TO {API}")
    op.execute(f"GRANT USAGE ON SEQUENCE fixes_id_seq TO {APP}")
    # The worker can not name an approver, so it can not open a pull request that nobody approved.
    op.execute(f"GRANT SELECT, UPDATE (state, note, file, first, last, old, new, why, sha256, check_run_id, retest_run_id, number, link, commit, tries, next_at) ON fixes TO {WORKER}")


def downgrade() -> None:
    op.drop_table("fixes")
