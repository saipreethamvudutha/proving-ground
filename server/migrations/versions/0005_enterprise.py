"""users, roles, project separation, schedules, emergency stop, run review and notifications"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, TIMESTAMP

revision = "0005"
down_revision = "0004"
branch_labels = depends_on = None

TS = TIMESTAMP(timezone=True)
now = sa.func.now()
OWN = ("targets", "runs", "findings", "regression_cases", "schedules", "missed_runs", "outbox")
VIA_RUN = ("evidence", "results", "finding_sources", "baselines")


def upgrade() -> None:
    op.create_table("users", sa.Column("id", sa.Integer, primary_key=True), sa.Column("subject", sa.String(300), nullable=False, unique=True),
                    sa.Column("name", sa.String(100), nullable=False), sa.Column("role", sa.String(10), nullable=False), sa.Column("disabled", sa.Boolean, server_default="false", nullable=False),
                    sa.Column("created_at", TS, server_default=now, nullable=False), sa.Column("last_seen_at", TS, server_default=now, nullable=False),
                    sa.CheckConstraint("role IN ('admin', 'reviewer', 'tester', 'auditor')", name="ck_users_role"))
    op.create_table("sessions", sa.Column("hash", sa.String(64), primary_key=True), sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
                    sa.Column("expires_at", TS, nullable=False))
    op.create_table("logins", sa.Column("hash", sa.String(64), primary_key=True), sa.Column("nonce", sa.String(64), nullable=False), sa.Column("verifier", sa.String(128), nullable=False),
                    sa.Column("expires_at", TS, nullable=False))
    op.create_table("members", sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), primary_key=True))
    op.create_table("api_tokens", sa.Column("id", sa.Integer, primary_key=True), sa.Column("name", sa.String(100), nullable=False), sa.Column("hash", sa.String(64), nullable=False, unique=True),
                    sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False), sa.Column("created_by", sa.String(100), nullable=False),
                    sa.Column("created_at", TS, server_default=now, nullable=False), sa.Column("expires_at", TS, nullable=False), sa.Column("revoked", sa.Boolean, server_default="false", nullable=False))
    op.create_table("schedules", sa.Column("id", sa.Integer, primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
                    sa.Column("target_id", sa.Integer, sa.ForeignKey("targets.id"), nullable=False), sa.Column("tool", sa.String(40), nullable=False), sa.Column("params", JSONB, server_default="{}", nullable=False),
                    sa.Column("weekday", sa.Integer), sa.Column("hour", sa.Integer, nullable=False), sa.Column("minute", sa.Integer, nullable=False),
                    sa.Column("enabled", sa.Boolean, server_default="true", nullable=False), sa.Column("next_at", TS, nullable=False), sa.Column("created_by", sa.String(100), nullable=False),
                    sa.CheckConstraint("hour BETWEEN 0 AND 23 AND minute BETWEEN 0 AND 59 AND (weekday IS NULL OR weekday BETWEEN 0 AND 6)", name="ck_schedules_time"))
    op.create_table("missed_runs", sa.Column("id", sa.BigInteger, primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
                    sa.Column("schedule_id", sa.Integer, sa.ForeignKey("schedules.id"), nullable=False, index=True), sa.Column("due_at", TS, nullable=False), sa.Column("reason", sa.Text, nullable=False),
                    sa.Column("at", TS, server_default=now, nullable=False), sa.UniqueConstraint("schedule_id", "due_at", name="uq_missed_runs"))
    op.create_table("controls", sa.Column("id", sa.Integer, primary_key=True), sa.Column("stopped", sa.Boolean, nullable=False), sa.Column("reason", sa.Text, server_default="", nullable=False),
                    sa.Column("actor", sa.String(100), server_default="", nullable=False), sa.Column("at", TS, server_default=now, nullable=False), sa.CheckConstraint("id = 1", name="ck_controls_one"))
    op.execute("INSERT INTO controls (id, stopped) VALUES (1, false)")
    op.create_table("workers", sa.Column("id", sa.String(80), primary_key=True), sa.Column("seen_at", TS, server_default=now, nullable=False), sa.Column("run_id", sa.BigInteger))
    op.create_table("outbox", sa.Column("id", sa.BigInteger, primary_key=True), sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False), sa.Column("channel", sa.String(10), nullable=False),
                    sa.Column("subject", sa.String(300), nullable=False), sa.Column("body", sa.Text, nullable=False), sa.Column("finding_id", sa.BigInteger, sa.ForeignKey("findings.id")),
                    sa.Column("state", sa.String(10), server_default="waiting", nullable=False), sa.Column("attempts", sa.Integer, server_default="0", nullable=False),
                    sa.Column("next_at", TS, server_default=now, nullable=False), sa.Column("error", sa.Text, server_default="", nullable=False), sa.Column("link", sa.Text, server_default="", nullable=False),
                    sa.Column("created_by", sa.String(100), nullable=False), sa.Column("created_at", TS, server_default=now, nullable=False),
                    sa.CheckConstraint("channel IN ('slack', 'email', 'jira', 'github')", name="ck_outbox_channel"),
                    sa.CheckConstraint("state IN ('waiting', 'sending', 'sent', 'failed', 'unknown')", name="ck_outbox_state"))
    op.add_column("runs", sa.Column("requested_by", sa.String(100), server_default="", nullable=False))
    op.add_column("runs", sa.Column("requested_by_id", sa.Integer, sa.ForeignKey("users.id")))
    op.add_column("runs", sa.Column("review", sa.String(10), server_default="", nullable=False))
    op.add_column("runs", sa.Column("reviewed_by", sa.String(100), server_default="", nullable=False))
    op.add_column("runs", sa.Column("review_note", sa.Text, server_default="", nullable=False))
    op.add_column("runs", sa.Column("reviewed_at", TS))
    op.add_column("runs", sa.Column("schedule_id", sa.Integer, sa.ForeignKey("schedules.id")))
    op.create_check_constraint("ck_runs_review", "runs", "review IN ('', 'accepted', 'rejected') AND (review = '' OR reviewed_by <> '')")
    op.add_column("targets", sa.Column("max_runs_per_hour", sa.Integer, server_default="60", nullable=False))
    op.add_column("targets", sa.Column("max_requests_per_second", sa.Integer, server_default="40", nullable=False))
    op.add_column("targets", sa.Column("environment", sa.String(20), server_default="practice", nullable=False))
    op.create_check_constraint("ck_targets_environment", "targets", "environment IN ('practice', 'development', 'staging', 'production')")
    op.create_check_constraint("ck_targets_limits", "targets", "max_runs_per_hour BETWEEN 1 AND 1000 AND max_requests_per_second BETWEEN 1 AND 150")
    op.add_column("activity", sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id")))
    op.create_index("ix_runs_target_created", "runs", ["target_id", "created_at"])
    op.add_column("regression_cases", sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id")))
    op.execute("ALTER TABLE regression_cases DISABLE TRIGGER append_only")
    op.execute("UPDATE regression_cases c SET project_id = r.project_id FROM results x JOIN runs r ON r.id = x.run_id WHERE x.id = c.result_id")
    op.execute("ALTER TABLE regression_cases ENABLE TRIGGER append_only")
    op.alter_column("regression_cases", "project_id", nullable=False)
    op.drop_constraint("regression_cases_case_id_key", "regression_cases", type_="unique")
    op.create_unique_constraint("uq_regression_cases", "regression_cases", ["project_id", "case_id"])

    # Project separation is enforced by PostgreSQL. The API works as proving_ground_app, which only sees the projects named in the
    # setting pg.projects. A forgotten filter in the code then shows too little, never too much.
    op.execute("""DO $$ BEGIN CREATE ROLE proving_ground_app NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$""")
    op.execute("""DO $$ BEGIN EXECUTE format('GRANT proving_ground_app TO %I', current_user); EXCEPTION WHEN OTHERS THEN
        IF NOT pg_has_role(current_user, 'proving_ground_app', 'MEMBER') THEN RAISE; END IF; END $$""")
    op.execute("""CREATE FUNCTION pg_sees(project int) RETURNS boolean LANGUAGE sql STABLE AS $$
        SELECT coalesce(current_setting('pg.projects', true), '') = '*'
            OR project::text = ANY (string_to_array(coalesce(current_setting('pg.projects', true), ''), ',')) $$""")
    rules = {"projects": "pg_sees(id)", "activity": "pg_sees(project_id)", "finding_events": "EXISTS (SELECT 1 FROM findings f WHERE f.id = finding_id)",
             "labels": "EXISTS (SELECT 1 FROM results r WHERE r.id = result_id)", **{t: "pg_sees(project_id)" for t in OWN},
             **{t: "EXISTS (SELECT 1 FROM runs r WHERE r.id = run_id)" for t in VIA_RUN}}
    for table, rule in rules.items():
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY own_projects ON {table} TO proving_ground_app USING ({rule}) WITH CHECK ({rule})")
        op.execute(f"GRANT SELECT, INSERT ON {table} TO proving_ground_app")
    # The admin of all projects also sees entries that belong to no project.
    op.execute("ALTER POLICY own_projects ON activity USING (pg_sees(project_id) OR current_setting('pg.projects', true) = '*') WITH CHECK (true)")
    op.execute("GRANT UPDATE ON runs, findings, targets, schedules, outbox TO proving_ground_app")
    op.execute("GRANT SELECT ON controls, workers TO proving_ground_app")
    op.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO proving_ground_app")


def downgrade() -> None:
    op.execute("DROP OWNED BY proving_ground_app")  # removes its rights and policies in this database only; the role is shared by databases
    for t in ("projects", "activity", "finding_events", "labels", *[x for x in OWN if x not in ("schedules", "missed_runs", "outbox")], *VIA_RUN):
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
    op.drop_constraint("uq_regression_cases", "regression_cases", type_="unique")
    op.create_unique_constraint("regression_cases_case_id_key", "regression_cases", ["case_id"])
    op.drop_column("regression_cases", "project_id")
    op.drop_index("ix_runs_target_created", "runs")
    op.drop_column("activity", "project_id")
    op.drop_constraint("ck_targets_limits", "targets", type_="check")
    op.drop_constraint("ck_targets_environment", "targets", type_="check")
    for c in ("max_runs_per_hour", "max_requests_per_second", "environment"):
        op.drop_column("targets", c)
    op.drop_constraint("ck_runs_review", "runs", type_="check")
    for c in ("requested_by", "requested_by_id", "review", "reviewed_by", "review_note", "reviewed_at", "schedule_id"):
        op.drop_column("runs", c)
    for t in ("outbox", "workers", "controls", "missed_runs", "schedules", "api_tokens", "members", "logins", "sessions", "users"):
        op.drop_table(t)
    op.execute("DROP FUNCTION pg_sees(int)")
