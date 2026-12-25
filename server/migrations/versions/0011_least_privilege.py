"""model keys that belong to one run, and a database user for each service

The users of the API, the worker and the gateway are not owners and not superusers. They can not change tables, switch off
the rule that old evidence stays, or do the work of another service. `python -m pg.dbusers` lets them sign in.
"""
import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"

API, WORKER, GATEWAY, APP = "proving_ground_api", "proving_ground_worker", "proving_ground_gateway", "proving_ground_app"
SEPARATED = ("projects", "targets", "runs", "evidence", "results", "activity", "findings", "finding_sources", "finding_events", "baselines", "regression_cases", "suites", "retired_cases",
             "evidence_removed", "labels", "schedules", "missed_runs", "outbox", "model_calls")
# What the worker may change in a run. The review of a person is not in the list.
QUEUE = "status, summary, progress, error, tool_version, dataset_version, target_version, model_version, attempts, cancel_requested, worker_id, lease_until, started_at, finished_at, model_key_hash"
NEW = "project_id, target_id, tool, category, trigger, params, target_version, timeout_s, memory_mb, max_attempts, requested_by, requested_by_id, schedule_id, worker_id, lease_until, started_at, finished_at, reviewed_at"


def upgrade() -> None:
    op.add_column("runs", sa.Column("model_key_hash", sa.String(64), server_default="", nullable=False))
    for role in (API, WORKER, GATEWAY):  # roles belong to the server, so another database may have made them already
        op.execute(f"DO $$ BEGIN CREATE ROLE {role} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$")
        op.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
    op.execute(f"""DO $$ BEGIN IF NOT pg_has_role('{API}', '{APP}', 'MEMBER') THEN GRANT {APP} TO {API}; END IF;
                   EXCEPTION WHEN OTHERS THEN IF NOT pg_has_role('{API}', '{APP}', 'MEMBER') THEN RAISE; END IF; END $$""")
    for table in SEPARATED:
        op.execute(f"CREATE POLICY services ON {table} TO {API}, {WORKER} USING (true) WITH CHECK (true)")

    op.execute(f"GRANT SELECT ON ALL TABLES IN SCHEMA public TO {API}")  # what else it may do comes from {APP}
    op.execute(f"GRANT UPDATE ON controls TO {API}")
    op.execute(f"GRANT INSERT, UPDATE ON users, api_tokens TO {API}")
    op.execute(f"GRANT INSERT, DELETE ON sessions, logins, members TO {API}")
    op.execute(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {API}, {WORKER}")

    op.execute(f"GRANT SELECT ON {', '.join(SEPARATED)}, controls, workers TO {WORKER}")  # no people, sessions or tokens
    op.execute(f"GRANT INSERT ON evidence, results, activity, findings, finding_sources, finding_events, missed_runs, workers, outbox TO {WORKER}")
    op.execute(f"GRANT INSERT ({NEW}), UPDATE ({QUEUE}) ON runs TO {WORKER}")
    # A run that the worker starts itself is a planned one. It can not pretend that a pipeline asked for it.
    op.execute(f"CREATE POLICY planned ON runs AS RESTRICTIVE FOR INSERT TO {WORKER} WITH CHECK (trigger = 'Scheduled' AND review = '')")
    op.execute(f"GRANT UPDATE ON findings, workers, outbox TO {WORKER}")
    op.execute(f"GRANT UPDATE (next_at) ON schedules TO {WORKER}")
    op.execute(f"GRANT UPDATE (changed_at) ON targets TO {WORKER}")  # needed to lock a target while a planned run is queued. It can not approve one
    op.execute(f"GRANT DELETE ON workers TO {WORKER}")

    op.execute(f"GRANT SELECT (id, project_id, status, cancel_requested, model_key_hash) ON runs TO {GATEWAY}")
    op.execute(f"GRANT SELECT (id, stopped) ON controls TO {GATEWAY}")
    op.execute(f"GRANT SELECT, INSERT ON model_calls TO {GATEWAY}")
    op.execute(f"GRANT USAGE ON SEQUENCE model_calls_id_seq TO {GATEWAY}")
    for table in ("runs", "model_calls"):
        op.execute(f"CREATE POLICY gateway ON {table} TO {GATEWAY} USING (true) WITH CHECK (true)")


def downgrade() -> None:
    for role in (API, WORKER, GATEWAY):
        op.execute(f"DROP OWNED BY {role}")  # in this database only
    op.drop_column("runs", "model_key_hash")
