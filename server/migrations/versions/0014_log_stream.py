"""the activity log can be sent to another system"""
import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"

API, WORKER, GATEWAY, APP = "proving_ground_api", "proving_ground_worker", "proving_ground_gateway", "proving_ground_app"


def upgrade() -> None:
    op.create_table("activity_unsent", sa.Column("activity_id", sa.BigInteger, sa.ForeignKey("activity.id"), primary_key=True, autoincrement=False))
    stamp = lambda name, **kw: sa.Column(name, sa.DateTime(timezone=True), **kw)  # noqa: E731
    op.create_table("log_stream", sa.Column("id", sa.Integer, sa.CheckConstraint("id = 1", name="ck_log_stream_one"), primary_key=True), stamp("sent_at"), stamp("failing_since"),
                    stamp("next_at", server_default=sa.func.now(), nullable=False), sa.Column("tries", sa.Integer, server_default="0", nullable=False), sa.Column("size", sa.Integer, server_default="500", nullable=False), sa.Column("error", sa.Text, server_default="", nullable=False))
    op.execute("INSERT INTO log_stream (id) VALUES (1)")
    # In the transaction of the entry itself, so no entry can be missed, whatever order they are saved in. The rights are those of the
    # owner, because the services may not write to this table.
    op.execute("""CREATE FUNCTION note_activity() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
                  BEGIN INSERT INTO public.activity_unsent (activity_id) VALUES (NEW.id); RETURN NULL; END $$""")
    op.execute("REVOKE ALL ON FUNCTION note_activity() FROM PUBLIC")
    op.execute("CREATE TRIGGER note_activity AFTER INSERT ON activity FOR EACH ROW EXECUTE FUNCTION note_activity()")
    op.execute("INSERT INTO activity_unsent SELECT id FROM activity")  # the other system gets the whole story
    op.execute(f"GRANT SELECT ON activity_unsent, log_stream TO {API}, {WORKER}, {APP}")
    op.execute(f"GRANT DELETE ON activity_unsent TO {WORKER}")
    op.execute(f"GRANT UPDATE ON log_stream TO {WORKER}")
    op.execute(f"GRANT SELECT (started_at) ON runs TO {GATEWAY}")  # its limits belong to one attempt


def downgrade() -> None:
    op.execute(f"REVOKE SELECT (started_at) ON runs FROM {GATEWAY}")
    op.execute("DROP TRIGGER note_activity ON activity")
    op.execute("DROP FUNCTION note_activity()")
    op.drop_table("log_stream")
    op.drop_table("activity_unsent")
