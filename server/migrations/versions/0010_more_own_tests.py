"""own conversations, leak attacks and graded answers"""
from alembic import op

revision = "0010"
down_revision = "0009"


def upgrade() -> None:
    op.drop_constraint("ck_suites_kind", "suites")
    op.create_check_constraint("ck_suites_kind", "suites", "kind IN ('quality', 'security', 'conversations', 'attacks', 'answers')")


def downgrade() -> None:
    op.execute("DELETE FROM suites WHERE kind NOT IN ('quality', 'security')")
    op.drop_constraint("ck_suites_kind", "suites")
    op.create_check_constraint("ck_suites_kind", "suites", "kind IN ('quality', 'security')")
