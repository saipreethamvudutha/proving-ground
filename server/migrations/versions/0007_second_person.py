"""second person for schedules, creator of tokens"""
import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"


def upgrade() -> None:
    op.add_column("schedules", sa.Column("created_by_id", sa.Integer, sa.ForeignKey("users.id")))
    op.add_column("schedules", sa.Column("approved_by", sa.String(100), server_default="", nullable=False))
    op.execute("UPDATE schedules SET approved_by = created_by")
    op.add_column("api_tokens", sa.Column("created_by_id", sa.Integer, sa.ForeignKey("users.id")))


def downgrade() -> None:
    op.drop_column("api_tokens", "created_by_id")
    op.drop_column("schedules", "approved_by")
    op.drop_column("schedules", "created_by_id")
