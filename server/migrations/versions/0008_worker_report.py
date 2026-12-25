"""what each worker can do: installed tools and connections"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0008"
down_revision = "0007"


def upgrade() -> None:
    op.add_column("workers", sa.Column("info", JSONB, server_default="{}", nullable=False))


def downgrade() -> None:
    op.drop_column("workers", "info")
