"""product groups, so a retest only runs on another version of the same product"""
import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("targets", sa.Column("product", sa.String(100), server_default="", nullable=False))
    op.execute("UPDATE targets SET product = 'Support agent' WHERE name LIKE 'Support agent (%'")
    op.execute("UPDATE targets SET product = name WHERE product = ''")


def downgrade() -> None:
    op.drop_column("targets", "product")
