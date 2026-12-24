"""record the model behind the target"""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = depends_on = None


def upgrade() -> None:
    op.add_column("runs", sa.Column("model_version", sa.String(150), server_default="", nullable=False))


def downgrade() -> None:
    op.drop_column("runs", "model_version")
