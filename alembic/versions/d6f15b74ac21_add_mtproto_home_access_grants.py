"""Record home Telegram Proxy issuance separately.

Revision ID: d6f15b74ac21
Revises: a8c3e5f17b42
"""

from alembic import op
import sqlalchemy as sa

revision: str = "d6f15b74ac21"
down_revision: str = "a8c3e5f17b42"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mtproto_home_access_grant",
        sa.Column("telegram_id", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.Enum("ACTIVE", "REVOKED", name="mtproto_home_access_status"), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=True),
        sa.Column("issued_by", sa.String(length=64), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["telegram_id"], ["tg_user.telegram_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("telegram_id"),
    )
    op.create_index(op.f("ix_mtproto_home_access_grant_status"), "mtproto_home_access_grant", ["status"])


def downgrade() -> None:
    op.drop_table("mtproto_home_access_grant")
    sa.Enum(name="mtproto_home_access_status").drop(op.get_bind(), checkfirst=True)
