"""add app ownership and app_user_roles table

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-28
"""

from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "applications",
        sa.Column("owner_id", sa.String(), sa.ForeignKey("users.id"), nullable=True),
    )
    op.create_table(
        "app_user_roles",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "client_id",
            sa.String(),
            sa.ForeignKey("applications.client_id"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.String(),
            sa.ForeignKey("users.id"),
            nullable=False,
        ),
        sa.Column("role", sa.String(), nullable=False),
        sa.Column("permissions", sa.JSON(), nullable=False, server_default="[]"),
        sa.UniqueConstraint("client_id", "user_id", name="uq_app_user_role"),
    )
    op.create_index(
        "ix_app_user_roles_client_id", "app_user_roles", ["client_id"]
    )
    op.create_index("ix_app_user_roles_user_id", "app_user_roles", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_app_user_roles_user_id", table_name="app_user_roles")
    op.drop_index("ix_app_user_roles_client_id", table_name="app_user_roles")
    op.drop_table("app_user_roles")
    op.drop_column("applications", "owner_id")
