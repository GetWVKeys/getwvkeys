"""add_user_key_count

Revision ID: b7d3e1f2a9c4
Revises: 5e080f33afa6
Create Date: 2026-12-07 00:00:00.000000

"""

import logging
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b7d3e1f2a9c4"
down_revision: Union[str, None] = "5e080f33afa6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

logger = logging.getLogger("alembic.runtime.migration")


def upgrade() -> None:
    op.add_column("users", sa.Column("key_count", sa.Integer(), nullable=False, server_default="0"))

    # one-time backfill: a single grouped pass over keys_ (can take a while on large tables)
    logger.info("Backfilling users.key_count from keys_...")
    op.execute(
        """
        UPDATE users u
        JOIN (
            SELECT added_by, COUNT(*) AS c
            FROM keys_
            WHERE added_by IS NOT NULL
            GROUP BY added_by
        ) k ON k.added_by = u.id
        SET u.key_count = k.c
        """
    )


def downgrade() -> None:
    op.drop_column("users", "key_count")
