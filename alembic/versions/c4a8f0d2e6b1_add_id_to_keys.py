"""add_id_to_keys

Revision ID: c4a8f0d2e6b1
Revises: b7d3e1f2a9c4
Create Date: 2026-12-07 00:00:00.000000

kid was the primary key of keys_, so a kid could only ever hold one key and new keys for an
existing kid overwrote the old row. Give keys_ a surrogate id primary key and make (kid, key_)
unique instead, so every distinct key for a kid is kept. The unique index also serves kid lookups.

This rebuilds keys_ in a single ALTER; on large tables run it in a maintenance window.
"""

import logging
from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c4a8f0d2e6b1"
down_revision: Union[str, None] = "b7d3e1f2a9c4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

logger = logging.getLogger("alembic.runtime.migration")


def upgrade() -> None:
    logger.info("Rebuilding keys_ with an id primary key and unique (kid, key_)...")
    op.execute(
        """
        ALTER TABLE keys_
            DROP PRIMARY KEY,
            ADD COLUMN id INT NOT NULL AUTO_INCREMENT PRIMARY KEY FIRST,
            ADD CONSTRAINT uq_keys__kid_key UNIQUE (kid, key_)
        """
    )


def downgrade() -> None:
    # fails if any kid has more than one key, since kid becomes the primary key again
    op.execute(
        """
        ALTER TABLE keys_
            DROP INDEX uq_keys__kid_key,
            DROP PRIMARY KEY,
            DROP COLUMN id,
            ADD PRIMARY KEY (kid)
        """
    )
