"""users.notify_events + users.digest_format -- kisisel bildirim tercihleri (2026-12-25).

notify_events: olay -> acik/kapali (NULL ya da eksik anahtar = acik). Yalniz kaynak sahibi bildirimlerini
etkiler; genel alici listesi ve yonetici kanal ayarlari degismez. digest_format: "text" | "both"
(NULL = yoneticinin bildirim kuralindaki bicim).

Revision ID: 0027
Revises: 0026
Create Date: 2026-12-25

"""
from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0027"
down_revision: Union[str, None] = "0026"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("users", sa.Column("notify_events", JSONB, nullable=True))
    op.add_column("users", sa.Column("digest_format", sa.String(10), nullable=True))
    op.create_check_constraint("users_digest_format_check", "users", "digest_format in ('text', 'both')")


def downgrade() -> None:
    op.drop_constraint("users_digest_format_check", "users", type_="check")
    op.drop_column("users", "digest_format")
    op.drop_column("users", "notify_events")
