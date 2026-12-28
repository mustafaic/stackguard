"""Bildirim ek alicilarindan yonetici adreslerini cikar (2026-12-28).

Yoneticiler artik hesaplarindaki adrese kendi tercihleriyle tum bildirimleri alir (core/access.py
owner_recipients); "Alicilar" kutusu "Ek alicilar" oldu ve yalniz hesabi olmayan adresler icindir. Kutuda kalan
yonetici adresi kisisel tercihi atlatirdi: tek seferlik temizlik. Goruntuleyici adresleri dokunulmaz (gonderimde
zaten kullanilmaz, sayfa uyarir). Geri alma veri geri yazmaz: yonetici zaten hesabindan alir.

Revision ID: 0028
Revises: 0027
Create Date: 2026-12-28

"""
import json
from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "0028"
down_revision: Union[str, None] = "0027"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    row = bind.execute(sa.text("SELECT value FROM settings WHERE key = 'notifications'")).first()
    if row is None or not isinstance(row[0], dict):
        return
    value = dict(row[0])
    recipients = value.get("recipients") or []
    admins = {(email or "").strip().lower() for (email,) in bind.execute(
        sa.text("SELECT email FROM users WHERE role = 'admin' AND email IS NOT NULL"))}
    kept = [r for r in recipients if not isinstance(r, str) or r.strip().lower() not in admins]
    if kept == recipients:
        return
    value["recipients"] = kept
    bind.execute(sa.text("UPDATE settings SET value = CAST(:value AS JSONB), updated_at = now() "
                         "WHERE key = 'notifications'"), {"value": json.dumps(value)})


def downgrade() -> None:
    pass
