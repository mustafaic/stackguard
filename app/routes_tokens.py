"""API token self-servis yonetimi (master_prompt.md 5: "Read-only API
token'lari (hash'li saklanir, scope'lu, sureli, audit'li)"). Her kullanici
SADECE KENDI token'larini gorur/olusturur/iptal eder -- token sahipligi
user_id ile sinirlidir, admin'in bile baskasinin token'ini gormesi icin
ayri bir ekran YOK (kapsam disi, audit log zaten tum olusturma/iptalleri
kayit altina alir)."""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.i18n import N_, gettext as _
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_user
from core import auth
from core.models import ApiToken, User

router = APIRouter()


@router.get("/tokens")
def list_tokens(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return _tokens_page(request, db, user)


def _tokens_page(request, db, user, *, raw=None, error=None, field="", name="", days="", validity="limited"):
    tokens = db.scalars(select(ApiToken).where(ApiToken.user_id == user.id)
                        .order_by(ApiToken.created_at.desc())).all()
    return render_page(request, "api_tokens.html", {
        "tokens": tokens, "new_raw_token": raw, "error": error, "field": field, "name": name,
        "days": days, "validity": validity, "now": dt.datetime.now(dt.timezone.utc),
    }, user=user, status_code=400 if error else 200)


@router.post("/tokens")
def create_token(
    request: Request,
    name: str = Form(""),
    expires_in_days: str = Form(""),
    validity: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    name = name.strip()
    days = expires_in_days.strip()
    html = "text/html" in request.headers.get("accept", "")
    # Older non-browser clients used a blank duration for an unlimited token.
    if not validity:
        validity = "limited" if days or html else "unlimited"

    if not 1 <= len(name) <= 200:
        return _tokens_page(request, db, user, field="name", name=name, days=days, validity=validity,
                            error=_("Token adı zorunlu (en çok 200 karakter)."))
    expires_at = None
    if validity != "unlimited":
        try:
            if validity != "limited" or not days.isascii() or not days.isdecimal() or int(days) < 1:
                raise ValueError
            expires_at = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=int(days))
            if expires_at.year == 9999 and expires_at.month == 12 and expires_at.day == 31:
                raise ValueError  # Leave room for a positive display time zone.
        except (ValueError, OverflowError) as exc:
            if not html:
                raise HTTPException(status_code=400, detail="gecersiz sure") from exc
            return _tokens_page(request, db, user, field="days", name=name, days=days,
                                error=_("En az 1 tam gün girin. Bitiş tarihi geçerli olmalıdır."))

    raw_token, token_hash = auth.generate_api_token()
    token = ApiToken(user_id=user.id, name=name, token_hash=token_hash, scope="read", expires_at=expires_at)
    db.add(token)
    db.flush()
    record_audit(db, user, "api_token_created", "api_token", str(token.id), {"name": name, "expires_at": str(expires_at) if expires_at else None})

    return _tokens_page(request, db, user, raw=raw_token)


@router.post("/tokens/{token_id}/revoke")
def revoke_token(
    token_id: int,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    token = db.get(ApiToken, token_id)
    if token is None or token.user_id != user.id:
        raise HTTPException(status_code=404, detail="token bulunamadi")
    token.revoked_at = dt.datetime.now(dt.timezone.utc)
    record_audit(db, user, "api_token_revoked", "api_token", str(token.id))
    return RedirectResponse("/tokens", status_code=303)
