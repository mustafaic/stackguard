"""Secret bulgu listesi/detayi + rotasyon onayi (master_prompt.md 4.4,
5-RBAC). KRITIK: koddan silinmis olmak (present_in_current_code=False)
bulguyu KAPATMAZ -- sadece admin'in "rotate edildi" onayi ROTATED'e
cevirir (bkz. core/models.py SecretFinding docstring'i, docs/ASSUMPTIONS.md
#3). Ham secret degeri hicbir yerde TUTULMAZ/GOSTERILMEZ, sadece hash."""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.finding_status import can_set_status, check_owner_decision, statuses_for
from app.deps import clamp_page, get_db, get_repo_names, render_page, require_user, status_redirect
from app.finding_queries import secret_query
from core.access import scope_for_user
from core.models import SecretFinding, SecretFindingEvent, User

router = APIRouter()
PAGE_SIZE = 100

_MANUAL_ALLOWED_STATUSES = {"OPEN", "ROTATED", "FALSE_POSITIVE", "ACCEPTED_RISK"}


@router.get("/secrets")
def list_secrets(request: Request, status: str = "", repo: str = "", q: str = "", page: int = 1, db: DbSession = Depends(get_db),
                 user: User = Depends(require_user)):
    query, source = secret_query(db, scope_for_user(db, user), status, repo, q)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    page = clamp_page(page, PAGE_SIZE, total)
    query = query.order_by(SecretFinding.present_in_current_code.desc(), SecretFinding.first_seen_at.desc(), SecretFinding.id)
    secrets_list = db.execute(query.offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE)).scalars().all()
    repo_names = get_repo_names(db, [s.repo_id for s in secrets_list])
    return render_page(
        request, "secret_findings.html",
        {"q": q, "secrets": secrets_list, "repo_names": repo_names, "status_filter": status, "source": source,
         "allowed_statuses": sorted(_MANUAL_ALLOWED_STATUSES), "page": page, "page_size": PAGE_SIZE,
         "total": total},
        user=user,
    )


@router.get("/secrets/{secret_id}")
def secret_detail(request: Request, secret_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    secret = db.get(SecretFinding, secret_id)
    if secret is None or not scope_for_user(db, user).can_repo(secret.repo_id):
        raise HTTPException(status_code=404, detail="secret bulgusu bulunamadi")
    repo_names = get_repo_names(db, [secret.repo_id])
    events = db.execute(
        select(SecretFindingEvent).where(SecretFindingEvent.secret_finding_id == secret_id)
        .order_by(SecretFindingEvent.created_at.desc())
    ).scalars().all()
    return render_page(
        request, "secret_finding_detail.html",
        {"secret": secret, "repo_name": repo_names.get(secret.repo_id, str(secret.repo_id)),
         "events": events, "manual_statuses": statuses_for(user, _MANUAL_ALLOWED_STATUSES),
         "can_set_status": can_set_status(user, secret.lifecycle_status)},
        user=user,
    )


@router.post("/secrets/{secret_id}/status")
def update_secret_status(
    secret_id: int,
    new_status: str = Form(""),
    note: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_user),
    _csrf: None = Depends(require_csrf),
    return_to: str = Form(""),
):
    """Yonetici her secret'ta; goruntuleyici yalniz kendi repolarinda ve risk kabulu disinda (2026-12-25)."""
    if new_status not in _MANUAL_ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail="gecersiz durum")
    secret = db.get(SecretFinding, secret_id, with_for_update=True)
    if secret is None or not scope_for_user(db, user).can_repo(secret.repo_id):
        raise HTTPException(status_code=404, detail="secret bulgusu bulunamadi")
    check_owner_decision(user, secret.lifecycle_status, new_status)

    if new_status == secret.lifecycle_status:
        return RedirectResponse(status_redirect(f"/secrets/{secret_id}", return_to), status_code=303)
    old_status = secret.lifecycle_status
    secret.lifecycle_status = new_status
    secret.updated_at = dt.datetime.now(dt.timezone.utc)
    secret.rotation_note = note or secret.rotation_note
    if new_status == "ROTATED":
        secret.rotated_at = dt.datetime.now(dt.timezone.utc)
        secret.rotated_by_user_id = user.id

    db.add(
        SecretFindingEvent(
            secret_finding_id=secret.id, event_type="status_changed_manual",
            from_status=old_status, to_status=new_status, actor=user.username, reason=note or None,
        )
    )
    record_audit(
        db, user, "secret_finding_status_changed", "secret_finding", str(secret.id),
        {"from": old_status, "to": new_status, "note": note or None},
    )
    return RedirectResponse(status_redirect(f"/secrets/{secret_id}", return_to), status_code=303)
