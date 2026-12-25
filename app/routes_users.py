"""Read-only member directory and admin-only user management."""

from __future__ import annotations

import datetime as dt
import re
from typing import List, Optional
from urllib.parse import parse_qs, urlencode

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.i18n import N_, gettext as _
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin, require_user
from core import auth
from core.access import (
    KIND_HOST, KIND_IMAGE, KIND_REPO, owned_keys, owner_counts, resource_choices, resource_options,
    set_owned, set_resource_owners,
)
from core.config import load_settings
from core.models import ApiToken, AuditLog, RepoContributor, ResourceOwner, Session as UserSession, User
from core.owner_assignment import run_auto_assignment, set_github_login, unmapped_authors
from core.notifications import parse_domains, split_recipients

router = APIRouter()
_settings = load_settings()

EMAIL_MAX = 254
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")


def _clean_email(raw: str) -> tuple[Optional[str], Optional[str]]:
    """(adres | None, hata | None). Bos = adres yok. Izinli alan adi listesi tanimliysa disindaki adres reddedilir
    (orchestrator zaten gondermez; sessizce "gidecek" gibi gorunmesin)."""
    email = (raw or "").strip()
    if not email:
        return None, None
    if len(email) > EMAIL_MAX or not _EMAIL_RE.fullmatch(email):
        return None, N_("E-posta adresi geçersiz.")
    domains = parse_domains(_settings.smtp_allowed_recipient_domains)
    if domains and not split_recipients([email], domains)[0]:
        return None, N_("E-posta adresi izinli alan adlarından birinde olmalı.")
    return email, None


def last_logins(db: DbSession, user_ids) -> dict:
    """Kullanici -> son basarili giris zamani (denetim kaydindaki login_success)."""
    ids = list(user_ids)
    if not ids:
        return {}
    return dict(db.execute(select(AuditLog.actor_user_id, func.max(AuditLog.created_at)).where(
        AuditLog.action == "login_success", AuditLog.actor_user_id.in_(ids)).group_by(AuditLog.actor_user_id)).all())


def active_token_counts(db: DbSession, now: dt.datetime) -> dict:
    """Kullanici -> iptal edilmemis ve suresi dolmamis API token sayisi."""
    return dict(db.execute(select(ApiToken.user_id, func.count()).where(
        ApiToken.revoked_at.is_(None), (ApiToken.expires_at.is_(None)) | (ApiToken.expires_at > now),
    ).group_by(ApiToken.user_id)).all())


def _users_page(request: Request, db: DbSession, user: User, error=None, status_code: int = 200, *, entered=None):
    from app.routes_notifications import delivery_status  # dongusel import olmasin

    admin = user.role == "admin"
    query = select(User).order_by(User.username)
    if not admin:
        # Uye dizini (2026-12-25): goruntuleyici devre disi hesaplari gormez.
        query = query.where(User.is_active.is_(True))
    users = db.execute(query).scalars().all()
    now = dt.datetime.now(dt.timezone.utc)
    authors = unmapped_authors(db) if admin else []
    pages = max(1, (len(authors) + 39) // 40)
    try:
        page = max(1, min(pages, int(request.query_params.get("authors", 1))))
    except ValueError:
        page = 1
    return render_page(request, "users.html", {
        "users": users, "error": error, "now": now,
        "owned": owner_counts(db) if admin else {}, "entered": entered or {},
        "logins": last_logins(db, (u.id for u in users)) if admin else {},
        "tokens": active_token_counts(db, now) if admin else {},
        "delivery": delivery_status(db, users) if admin else {},
        "create_open": entered is not None, "admin": admin,
        "unmapped": authors[(page - 1) * 40:page * 40], "unmapped_total": len(authors),
        "author_page": page, "author_pages": pages,
        "flash_ok": _("GitHub kullanıcı eşleştirmeleri kaydedildi.") if admin and request.query_params.get("mapped") else None,
    }, user=user, status_code=status_code)


@router.get("/users")
def list_users(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return _users_page(request, db, user)


@router.post("/users")
def create_user(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    role: str = Form("viewer"),
    email: str = Form(""),
    github_login: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    if role not in ("admin", "viewer"):
        raise HTTPException(status_code=400, detail="gecersiz rol")
    username = username.strip()
    entered = {"username": username, "role": role, "email": email, "github_login": github_login}

    def invalid(message, status_code=400):
        return _users_page(request, db, user, message, status_code, entered=entered)

    clean_email, email_error = _clean_email(email)
    if email_error:
        return invalid(email_error)
    if not 1 <= len(username) <= 100:
        return invalid(_("Kullanıcı adı zorunlu (en çok 100 karakter)."))
    if db.scalar(select(User.id).where(User.username == username)) is not None:
        return invalid(N_("Bu kullanıcı adı zaten kullanılıyor."))
    ok, reason = auth.check_password_policy(password)
    if not ok:
        return invalid(reason)

    new_user = User(username=username, password_hash=auth.hash_password(password), role=role, email=clean_email)
    login_error = set_github_login(db, new_user, github_login)
    if login_error:
        return invalid(login_error)
    try:
        with db.begin_nested():
            db.add(new_user)
            db.flush()
    except IntegrityError as exc:
        if exc.orig.sqlstate != "23505":
            raise
        return invalid(N_("Kullanıcı adı veya GitHub hesabı zaten kullanılıyor."), 409)

    record_audit(db, user, "user_created", "user", str(new_user.id),
                 {"username": username, "role": role, "email": bool(clean_email), "github_login": new_user.github_login})
    if new_user.github_login:
        for change in run_auto_assignment(db, user.id):
            record_audit(db, user, "owner_assigned", "repo", str(change["repo_id"]), change)
    target = f"/users/{new_user.id}/resources" if role == "viewer" else "/users"
    return RedirectResponse(target, status_code=303)


def _back(user_id: int, return_to: str) -> RedirectResponse:
    """Profil sayfasindan yapilan islem profile doner; baska her deger kullanici listesine."""
    return RedirectResponse(f"/users/{user_id}/profile" if return_to == "profile" else "/users", status_code=303)


@router.post("/users/{user_id}/toggle-active")
def toggle_active(
    user_id: int,
    return_to: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    if target.id == user.id:
        raise HTTPException(status_code=400, detail="kendi hesabinizi devre disi birakamazsiniz")
    target.is_active = not target.is_active
    if not target.is_active:
        db.execute(delete(UserSession).where(UserSession.user_id == target.id))
    record_audit(db, user, "user_active_toggled", "user", str(target.id), {"is_active": target.is_active})
    return _back(target.id, return_to)


@router.post("/users/{user_id}/reset-password")
def reset_password(
    request: Request,
    user_id: int,
    new_password: str = Form(""),
    return_to: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    ok, reason = auth.check_password_policy(new_password)
    if not ok:
        return _users_page(request, db, user, reason, 400)

    target.password_hash = auth.hash_password(new_password)
    target.failed_login_attempts = 0
    target.locked_until = None
    db.execute(delete(UserSession).where(UserSession.user_id == target.id))
    record_audit(db, user, "user_password_reset", "user", str(target.id))
    return _back(target.id, return_to)


@router.post("/users/{user_id}/delete")
def delete_user(
    request: Request,
    user_id: int,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Kalici silme (2026-12-06 kullanici istegi). Oturumlari ve API token'lari da silinir (users'a FK yok,
    yetim kayit kalmasin); denetim kaydi append-only kalir -- actor_username sayesinde gecmis okunur.
    Kendi hesabini ve SON aktif yoneticiyi silmek engellenir (panel yonetimsiz kalmasin)."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    if target.id == user.id:
        return _users_page(request, db, user, _("Kendi hesabınızı silemezsiniz."), 400)
    if target.role == "admin" and target.is_active:
        other_admins = db.execute(
            select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True), User.id != target.id)
        ).scalar_one()
        if other_admins == 0:
            return _users_page(request, db, user, _("Son aktif yönetici silinemez."), 400)
    username, role = target.username, target.role
    revoked_tokens = db.execute(delete(ApiToken).where(ApiToken.user_id == target.id)).rowcount
    db.execute(delete(UserSession).where(UserSession.user_id == target.id))
    db.delete(target)
    record_audit(db, user, "user_deleted", "user", str(user_id),
                 {"username": username, "role": role, "api_tokens_deleted": revoked_tokens})
    return RedirectResponse("/users", status_code=303)


@router.post("/users/{user_id}/tokens/{token_id}/revoke")
def revoke_user_token(
    user_id: int,
    token_id: int,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Yonetici baska bir kullanicinin tek API token'ini iptal eder (2026-12-25): sizan token icin hesabi silmeden."""
    token = db.get(ApiToken, token_id)
    if token is None or token.user_id != user_id:
        raise HTTPException(status_code=404, detail="token bulunamadi")
    if token.revoked_at is None:
        token.revoked_at = dt.datetime.now(dt.timezone.utc)
        record_audit(db, user, "api_token_revoked", "api_token", str(token.id), {"user_id": user_id, "by_admin": True})
    return RedirectResponse(f"/users/{user_id}/profile#tokens", status_code=303)


# --- kaynak sahipligi (2026-12-10) ---------------------------------------------------------------------------


def _resources_page(request: Request, db: DbSession, user: User, target: User, *, error: Optional[str] = None,
                    flash_ok: Optional[str] = None, status_code: int = 200):
    keys = owned_keys(db, target.id)
    choices = resource_choices(db)
    # Silinmis / artik gorulmeyen kaynaga ait atama da listede kalsin (kaldirilabilsin).
    for kind in (KIND_REPO, KIND_HOST, KIND_IMAGE):
        known = {c["key"] for c in choices[kind]}
        choices[kind] += [{"key": k, "label": k, "missing": True} for k in sorted(keys[kind] - known)]
    auto_repos = {key for (key,) in db.execute(select(ResourceOwner.resource_key).where(
        ResourceOwner.user_id == target.id, ResourceOwner.resource_type == KIND_REPO, ResourceOwner.source == "auto"))}
    return render_page(
        request, "user_resources.html",
        {"target": target, "choices": choices, "owned": keys, "auto_repos": auto_repos, "error": error, "flash_ok": flash_ok,
         "mail_domains": parse_domains(_settings.smtp_allowed_recipient_domains)},
        user=user, status_code=status_code)


def _target_or_404(db: DbSession, user_id: int) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    return target


@router.get("/users/{user_id}/resources")
def user_resources(request: Request, user_id: int, saved: int = 0, db: DbSession = Depends(get_db),
                   user: User = Depends(require_admin)):
    target = _target_or_404(db, user_id)
    return _resources_page(request, db, user, target, flash_ok=_("İletişim bilgileri kaydedildi.") if saved == 2 else _("Kaynaklar kaydedildi.") if saved else None)


@router.post("/users/{user_id}/resources")
def update_user_resources(
    request: Request,
    user_id: int,
    email: str = Form(""),
    github_login: Optional[str] = Form(None),
    repo: List[str] = Form([]),
    host: List[str] = Form([]),
    image: List[str] = Form([]),
    section: str = Form("all"),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Allow separate saves while retaining the original combined form contract."""
    target = _target_or_404(db, user_id)
    if section not in {"all", "profile", "assignments"}:
        raise HTTPException(status_code=400, detail="invalid section")
    if section == "assignments":
        github_login = None
    clean_email, email_error = (target.email, None) if section == "assignments" else _clean_email(email)
    if email_error:
        return _resources_page(request, db, user, target, error=email_error, status_code=400)
    changes = {}
    if section != "profile":
        valid = {kind: {c["key"] for c in rows} for kind, rows in resource_choices(db).items()}
        current = owned_keys(db, target.id)
        for kind, submitted in ((KIND_REPO, repo), (KIND_HOST, host), (KIND_IMAGE, image)):
            # Yalniz bilinen kaynaklar eklenebilir; mevcut (artik gorulmeyen) atama korunabilir.
            wanted = [k for k in submitted if k in valid[kind] or k in current[kind]]
            changes[kind] = set_owned(db, target.id, kind, wanted, created_by=user.id)
    email_changed = (target.email or None) != clean_email
    target.email = clean_email
    login_changed = False
    if github_login is not None:  # alan formda yoksa (eski istemci) eslesme korunur
        before = target.github_login
        login_error = set_github_login(db, target, github_login)
        if login_error:
            db.rollback()
            return _resources_page(request, db, user, target, error=_(login_error), status_code=400)
        login_changed = target.github_login != before
    record_audit(db, user, "user_resources_updated", "user", str(target.id), {
        "username": target.username, "email_changed": email_changed, "github_login_changed": login_changed,
        **{f"{kind}_{op}": changes[kind][op] for kind in changes for op in ("added", "removed") if changes[kind][op]},
    })
    if login_changed:
        for change in run_auto_assignment(db, user.id):
            record_audit(db, user, "owner_assigned", "repo", str(change["repo_id"]), change)
    result = "2#identity" if section == "profile" else "1#assignments" if section == "assignments" else "1"
    return RedirectResponse(f"/users/{target.id}/resources?saved={result}", status_code=303)


@router.get("/users/resource-owners")
def resource_owners_page(request: Request, resource: str = "", saved: bool = False,
                         db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    kind, _separator, key = resource.partition(":")
    picker = request.headers.get("X-Owner-Picker") == "1"
    choices = {kind: resource_options(db, kind)} if picker else resource_choices(db)
    selected = next((row for row in choices.get(kind, []) if row["key"] == key), None)
    assigned = {}
    people = []
    commits = {}
    if selected:
        assigned = dict(db.execute(select(ResourceOwner.user_id, ResourceOwner.source).where(
            ResourceOwner.resource_type == kind, ResourceOwner.resource_key == key,
        )).all())
        people = db.execute(select(User).where(User.is_active.is_(True) | User.id.in_(assigned)).order_by(
            User.username, User.id,
        )).scalars().all()
        if kind == KIND_REPO:
            by_login = dict(db.execute(select(func.lower(RepoContributor.login), RepoContributor.contributions)
                                       .where(RepoContributor.repo_id == int(key))).all())
            commits = {person.id: by_login.get((person.github_login or "").lower(), 0) for person in people}
            people.sort(key=lambda p: (-commits[p.id], p.username.casefold(), p.id))
    if picker and not selected:
        raise HTTPException(status_code=404, detail="resource_not_found")
    return render_page(request, "_owner_form.html" if picker else "resource_owners.html", {
        "is_repo": kind == KIND_REPO, "commits": commits,
        "choices": choices, "selected": selected, "resource": resource, "assigned": assigned, "people": people,
        "flash_ok": _("Sorumlular kaydedildi.") if saved else None,
    }, user=user)


@router.post("/users/resource-owners")
def save_resource_owners(resource: str = Form(...), user_id: List[int] = Form([]),
                         return_to: str = Form(""),
                         db: DbSession = Depends(get_db), user: User = Depends(require_admin),
                         _csrf: None = Depends(require_csrf)):
    kind, _separator, key = resource.partition(":")
    if not any(row["key"] == key for row in resource_options(db, kind)):
        raise HTTPException(status_code=404, detail="resource_not_found")
    try:
        changes = set_resource_owners(db, kind, key, user_id, created_by=user.id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail="resource_or_user_changed") from exc
    if any(changes.values()):
        record_audit(db, user, "resource_owners_updated", kind, key, changes)
    if return_to:
        path, _, query = return_to.partition("?")
        if path == "/owners":
            filters = {k: v[0] for k, v in parse_qs(query).items() if k in ("tab", "page")}
            return RedirectResponse("/owners?" + urlencode({**filters, "kind": kind, "notice": "saved"}), status_code=303)
        if kind == KIND_HOST and path == f"/infra/servers/{key}":
            return RedirectResponse(path, status_code=303)
    return RedirectResponse("/users/resource-owners?" + urlencode({"resource": resource, "saved": 1}), status_code=303)
