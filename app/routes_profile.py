"""Member directory profiles. GitHub mappings grant access and stay admin-managed."""
from __future__ import annotations

import datetime as dt
import hashlib
from io import BytesIO
from threading import BoundedSemaphore
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import RedirectResponse, Response
from PIL import Image, ImageOps
from pillow_heif import register_heif_opener
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import SESSION_COOKIE_NAME, get_db, render_page, require_user
from app.i18n import gettext as _
from app.routes_users import _clean_email, _target_or_404, last_logins
from core import auth
from core.access import KIND_HOST, KIND_IMAGE, KIND_REPO, AccessScope, owned_keys, scope_for_user
from core.models import ApiToken, AuditLog, Host, RepoContributor, Repository, Session as UserSession, User

router = APIRouter()
register_heif_opener(thumbnails=False)
MAX_UPLOAD = 10 * 1024 * 1024
MAX_PIXELS = 50_000_000
PHOTO_FORMATS = ("JPEG", "PNG", "WEBP", "GIF", "BMP", "TIFF", "AVIF", "HEIF")
# Bound peak memory when several people upload large phone photos at once.
_photo_slot = BoundedSemaphore(1)


def _jpeg(image: Image.Image, quality: int) -> bytes:
    image.info.clear()
    result = BytesIO()
    image.save(result, format="JPEG", quality=quality)
    return result.getvalue()


def _photos(upload: UploadFile) -> tuple[bytes, bytes]:
    """Keep only the first frame. Strip metadata, orient and bound the original aspect ratio."""
    if upload.size is not None and upload.size > MAX_UPLOAD:
        raise ValueError
    with _photo_slot:
        data = upload.file.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            raise ValueError
        with Image.open(BytesIO(data), formats=PHOTO_FORMATS) as source:
            if source.width * source.height > MAX_PIXELS:
                raise ValueError
            source.thumbnail((1600, 1600), Image.Resampling.LANCZOS, reducing_gap=2)
            image = ImageOps.exif_transpose(source)
            if image.has_transparency_data:
                rgba = image.convert("RGBA")
                photo = Image.new("RGB", rgba.size, "white")
                photo.paste(rgba, mask=rgba.getchannel("A"))
            else:
                photo = image.convert("RGB")
            thumb = ImageOps.fit(photo, (192, 192), method=Image.Resampling.LANCZOS)
            return _jpeg(thumb, 86), _jpeg(photo, 90)


def _resource_links(db, keys) -> dict:
    """Atanan kaynaklar -> [{name, href}]. Link, kaynagin tum bulgularini acar (bulgu listelerinin kaynak
    filtresi; Kaynaklarim sayfasiyla ayni adresler). Silinmis kaynak ("#id") baglantisiz gosterilir."""
    def ids(kind):
        return {int(k) for k in keys.get(kind, ()) if k.isdigit()}

    repo_ids, host_ids = ids(KIND_REPO), ids(KIND_HOST)
    repos = dict(db.execute(select(Repository.github_repo_id, Repository.full_name)
                            .where(Repository.github_repo_id.in_(repo_ids))).all()) if repo_ids else {}
    hosts = dict(db.execute(select(Host.id, Host.hostname).where(Host.id.in_(host_ids))).all()) if host_ids else {}
    out = {KIND_REPO: [], KIND_HOST: [], KIND_IMAGE: []}
    for key in keys.get(KIND_REPO, ()):
        found = key.isdigit() and int(key) in repos
        out[KIND_REPO].append({"name": repos[int(key)] if found else (f"#{key}" if key.isdigit() else key),
                               "href": f"/findings?repo={int(key)}&view=all" if found else None})
    for key in keys.get(KIND_HOST, ()):
        found = key.isdigit() and int(key) in hosts
        out[KIND_HOST].append({"name": hosts[int(key)] if found else (f"#{key}" if key.isdigit() else key),
                               "href": f"/infra/host-findings?host={int(key)}&view=all" if found else None})
    for name in keys.get(KIND_IMAGE, ()):
        out[KIND_IMAGE].append({"name": name, "href": f"/infra/findings?image={quote(name, safe='')}&view=all"})
    for items in out.values():
        items.sort(key=lambda item: item["name"].lower())
    return out


def _shared_keys(keys: dict, scope: AccessScope) -> dict:
    """Baskasinin kaynaklarindan yalniz bakan kisinin de sorumlu oldugu (ortak) olanlar."""
    return {
        KIND_REPO: {k for k in keys.get(KIND_REPO, ()) if k.isdigit() and int(k) in scope.repo_ids},
        KIND_HOST: {k for k in keys.get(KIND_HOST, ()) if k.isdigit() and int(k) in scope.host_ids},
        KIND_IMAGE: {k for k in keys.get(KIND_IMAGE, ()) if k in scope.image_names},
    }


def _account(db, target) -> dict:
    """Yoneticinin baska bir kullanicinin profilinde gordugu hesap bilgileri (2026-12-25). Parola ve token
    degerleri hicbir zaman donmez; token icin yalniz ad, kapsam ve zamanlar."""
    from app.routes_audit import ACTION_LABELS
    from app.routes_notifications import EMAIL_FORMAT_LABELS, delivery_status

    now = dt.datetime.now(dt.timezone.utc)
    sessions = db.scalar(select(func.count()).select_from(UserSession).where(
        UserSession.user_id == target.id, UserSession.revoked_at.is_(None), UserSession.expires_at > now)) or 0
    last_seen = db.scalar(select(func.max(UserSession.last_seen_at)).where(UserSession.user_id == target.id))
    tokens = db.execute(select(ApiToken).where(ApiToken.user_id == target.id)
                        .order_by(ApiToken.revoked_at.is_not(None), ApiToken.created_at.desc())).scalars().all()
    actions = db.execute(select(AuditLog).where(AuditLog.actor_user_id == target.id)
                         .order_by(AuditLog.id.desc()).limit(10)).scalars().all()
    return {
        "now": now, "last_login": last_logins(db, [target.id]).get(target.id), "last_seen": last_seen,
        "sessions": sessions, "locked": bool(target.locked_until and target.locked_until > now),
        "tokens": tokens, "actions": actions, "action_labels": ACTION_LABELS,
        "delivery": delivery_status(db, [target])[target.id], "format_labels": EMAIL_FORMAT_LABELS,
    }


def _profile(request, db, user, target, *, error=None, saved=False, entered=None):
    self_view = user.id == target.id
    admin = user.role == "admin"
    if not (self_view or admin or target.is_active):
        # Uye dizini (2026-12-25): goruntuleyici devre disi hesabin profilini acamaz.
        raise HTTPException(status_code=404, detail="kullanici bulunamadi")
    can_follow = self_view or admin
    keys = owned_keys(db, target.id)
    viewer_scope = None if can_follow else scope_for_user(db, user)
    if viewer_scope is not None:
        # Goruntuleyici baskasinin profilinde yalniz ORTAK kaynaklari gorur; digerlerinin adi/sayisi gosterilmez.
        keys = _shared_keys(keys, viewer_scope)
    repos = []
    if target.github_login:
        query = (
            select(Repository.github_repo_id, Repository.full_name, RepoContributor.contributions)
            .join(RepoContributor, RepoContributor.repo_id == Repository.github_repo_id)
            .where(func.lower(RepoContributor.login) == target.github_login.lower())
        )
        if not admin:
            # Kendi profili ya da baskasininki: yalniz bakan kisinin erisebildigi repolar.
            query = query.where(scope_for_user(db, user).clause(Repository))
        repos = db.execute(query.order_by(RepoContributor.contributions.desc(), Repository.full_name).limit(10)).all()
    return render_page(request, "profile.html", {
        "target": target, "self_view": self_view, "can_follow": can_follow, "resources": _resource_links(db, keys),
        "shared_only": viewer_scope is not None, "repos": repos, "entered": entered or target, "flash_error": error,
        "account": _account(db, target) if admin and not self_view else None,
        "flash_ok": _("Değişiklikler kaydedildi.") if saved else None,
    }, user=user, status_code=400 if error else 200)


@router.get("/profile")
def my_profile(request: Request, saved: bool = False, db: Session = Depends(get_db), user: User = Depends(require_user)):
    return _profile(request, db, user, user, saved=saved)


@router.get("/users/{user_id}/profile")
def member_profile(request: Request, user_id: int, db: Session = Depends(get_db), user: User = Depends(require_user)):
    return _profile(request, db, user, _target_or_404(db, user_id))


@router.get("/users/{user_id}/avatar")
def avatar(user_id: int, large: bool = False, db: Session = Depends(get_db), user: User = Depends(require_user)):
    # Photos from before revision 0023 only have a thumbnail.
    column = func.coalesce(User.avatar_large, User.avatar) if large else User.avatar
    data = db.scalar(select(column).where(User.id == user_id))
    if not data:
        raise HTTPException(404)
    return Response(data, media_type="image/jpeg", headers={"Cache-Control": "private, max-age=300"})


@router.post("/profile")
def save_profile(request: Request, full_name: str = Form(""), email: str = Form(""),
                 photo: UploadFile | None = File(None), remove_photo: bool = Form(False),
                 db: Session = Depends(get_db), user: User = Depends(require_user), _csrf: None = Depends(require_csrf)):
    full_name = full_name.strip()
    address, error = _clean_email(email)
    if len(full_name) > 120 or any(not c.isprintable() for c in full_name):
        error = _("Ad soyad en fazla 120 karakter olmalıdır.")
    avatar = large = None
    if photo and photo.filename and not remove_photo:
        try:
            avatar, large = _photos(photo)
        except (OSError, ValueError, SyntaxError, EOFError, OverflowError, Image.DecompressionBombError):
            error = _("Fotoğraf okunamadı. Desteklenen bir biçim seçin (en fazla 10 MB ve 50 megapiksel).")
    if error:
        return _profile(request, db, user, user, error=error, entered={"full_name": full_name, "email": email})
    changes = {"email_changed": address != user.email, "name_changed": (full_name or None) != user.full_name,
               "photo_changed": remove_photo or avatar is not None}
    user.full_name, user.email = full_name or None, address
    if changes["photo_changed"]:
        user.avatar, user.avatar_large = avatar, large
        user.avatar_version = hashlib.sha256(large).hexdigest()[:16] if large else None
    record_audit(db, user, "profile_updated", "user", str(user.id), changes)
    return RedirectResponse("/profile?saved=1", status_code=303)


@router.post("/profile/password")
def change_password(request: Request, current_password: str = Form(""), new_password: str = Form(""),
                    confirmation: str = Form(""), db: Session = Depends(get_db),
                    user: User = Depends(require_user), _csrf: None = Depends(require_csrf)):
    error = None
    if not auth.check_lockout(user.locked_until).allowed:
        error = _("Hesap geçici olarak kilitli.")
    elif not auth.verify_password(current_password, user.password_hash):
        user.failed_login_attempts, user.locked_until = auth.compute_lockout_after_failure(user.failed_login_attempts)
        record_audit(db, user, "password_change_failed", "user", str(user.id))
        error = _("Mevcut parola hatalı.")
    elif new_password != confirmation:
        error = _("Yeni parolalar eşleşmiyor.")
    else:
        error = auth.check_password_policy(new_password)[1]
    if error:
        return _profile(request, db, user, user, error=error)
    user.password_hash = auth.hash_password(new_password)
    user.failed_login_attempts, user.locked_until = 0, None
    db.execute(delete(UserSession).where(UserSession.user_id == user.id,
                                         UserSession.id != request.cookies[SESSION_COOKIE_NAME]))
    record_audit(db, user, "password_changed", "user", str(user.id))
    return RedirectResponse("/profile?saved=1", status_code=303)
