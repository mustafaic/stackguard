"""Member directory profiles. GitHub mappings grant access and stay admin-managed."""
from __future__ import annotations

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
from app.routes_users import _clean_email, _target_or_404
from core import auth
from core.access import KIND_HOST, KIND_IMAGE, KIND_REPO, owned_keys, scope_for_user
from core.models import Host, RepoContributor, Repository, Session as UserSession, User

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


def _profile(request, db, user, target, *, error=None, saved=False, entered=None):
    self_view = user.id == target.id
    can_follow = self_view or user.role == "admin"
    keys = owned_keys(db, target.id)
    repos = []
    if target.github_login:
        # Other members' public summaries contain names and counts only.
        query = (
            select(Repository.github_repo_id, Repository.full_name, RepoContributor.contributions)
            .join(RepoContributor, RepoContributor.repo_id == Repository.github_repo_id)
            .where(func.lower(RepoContributor.login) == target.github_login.lower())
        )
        if self_view:
            query = query.where(scope_for_user(db, user).clause(Repository))
        repos = db.execute(query.order_by(RepoContributor.contributions.desc(), Repository.full_name).limit(10)).all()
    return render_page(request, "profile.html", {
        "target": target, "self_view": self_view, "can_follow": can_follow, "resources": _resource_links(db, keys),
        "repos": repos, "entered": entered or target, "flash_error": error,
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
