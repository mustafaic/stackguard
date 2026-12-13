"""One atomic, admin-only operation on a selection from one asset list."""
import datetime as dt
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, defer
from starlette.requests import Request

from app.asset_deletion import remove_host, remove_image, remove_repo
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, require_admin
from app.i18n import gettext as _
from core.access import KIND_HOST, KIND_IMAGE, KIND_REPO, image_name_index, set_resource_owners
from core.models import CollectionJob, Host, Image, Repository, User

router = APIRouter()
_PATHS = {KIND_REPO: "/repositories", KIND_HOST: "/infra/servers", KIND_IMAGE: "/infra/images"}
_FILTERS = ("q", "page", "size", "collection", "host_page", "image_page", "image_q", "image_state", "running")


def cancel_pending_jobs(db: Session, host_id: int, reason: str) -> None:
    for job in db.execute(select(CollectionJob).where(CollectionJob.host_id == host_id, CollectionJob.status == "pending")).scalars():
        job.status, job.error, job.finished_at = "cancelled", reason, dt.datetime.now(dt.timezone.utc)


def _filters(params):
    return {k: params[k] for k in _FILTERS if k in params}


def bulk_context(db, user, params):
    if user.role != "admin":
        return {}
    context = {
        "bulk_users": db.execute(select(User.id, User.username).where(User.is_active.is_(True))
                                 .order_by(User.username)).all(),
        "bulk_query": urlencode(_filters(params)),
    }
    count = params.get("bulk_count", "")
    issue = params.get("bulk_error")
    if issue:
        context["flash_error"] = {
            "busy": _("Tarama sürüyor. Seçilen varlıkların hiçbiri silinmedi."),
            "image": _("İmaj adı bulunamadı veya değişti. Seçimi kontrol edin."),
            "inactive": _("Pasif repolar taramaya dahil edilemez. Seçimi kontrol edin."),
            "reason": _("Hariç tutma gerekçesi girin."),
        }.get(issue, _("İşlem uygulanmadı. Seçimi kontrol edip tekrar deneyin."))
    elif count.isascii() and count.isdigit() and len(count) <= 3:
        context["flash_ok"] = _("%(n)s varlık için işlem tamamlandı.") % {"n": count}
    return context


def _set_scan(db, user, kind, asset, key, include, reason):
    detail = {} if include else {"reason": reason}
    if kind == KIND_HOST:
        asset.enabled = include
        if not include:
            cancel_pending_jobs(db, asset.id, "host_disabled")
        detail.update(hostname=asset.hostname, enabled=include)
        record_audit(db, user, "host_enabled_changed", "host", key, detail)
    else:
        asset.scan_excluded = not include
        asset.scan_exclude_reason = None if include else reason
        target = "repository" if kind == KIND_REPO else "image"
        record_audit(db, user, kind + ("_scan_included" if include else "_scan_excluded"), target, key, detail)


@router.post("/assets/{kind}/bulk")
def bulk_action(
    kind: str, request: Request, action: str = Form(...), keys: list[str] = Form([]),
    owner_id: list[int] = Form([]), image_names: list[str] = Form([]),
    reason: str = Form(""), confirm_delete: str = Form(""),
    db: Session = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    if kind not in _PATHS:
        raise HTTPException(404)

    def redirect(**result):
        query = urlencode({**_filters(request.query_params), **result})
        return RedirectResponse(_PATHS[kind] + "?" + query, status_code=303)

    def reject(issue="invalid"):
        db.rollback()
        return redirect(bulk_error=issue)

    if not 1 <= len(keys) <= 100 or action not in ("assign", "include", "exclude", "delete"):
        return reject()
    if action == "delete" and confirm_delete != "yes":
        return reject()
    if action == "exclude" and not reason.strip():
        return reject("reason")

    model, column, remove, target = {
        KIND_REPO: (Repository, Repository.github_repo_id, remove_repo, "repository"),
        KIND_HOST: (Host, Host.id, remove_host, "host"),
        KIND_IMAGE: (Image, Image.digest, remove_image, "image"),
    }[kind]
    ids = set(keys)
    if kind != KIND_IMAGE:
        if any(not (k.isascii() and k.isdigit() and len(k) <= 19 and 0 < int(k) < 2**63) for k in keys):
            return reject()
        ids = {int(k) for k in keys}
    query = select(model).where(column.in_(ids)).order_by(column).with_for_update()
    if kind == KIND_IMAGE:
        query = query.options(defer(Image.sbom_gz))
    assets = db.scalars(query).all()
    if len(assets) != len(ids):
        return reject()

    if action == "assign":
        owners = set(owner_id)
        if not owners or any(uid <= 0 or uid >= 2**63 for uid in owners):
            return reject()
        active = db.scalars(select(User.id).where(User.id.in_(owners), User.is_active.is_(True))
                            .order_by(User.id).with_for_update(read=True))
        if set(active) != owners:
            return reject()
        resources = {str(key) for key in ids}
        if kind == KIND_IMAGE:
            # Ownership follows the displayed registry name across versions, never an unconfirmed alias.
            index = image_name_index(db)
            if len(image_names) != len(keys) or any(
                not name or digest not in index.get(name, ()) for digest, name in zip(keys, image_names)
            ):
                return reject("image")
            resources = set(image_names)
        for key in sorted(resources):
            changes = set_resource_owners(db, kind, key, owners, created_by=user.id, add_only=True)
            if any(changes.values()):
                record_audit(db, user, "resource_owners_updated", kind, key, changes)
    else:
        if action == "include" and kind == KIND_REPO and any(not r.is_active for r in assets):
            return reject("inactive")
        for asset in assets:
            key = str(getattr(asset, column.key))
            if action == "delete":
                detail = remove(db, asset)
                if detail is None:
                    return reject("busy")
                record_audit(db, user, target + "_deleted", target, key, detail)
            else:
                _set_scan(db, user, kind, asset, key, action == "include", reason.strip())
    return redirect(bulk_count=len(assets))
