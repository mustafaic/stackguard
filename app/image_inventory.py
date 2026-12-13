"""Shared filters for the image inventory and scan scope."""

from sqlalchemy import case, func, select
from sqlalchemy.orm import defer

from app.pagination import Page
from core.access import image_name_index
from core.models import Host, Image, ImageInstance


def inventory_names(db, scope):
    index = image_name_index(db)
    if scope.unrestricted:
        return index
    return {name: visible for name, digests in index.items() if (visible := digests & scope.image_digests)}


def image_inventory(db, scope, params):
    query = params.get("image_q", "").strip()
    state = params.get("image_state", "")
    running = params.get("running", "")
    visible = scope.clause(Image)
    total, excluded = db.execute(select(func.count(), func.count().filter(Image.scan_excluded)).where(visible)).one()
    names = inventory_names(db, scope) if total else {}
    filters = [visible]
    if query:
        matches = {d for name, digests in names.items() if query.casefold() in name.casefold() for d in digests}
        filters.append(Image.digest.icontains(query, autoescape=True) | Image.digest.in_(matches))
    if state in {"excluded", "pending", "success", "failed", "partial", "not_assessed"}:
        status = case((Image.scan_excluded, "excluded"),
                      (Image.status.in_(("not_assessed", "failed")), Image.status),
                      else_=func.coalesce(Image.last_match_status, "pending"))
        filters.append(status == state)
    if running in ("yes", "no"):
        active = (select(ImageInstance.id).join(Host, Host.id == ImageInstance.host_id)
                  .where(ImageInstance.running.is_(True), scope.clause(Host),
                         ImageInstance.platform_digest == Image.digest).exists())
        filters.append(active if running == "yes" else ~active)
    count = total if len(filters) == 1 else db.scalar(select(func.count()).where(*filters))
    page = Page.from_params(params, "image_page", count)
    images = db.scalars(page.apply(select(Image).options(defer(Image.sbom_gz)).where(*filters)
                                   .order_by(Image.created_at.desc(), Image.digest))).all()
    shown = {i.digest for i in images}
    labels, versions = {}, {}
    for name, digests in sorted(names.items()):
        for digest in digests & shown:
            labels.setdefault(digest, []).append(name)
            versions[name] = len(digests)
    return {"images": images, "images_total": total, "images_excluded": excluded,
            "names_by_digest": labels, "name_versions": versions, "image_page": page,
            "image_q": query, "image_state": state, "running_filter": running}
