"""A2 Blast radius (master_prompt.md 6): bir CVE/GHSA/OSV kimligi veya paket
adi girilince etkilenen TUM repolari listeler. Salt-okunur agregasyon
sorgusu -- yeni tablo gerektirmez.

NOT (2026-11-11, kullanici karari): Bu modul onceden "A1 Aksiyon gruplari"
(`/action-groups`, fix-once-close-many + komut ipucu) sayfasini da
barindiriyordu; o sayfa TAMAMEN KALDIRILDI (dosya adi da bu yuzden
routes_actions.py -> routes_blast_radius.py olarak degisti). Komut ipucu
uretimi (core/lockfile_parser.build_install_hint ve ekosistem ad/surum
grameri dogrulamasi) da birlikte kaldirildi -- bkz. docs/THREAT_MODEL.md
madde 1: artik panel HICBIR yerde kopyala-yapistir komut ipucu uretmiyor,
dolayisiyla o saldiri yuzeyi tamamen ortadan kalkti."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import String, cast, func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.deps import get_db, render_page, require_user
from app.infra_queries import referenced_by_digest, running_by_digest
from app.pagination import Page
from core.image_usage import repo_digest_expr
from app.inventory_search import search_inventory
from core.access import scope_for_user
from core.models import Finding, Host, HostFinding, ImageFinding, ImageInstance, RepoImageRef, Repository, User

router = APIRouter()


@router.get("/blast-radius")
def blast_radius(
    request: Request, q: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)
):
    scope = scope_for_user(db, user)
    q = q.strip()
    results, host_results, image_results = [], [], []
    image_repo_names = {}
    counts = {}
    if q:
        term = f"%{q}%"

        def matches(model, resource, key, query):
            match = (model.canonical_vulnerability_id.ilike(term) | model.package_name.ilike(term)
                     | cast(model.aliases, String).ilike(term))
            if model is HostFinding:
                match |= cast(model.binary_packages, String).ilike(term)
            conditions = (scope.clause(model), match)
            total, affected = db.execute(
                select(func.count(), func.count(func.distinct(resource))).where(*conditions)
            ).one()
            page = Page.from_params(request.query_params, key + "_page", total)
            counts[key + "_page"] = page
            counts[key + "_count"] = affected
            rows = db.execute(page.apply(query.where(*conditions).order_by(model.lifecycle_status, resource, model.id)))
            return rows, select(resource).where(*conditions)

        repos, _ = matches(Finding, Finding.repo_id, "repo", select(Finding, Repository.full_name)
                           .outerjoin(Repository, Repository.github_repo_id == Finding.repo_id))
        results = [{"finding": f, "repo_name": name or f.repo_id} for f, name in repos]
        servers, _ = matches(HostFinding, HostFinding.host_id, "host", select(HostFinding, Host)
                             .outerjoin(Host, Host.id == HostFinding.host_id))
        host_results = [{"finding": f, "host": h} for f, h in servers]
        images, matched_digests = matches(ImageFinding, ImageFinding.image_digest, "image", select(ImageFinding))
        img_rows = images.scalars().all()
        # Totals cover every matched digest. Only fetch the associations displayed on this page.
        counts["image_affected_repo_count"] = db.scalar(
            select(func.count(func.distinct(RepoImageRef.repo_id))).where(
                RepoImageRef.is_current.is_(True), scope.clause(RepoImageRef), repo_digest_expr().in_(matched_digests)))
        counts["image_affected_host_count"] = db.scalar(
            select(func.count(func.distinct(Host.id))).select_from(ImageInstance)
            .join(Host, Host.id == ImageInstance.host_id).where(
                ImageInstance.running.is_(True), scope.clause(Host), ImageInstance.platform_digest.in_(matched_digests)))
        digests = list({f.image_digest for f in img_rows})
        refs = referenced_by_digest(db, digests, scope)
        running = running_by_digest(db, digests, scope)
        for f in img_rows:
            hosts = sorted({(h.id, h.hostname) for _, h in running.get(f.image_digest, [])}, key=lambda x: x[1])
            image_results.append({"finding": f, "refs": refs.get(f.image_digest, []), "hosts": hosts})
        repo_ids = {r.repo_id for group in refs.values() for r in group}
        if repo_ids:
            image_repo_names = dict(db.execute(select(Repository.github_repo_id, Repository.full_name)
                                               .where(Repository.github_repo_id.in_(repo_ids))).all())
    inventory = search_inventory(db, q, scope)
    inventory_names = {}
    if inventory and inventory["images"]:
        digests = list({r["digest"] for r in inventory["images"]})
        running_inventory = running_by_digest(db, digests, scope)
        inventory_names = {d: sorted({h.hostname for _, h in running_inventory.get(d, [])}) for d in digests}
    return render_page(
        request, "blast_radius.html",
        {**counts, "inventory": inventory, "inventory_image_hosts": inventory_names, "q": q,
         "results": results, "host_results": host_results, "image_results": image_results,
         "image_repo_names": image_repo_names},
        user=user,
    )
