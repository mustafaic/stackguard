"""Kaynaklarim (2026-12-11 kullanici istegi): "birkac repodan / imajdan / sunucudan sorumluyum; bunlara ait
bulgulari tek tek gorebilmeliyim".

Kullanicinin sorumlu oldugu (Kullanicilar > Kaynaklar ekraninda yonetici tarafindan atanan) her repo, sunucu ve
Docker imaji icin acik bulgu ozeti (toplam, kritik, yuksek, KEV, yamasi olan) ve o kaynagin TUM bulgularina giden
linkler (bulgu listesinin kaynak filtresi: /findings?repo=, /infra/host-findings?host=, /infra/findings?image=).

Imajlar: dogrudan atanan imaj adlari + atanan repolarin Dockerfile/compose'undaki ve atanan sunucularda calisan
imajlar (core/access.py: repo/sunucu sorumlusu oradaki imajdan da sorumludur) -- ikincisi "repo/sunucu uzerinden"
diye isaretlenir. Kendisine kaynak atanmamis yonetici TUM kaynaklari gorur (her seyden sorumlu sayilir).
SALT-OKUNUR."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from fastapi import APIRouter, Depends
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.deps import get_db, render_page, require_user
from app.finding_sources import image_names_in_scope
from core.access import FULL_ACCESS, KIND_HOST, KIND_IMAGE, KIND_REPO, AccessScope, image_digests_for, owned_keys
from core.finding_dedupe import grouped_counts
from core.models import Finding, Host, HostFinding, ImageFinding, Repository, SecretFinding, User

router = APIRouter()

OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
_EMPTY = {"open": 0, "critical": 0, "high": 0, "kev": 0, "patch": 0}


def _open_counts(db: DbSession, model: Any, key_col: Any, keys: Optional[Iterable[Any]]) -> Dict[Any, Dict[str, int]]:
    """Kaynak anahtari -> acik bulgu sayilari. `keys` None ise tum kaynaklar."""
    score = model.severity_cvss_score
    where = [model.lifecycle_status.in_(OPEN_STATUSES)]
    if keys is not None:
        keys = list(keys)
        if not keys:
            return {}
        where.append(key_col.in_(keys))
    return grouped_counts(db, model, key_col, {
        "open": None, "critical": score >= 9.0, "high": (score >= 7.0) & (score < 9.0), "kev": model.kev.is_(True),
        "patch": model.fix_status == "PATCH_AVAILABLE"}, *where)


def _int_keys(keys: Iterable[str]) -> List[int]:
    return [int(k) for k in keys if str(k).isdigit()]


def my_resources(db: DbSession, user: User) -> Dict[str, Any]:
    owned = owned_keys(db, user.id)
    assigned = any(owned[kind] for kind in (KIND_REPO, KIND_HOST, KIND_IMAGE))
    everything = user.role == "admin" and not assigned
    # Yonetici her seyi gorur; ama kendisine atama yapilmissa burada YALNIZ atananlar (ve onlardan devralinan
    # imajlar) listelenir -- goruntuleyicinin kapsamiyla ayni kural (core/access.py scope_for_user).
    scope = FULL_ACCESS if everything else AccessScope(
        unrestricted=False,
        image_digests=image_digests_for(db, owned[KIND_IMAGE], _int_keys(owned[KIND_REPO]), _int_keys(owned[KIND_HOST])))

    repo_q = select(Repository.github_repo_id, Repository.full_name).order_by(Repository.full_name)
    host_q = select(Host.id, Host.hostname, Host.environment).order_by(Host.hostname)
    if not everything:
        repo_q = repo_q.where(Repository.github_repo_id.in_(_int_keys(owned[KIND_REPO])))
        host_q = host_q.where(Host.id.in_(_int_keys(owned[KIND_HOST])))
    repos = db.execute(repo_q).all()
    hosts = db.execute(host_q).all()

    repo_ids = None if everything else [rid for rid, _name in repos]
    sca = _open_counts(db, Finding, Finding.repo_id, repo_ids)
    secret_stmt = select(SecretFinding.repo_id, func.count()).where(
        SecretFinding.lifecycle_status == "OPEN").group_by(SecretFinding.repo_id)
    if repo_ids is not None:
        secret_stmt = secret_stmt.where(SecretFinding.repo_id.in_(repo_ids or [-1]))
    secrets = dict(db.execute(secret_stmt).all())
    host_counts = _open_counts(db, HostFinding, HostFinding.host_id, None if everything else [h for h, *_ in hosts])

    # Imajlar: yonetici (atamasiz) -> tumu; digerleri -> kapsamdaki imaj adlari (dogrudan atanan + devralinan).
    names = image_names_in_scope(db, scope)
    all_digests = sorted({d for digests in names.values() for d in digests})
    digest_counts = _open_counts(db, ImageFinding, ImageFinding.image_digest, all_digests)
    images = []
    for name in sorted(names):
        total = dict(_EMPTY)
        for digest in names[name]:
            for field, value in digest_counts.get(digest, _EMPTY).items():
                total[field] += value
        images.append({"name": name, "counts": total, "versions": len(names[name]),
                       "direct": everything or name in owned[KIND_IMAGE]})
    images.sort(key=lambda i: (not i["direct"], -i["counts"]["critical"], -i["counts"]["open"], i["name"]))

    def by_risk(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return sorted(rows, key=lambda r: (-r["counts"]["kev"], -r["counts"]["critical"], -r["counts"]["open"], r["name"]))

    return {
        "everything": everything,
        "assigned": assigned,
        "repos": by_risk([{"id": rid, "name": name, "counts": sca.get(rid, dict(_EMPTY)), "secrets": int(secrets.get(rid, 0))}
                          for rid, name in repos]),
        "hosts": by_risk([{"id": hid, "name": name, "env": env, "counts": host_counts.get(hid, dict(_EMPTY))}
                          for hid, name, env in hosts]),
        "images": images,
    }


@router.get("/my-resources")
def my_resources_page(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return render_page(request, "my_resources.html", my_resources(db, user), user=user)
