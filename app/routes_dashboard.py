"""Ozet ekrani: uc kategori (repo, Docker imaji, sunucu) icin ayri genel ozet; ayrintilar
/analytics/{repos,images,servers} sayfalarinda, sistem sagligi /health'te. SALT-OKUNUR.

`app` servisi orchestrator modullerini import ETMEZ (bkz. deploy/Dockerfile.app)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.category_stats import closed_totals, totals
from app.deps import get_db, render_page, require_user
from app.health_queries import build_health
from app.infra_queries import container_counts
from app.scan_history import last_run, list_runs
from core.access import AccessScope, FULL_ACCESS, scope_for_user
from core.config import load_settings
from core.eol import eol_status
from core.finding_dedupe import distinct_only
from core.models import Finding, Host, HostFinding, Image, ImageFinding, RepoImageRef, Repository, SecretFinding, User
from core.settings_store import SLA_DAYS_KEY, get_setting
from core.sla import merged_sla_days

router = APIRouter()
_settings = load_settings()


def _last_run_info(db: DbSession, category: str, scope: AccessScope = FULL_ACCESS) -> Optional[dict]:
    run = last_run(db, category, scope)
    if run is None:
        return None
    return {"id": run.id, "at": run.finished_at or run.started_at, "status": run.status}


def _with_closed(summary: dict, closed: dict, *, open_extra: int = 0) -> dict:
    """Kaynak ozetine ekran sayilarini ekler: `open` (zafiyet + varsa secret), `closed`, `closed_30d`."""
    summary["open"] = summary["findings"]["open"] + open_extra
    summary["closed"], summary["closed_30d"] = closed["closed"], closed["closed_30d"]
    return summary


def repo_summary(db: DbSession, sla_days: dict, scope: AccessScope = FULL_ACCESS) -> dict:
    secrets = db.execute(
        select(func.count()).select_from(SecretFinding).where(
            SecretFinding.lifecycle_status == "OPEN", scope.clause(SecretFinding))).scalar_one()
    sca_closed = closed_totals(db, Finding, scope.clause(Finding))
    # Rotate edilen secret de kapatilmis bulgudur (koddan silinmesi degil, yalniz admin onayiyla kapanir).
    secret_closed = closed_totals(db, SecretFinding, scope.clause(SecretFinding),
                                  status="ROTATED", closed_at=SecretFinding.rotated_at)
    review = (Finding.verification_status == "NEEDS_REVIEW",
              Finding.lifecycle_status.in_(("OPEN", "IN_PROGRESS", "REOPENED")), scope.clause(Finding))
    summary = {
        "active": db.execute(select(func.count()).select_from(Repository).where(
            Repository.is_active.is_(True), scope.clause(Repository))).scalar_one(),
        "secrets": secrets,
        "needs_review": db.execute(
            select(func.count()).select_from(Finding).where(*review, distinct_only(db, Finding, *review))).scalar_one(),
        "findings": totals(db, Finding, sla_days, scope.clause(Finding)), "last_run": _last_run_info(db, "repo", scope),
    }
    return _with_closed(summary, {k: sca_closed[k] + secret_closed[k] for k in sca_closed}, open_extra=secrets)


def image_summary(db: DbSession, sla_days: dict, scope: AccessScope = FULL_ACCESS) -> dict:
    images, scanned, eosl = db.execute(select(
        func.count(), func.count().filter(Image.status == "ready"), func.count().filter(Image.eosl.is_(True))
    ).where(scope.clause(Image))).one()
    unresolved = db.scalar(select(func.count()).where(
        RepoImageRef.is_current.is_(True), scope.clause(RepoImageRef),
        (RepoImageRef.status == "unresolved") | RepoImageRef.digest.is_(None),
    ))
    containers, missing = container_counts(db, scope)
    summary = {
        "images": images, "scanned": scanned, "eosl": eosl, "containers": containers,
        "not_assessed": missing, "unresolved": unresolved,
        "enabled": _settings.image_scan_enabled or _settings.host_image_scan_enabled,
        "findings": totals(db, ImageFinding, sla_days, scope.clause(ImageFinding)),
        "last_run": _last_run_info(db, "image", scope),
    }
    return _with_closed(summary, closed_totals(db, ImageFinding, scope.clause(ImageFinding)))


def host_summary(db: DbSession, sla_days: dict, scope: AccessScope = FULL_ACCESS) -> dict:
    hosts = db.execute(select(Host).where(scope.clause(Host))).scalars().all()
    summary = {
        "hosts": len(hosts),
        "collect_failed": sum(1 for h in hosts if h.enabled and h.last_collect_status == "failed"),
        "never": sum(1 for h in hosts if h.enabled and h.last_success_scan_at is None),
        "eol": sum(1 for h in hosts if h.eosl or (h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "eol")),
        "findings": totals(db, HostFinding, sla_days, scope.clause(HostFinding)),
        "last_run": _last_run_info(db, "host", scope),
    }
    return _with_closed(summary, closed_totals(db, HostFinding, scope.clause(HostFinding)))


def overall_summary(repos: dict, images: dict, hosts: dict) -> dict:
    """Ust KPI satiri + genel cozum cubugu: uc kaynagin toplami (kaynak kartlariyla ayni sayilar).
    Cozum orani = kapatilan / (kapatilan + acik); hic bulgu yoksa None (cubuk bos gosterilir)."""
    sources = (repos, images, hosts)
    open_total = sum(s["open"] for s in sources)
    closed = sum(s["closed"] for s in sources)
    everything = open_total + closed
    return {
        "open": open_total, "vulns": sum(s["findings"]["open"] for s in sources), "secrets": repos["secrets"],
        "actionable": sum(s["findings"]["actionable"] for s in sources), "kev": sum(s["findings"]["kev"] for s in sources),
        "closed": closed, "closed_30d": sum(s["closed_30d"] for s in sources), "total": everything,
        "resolved_pct": round(closed * 100 / everything) if everything else None,
    }


@router.get("/")
def dashboard(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    sla_days = merged_sla_days(get_setting(db, SLA_DAYS_KEY))
    recent_runs, _total, _page = list_runs(db, "", page=1, page_size=5, scope=scope)
    repos, images, hosts = repo_summary(db, sla_days, scope), image_summary(db, sla_days, scope), host_summary(db, sla_days, scope)
    return render_page(
        request, "dashboard.html",
        {"repos": repos, "images": images, "hosts": hosts, "overall": overall_summary(repos, images, hosts),
         "health": build_health(db, _settings, scope=scope), "recent_runs": recent_runs, "no_resources": scope.empty},
        user=user,
    )
