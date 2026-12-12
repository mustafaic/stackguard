"""Kategori analiz sayfalari: repo (SCA + secret), Docker imaji, sunucu. SALT-OKUNUR (repo sayfasi yalniz
kullanicinin "son ziyaret" zamanini gunceller).

Grafikler sunucu tarafinda inline SVG olarak render edilir (app/chart_helpers.py YALNIZ sayisal geometri
uretir); kullanici kontrollu metin (repo/paket/imaj/host adi) ham SVG'ye gomulmez, Jinja auto-escape ile ayri
metin dugumlerinde gosterilir (docs/THREAT_MODEL.md madde 1). `app` orchestrator modullerini import ETMEZ."""

from __future__ import annotations

import datetime as dt
from collections import Counter

from fastapi import APIRouter, Depends
from fastapi.responses import RedirectResponse
from sqlalchemy import func, not_, or_, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.i18n import N_
from app.category_stats import (
    OPEN_STATUSES, bars, donut, engine_split, fix_donut, open_series, priority_findings, severity_donut, sla_rows,
    top_values, totals, trend_chart,
)
from app.deps import get_db, get_repo_names, render_page, require_user
from app.infra_queries import (
    container_assessments, container_counts, images_in_use, referenced_by_digest, running_by_digest, running_counts,
)
from core.access import scope_for_user
from core.config import load_settings
from core.eol import eol_status
from core.models import Finding, Host, HostFinding, Image, ImageFinding, SecretFinding, User
from core.settings_store import SLA_DAYS_KEY, get_setting
from core.sla import merged_sla_days

router = APIRouter()
_settings = load_settings()

_TOP = 10
_PRIORITY_LIMIT = 20


def _sla_days(db: DbSession) -> dict:
    return merged_sla_days(get_setting(db, SLA_DAYS_KEY))


@router.get("/analytics")
def analytics_index(user: User = Depends(require_user)):
    return RedirectResponse("/analytics/repos", status_code=303)


@router.get("/analytics/repos")
def repo_analytics(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    where: tuple = (scope.clause(Finding),)
    secret_where: tuple = (scope.clause(SecretFinding),)
    data = totals(db, Finding, _sla_days(db), *where)
    open_secrets = db.execute(
        select(func.count()).select_from(SecretFinding).where(SecretFinding.lifecycle_status == "OPEN", *secret_where)
    ).scalar_one()
    needs_review = db.execute(
        select(func.count()).select_from(Finding).where(
            Finding.verification_status == "NEEDS_REVIEW", Finding.lifecycle_status.in_(OPEN_STATUSES), *where)
    ).scalar_one()
    trend = trend_chart([
        {"label": N_("SCA bulguları"), "css": "trend-sca", "color": "var(--chart-sca)",
         "data": open_series(db, Finding, Finding.resolved_at, *where)},
        {"label": N_("Secret bulguları"), "css": "trend-secret", "color": "var(--chart-secret)",
         "data": open_series(db, SecretFinding, SecretFinding.rotated_at, *secret_where)},
    ])

    risk = db.execute(
        select(Finding.repo_id, func.count())
        .where(Finding.lifecycle_status.in_(OPEN_STATUSES), or_(Finding.kev.is_(True), Finding.severity_cvss_score >= 7), *where)
        .group_by(Finding.repo_id).order_by(func.count().desc()).limit(_TOP)
    ).all()
    names = get_repo_names(db, [r[0] for r in risk])
    top_repos = bars([{"label": names.get(repo_id, str(repo_id)), "count": count} for repo_id, count in risk])
    rules = db.execute(
        select(SecretFinding.rule_id, func.count()).where(SecretFinding.lifecycle_status == "OPEN", *secret_where)
        .group_by(SecretFinding.rule_id).order_by(func.count().desc()).limit(8)
    ).all()

    # Aksiyon alinabilir bulgular (eski "Bugun" listesi) + son ziyaretten beri yeni rozeti.
    previous_visit = user.last_dashboard_visit_at  # GUNCELLEMEDEN ONCE yakala
    priority = priority_findings(db, Finding, _PRIORITY_LIMIT, *where)
    new_ids = {f.id for f in priority if previous_visit is not None and f.first_seen_at > previous_visit}
    user.last_dashboard_visit_at = dt.datetime.now(dt.timezone.utc)

    return render_page(
        request, "analytics_repos.html",
        {"data": data, "open_secrets": open_secrets, "needs_review": needs_review,
         "severity_donut": severity_donut(data), "fix_donut": fix_donut(data), "sla_rows": sla_rows(data), "trend": trend,
         "top_repos": top_repos, "ecosystems": top_values(db, Finding, Finding.ecosystem, 8, *where),
         "secret_rules": bars([{"label": rule, "count": count} for rule, count in rules]),
         "priority": priority, "priority_repo_names": get_repo_names(db, [f.repo_id for f in priority]),
         "new_ids": new_ids},
        user=user,
    )


def _image_labels(db: DbSession, digests: list) -> dict:
    """digest -> okunur ad (registry deposu ya da repo referansi) + kisa digest. Yalniz imaj adi doner (sunucu /
    repo adi degil); kapsamli digest'ler icin cagrilir."""
    if not digests:
        return {}
    running = running_by_digest(db, digests)
    refs = referenced_by_digest(db, digests)
    out = {}
    for digest in digests:
        instances = running.get(digest, [])
        name = next((i.registry_repo or i.image_ref for i, _ in instances if i.registry_repo or i.image_ref), None)
        if name is None:
            name = next((r.image_name for r in refs.get(digest, []) if r.image_name), "imaj")
        out[digest] = f"{name} ({digest[7:19]})"
    return out


@router.get("/analytics/images")
def image_analytics(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    in_scope = scope.clause(ImageFinding)
    data = totals(db, ImageFinding, _sla_days(db), in_scope)
    images = db.execute(select(Image.os_family, Image.os_name, Image.eosl, Image.status)
                        .where(images_in_use(scope))).all()
    containers, missing = container_counts(db, scope)
    not_assessed = container_assessments(
        db, _settings.host_image_scan_enabled, scope=scope, only_unassessed=True
    ) if missing else []
    trend = trend_chart([{"label": N_("İmaj bulguları"), "css": "trend-sca", "color": "var(--chart-sca)",
                          "data": open_series(db, ImageFinding, ImageFinding.resolved_at, in_scope)}])
    risky = db.execute(
        select(
            ImageFinding.image_digest,
            func.count().filter(or_(ImageFinding.kev.is_(True), ImageFinding.severity_cvss_score >= 7)),
            func.count(), func.count().filter(ImageFinding.fix_status == "PATCH_AVAILABLE"),
            func.count().filter(ImageFinding.kev.is_(True)),
        ).where(ImageFinding.lifecycle_status.in_(OPEN_STATUSES), in_scope).group_by(ImageFinding.image_digest)
        .order_by(func.count().filter(or_(ImageFinding.kev.is_(True), ImageFinding.severity_cvss_score >= 7)).desc(),
                  func.count().desc()).limit(_TOP)
    ).all()
    running = running_counts(db, [r[0] for r in risky], scope)
    labels = _image_labels(db, [r[0] for r in risky])
    image_rows = [
        {"digest": digest, "label": labels.get(digest, digest[:19]), "high": high, "open": total, "patch": patch, "kev": kev,
         **running.get(digest, {"containers": 0, "hosts": 0})}
        for digest, high, total, patch, kev in risky
    ]
    os_counts = Counter(f"{i.os_family or '?'} {i.os_name or ''}".strip() + (" (EOL)" if i.eosl else "") for i in images)
    reasons = Counter(c["reason"] for c in not_assessed)
    return render_page(
        request, "analytics_images.html",
        {"data": data, "image_count": len(images), "ready": sum(1 for i in images if i.status == "ready"),
         "eosl": sum(1 for i in images if i.eosl), "containers": containers, "not_assessed": len(not_assessed),
         "severity_donut": severity_donut(data), "fix_donut": fix_donut(data), "sla_rows": sla_rows(data), "trend": trend,
         "image_rows": image_rows,
         "packages": top_values(db, ImageFinding, ImageFinding.package_name, _TOP, in_scope),
         "os_dist": bars([{"label": k, "count": v} for k, v in os_counts.most_common(_TOP)]),
         "reasons": bars([{"label": k, "count": v} for k, v in reasons.most_common()]),
         "engines": engine_split(db, ImageFinding, in_scope),
         "priority": priority_findings(db, ImageFinding, _PRIORITY_LIMIT, in_scope)},
        user=user,
    )


@router.get("/analytics/servers")
def server_analytics(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    in_scope = scope.clause(HostFinding)
    data = totals(db, HostFinding, _sla_days(db), in_scope)
    hosts = db.execute(select(Host).where(scope.clause(Host)).order_by(Host.hostname)).scalars().all()
    per_host = {
        row[0]: row[1:] for row in db.execute(
            select(
                HostFinding.host_id, func.count(),
                func.count().filter(HostFinding.severity_cvss_score >= 9.0),
                func.count().filter(HostFinding.severity_cvss_score >= 7.0, HostFinding.severity_cvss_score < 9.0),
                func.count().filter(HostFinding.kev.is_(True)),
                func.count().filter(HostFinding.fix_status == "PATCH_AVAILABLE"),
            ).where(HostFinding.lifecycle_status.in_(OPEN_STATUSES), in_scope).group_by(HostFinding.host_id)
        ).all()
    }
    host_rows = []
    for h in hosts:
        total, critical, high, kev, patch = per_host.get(h.id, (0, 0, 0, 0, 0))
        eol = bool(h.eosl or (h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "eol"))
        host_rows.append({"host": h, "open": total, "critical": critical, "high": high, "kev": kev, "patch": patch, "eol": eol})
    host_rows.sort(key=lambda r: (-r["kev"], -r["critical"], -r["high"], -r["open"], r["host"].hostname))
    top_hosts = bars([
        {"label": r["host"].hostname, "count": r["critical"] + r["high"], "href": f"/infra/servers/{r['host'].id}"}
        for r in sorted(host_rows, key=lambda r: -(r["critical"] + r["high"]))[:_TOP] if r["critical"] + r["high"]
    ])
    kernel_clause = or_(HostFinding.source_package == "linux", HostFinding.source_package.like("linux-%"))
    kernel = db.execute(
        select(func.count().filter(kernel_clause), func.count().filter(not_(func.coalesce(kernel_clause, False))))
        .select_from(HostFinding).where(HostFinding.lifecycle_status.in_(OPEN_STATUSES), in_scope)
    ).one()
    os_counts = Counter(
        (f"{h.os_id} {h.os_version_id or ''}".strip() if h.os_id else N_("bilinmiyor")) for h in hosts)
    trend = trend_chart([{"label": N_("Sunucu bulguları"), "css": "trend-sca", "color": "var(--chart-sca)",
                          "data": open_series(db, HostFinding, HostFinding.resolved_at, in_scope)}])
    priority = priority_findings(db, HostFinding, _PRIORITY_LIMIT, in_scope)
    return render_page(
        request, "analytics_servers.html",
        {"data": data, "host_count": len(hosts),
         "collect_failed": sum(1 for h in hosts if h.enabled and h.last_collect_status == "failed"),
         "never": sum(1 for h in hosts if h.enabled and h.last_success_scan_at is None),
         "eol": sum(1 for r in host_rows if r["eol"]),
         "severity_donut": severity_donut(data), "fix_donut": fix_donut(data), "sla_rows": sla_rows(data), "trend": trend,
         "kernel_donut": donut({"kernel": kernel[0], "other": kernel[1]},
                               {"kernel": "var(--chart-secret)", "other": "var(--chart-sca)"},
                               {"kernel": N_("Çekirdek (linux*) paketleri"), "other": N_("Diğer paketler")}),
         "top_hosts": top_hosts, "host_rows": host_rows,
         "packages": top_values(db, HostFinding, HostFinding.source_package, _TOP, in_scope),
         "os_dist": bars([{"label": k, "count": v} for k, v in os_counts.most_common(_TOP)]),
         "engines": engine_split(db, HostFinding, in_scope),
         "priority": priority, "host_names": {h.id: h.hostname for h in hosts}},
        user=user,
    )
