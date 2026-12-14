"""V3-2: imaj panelleri ve Coverage icin ortak, SALT-OKUNUR sorgular."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession, defer

from app.deps import get_repo_names
from core.access import AccessScope, FULL_ACCESS
from core.eol import eol_status
from core.host_collector import CURRENT_COLLECTOR_VERSION
from core.image_usage import digests_in_use_query, repo_digest_expr
from core.scan_plan import host_interval, host_plan
from core.rhel_gate import rhel_blocked, rhel_unverified
from core.models import Host, HostFinding, HostScan, Image, ImageFinding, ImageInstance, RepoImageRef, SystemHeartbeat
from core.view_policy import actionable_clause

DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
SCAN_STALE_HOURS = 36  # image dongusu 6 saatte bir; bunun cok ustu = tarama durmus


def _age_hours(ts: dt.datetime, now: dt.datetime) -> float:
    return round((now - ts).total_seconds() / 3600, 1)


def referenced_by_digest(db: DbSession, digests: List[str], scope: AccessScope = FULL_ACCESS) -> Dict[str, List[RepoImageRef]]:
    """digest -> guncel repo referanslari (kaynak: repo / YAKLASIK). Goruntuleyici yalniz kendi repolarini gorur."""
    if not digests:
        return {}
    expr = repo_digest_expr()
    rows = db.execute(
        select(RepoImageRef, expr).where(expr.in_(digests), RepoImageRef.is_current.is_(True), scope.clause(RepoImageRef))
        .order_by(RepoImageRef.repo_id, RepoImageRef.path)
    ).all()
    out: Dict[str, List[RepoImageRef]] = {}
    for ref, digest in rows:
        out.setdefault(digest, []).append(ref)
    return out


def running_by_digest(db: DbSession, digests: List[str], scope: AccessScope = FULL_ACCESS) -> Dict[str, List[Tuple[ImageInstance, Host]]]:
    """digest -> o imaji CALISTIRAN (sunucu, container) listesi (kaynak: sunucuda calisan / KESIN). Goruntuleyici
    yalniz kendi sunucularini gorur."""
    if not digests:
        return {}
    rows = db.execute(
        select(ImageInstance, Host).join(Host, Host.id == ImageInstance.host_id)
        .where(ImageInstance.platform_digest.in_(digests), ImageInstance.running.is_(True), scope.clause(Host))
        .order_by(Host.hostname, ImageInstance.container_name)
    ).all()
    out: Dict[str, List[Tuple[ImageInstance, Host]]] = {}
    for inst, host in rows:
        out.setdefault(inst.platform_digest, []).append((inst, host))
    return out


def running_counts(db: DbSession, digests: List[str], scope: AccessScope = FULL_ACCESS) -> Dict[str, Dict[str, int]]:
    if not digests:
        return {}
    digest = ImageInstance.platform_digest
    rows = db.execute(
        select(digest, func.count(), func.count(func.distinct(Host.id))).join(Host, Host.id == ImageInstance.host_id)
        .where(digest.in_(digests), ImageInstance.running.is_(True), scope.clause(Host)).group_by(digest)
    )
    return {d: {"containers": containers, "hosts": hosts} for d, containers, hosts in rows}


_ORIGIN_REASONS = {
    "local_build": "LOCAL_BUILD", "registry_not_allowed": "REGISTRY_NOT_ALLOWED", "registry_not_found": "REGISTRY_NOT_FOUND",
    "registry_unverified": "REGISTRY_UNVERIFIED", "pending": "PENDING_VERIFICATION", "unknown": "NO_IMAGE_INFO",
}


def assessment_reason(inst: ImageInstance, image: Optional[Image], host_scan_enabled: bool,
                      *, has_sbom: Optional[bool] = None) -> Optional[str]:
    """None = calisan imaj degerlendirildi; aksi halde NOT_ASSESSED neden kodu ('taranamayan != temiz')."""
    if inst.platform_digest is None:
        return _ORIGIN_REASONS.get(inst.origin, "PENDING_VERIFICATION")
    if has_sbom is None:
        has_sbom = image is not None and image.sbom_gz is not None
    if image is not None and has_sbom and image.last_matched_at is not None:
        return None
    if image is not None and image.status == "not_assessed":
        return (image.not_assessed_reason or "NOT_ASSESSED").upper()
    if image is not None and image.status == "failed":
        return "SCAN_FAILED"
    if not host_scan_enabled and not has_sbom:
        return "HOST_IMAGE_SCAN_DISABLED"
    return "PENDING_SCAN"


def _running_containers(scope: AccessScope, *columns: Any):
    query = (
        select(*columns).select_from(ImageInstance).join(Host, Host.id == ImageInstance.host_id)
        .outerjoin(Image, Image.digest == ImageInstance.platform_digest).where(ImageInstance.running.is_(True))
    )
    if not scope.unrestricted:
        query = query.where(scope.clause(Host) | scope.image_clause(ImageInstance.platform_digest))
    return query


def _unassessed():
    # LEFT JOIN: eslesmeyen imajlar da bu gruba girer. SBOM'un kendisini tasimayiz.
    return Image.sbom_gz.is_(None) | Image.last_matched_at.is_(None)


def container_counts(db: DbSession, scope: AccessScope = FULL_ACCESS) -> Tuple[int, int]:
    total, missing = db.execute(_running_containers(scope, func.count(), func.count().filter(_unassessed()))).one()
    return total, missing


def container_assessments(
    db: DbSession, host_scan_enabled: bool, host_id: Optional[int] = None, scope: AccessScope = FULL_ACCESS,
    *, only_unassessed: bool = False, limit: Optional[int] = None, offset: int = 0,
) -> List[Dict[str, Any]]:
    """Calisan her container: {inst, host, image, reason}. Goruntuleyici: kendi sunuculari + kendi imajlari."""
    query = _running_containers(scope, ImageInstance, Host, Image, Image.sbom_gz.is_not(None)).options(
        defer(Image.sbom_gz)
    ).order_by(Host.hostname, ImageInstance.container_name, ImageInstance.id).offset(offset)
    if host_id is not None:
        query = query.where(ImageInstance.host_id == host_id)
    if only_unassessed:
        query = query.where(_unassessed())
    if limit is not None:
        query = query.limit(limit)
    return [
        {"inst": inst, "host": host, "image": image,
         "reason": assessment_reason(inst, image, host_scan_enabled, has_sbom=has_sbom)}
        for inst, host, image, has_sbom in db.execute(query)
    ]


def open_counts_by_digest(db: DbSession, digests: Optional[List[str]] = None) -> Dict[str, Dict[str, int]]:
    """digest -> {open, patch, no_fix, kev, actionable}: 'yama var' = imaji guncel tabanla yeniden insa
    ederek kapanabilecek bulgu sayisi; 'actionable' = bunlarin CVSS >= 7 olanlari (core.view_policy)."""
    where = [ImageFinding.lifecycle_status.in_(OPEN_STATUSES)]
    if digests is not None:
        if not digests:
            return {}
        where.append(ImageFinding.image_digest.in_(digests))
    rows = db.execute(
        select(
            ImageFinding.image_digest, func.count(), func.count().filter(ImageFinding.fix_status == "PATCH_AVAILABLE"),
            func.count().filter(ImageFinding.fix_status.in_(["NO_FIX_YET", "WONT_FIX", "FIX_UNKNOWN"])),
            func.count().filter(ImageFinding.kev.is_(True)), func.count().filter(actionable_clause(ImageFinding)),
        ).where(*where).group_by(ImageFinding.image_digest)
    ).all()
    return {d: {"open": o, "patch": p, "no_fix": n, "kev": k, "actionable": a} for d, o, p, n, k, a in rows}


def images_in_use(scope: AccessScope):
    return scope.clause(Image) & Image.digest.in_(digests_in_use_query())


def image_coverage(db: DbSession, host_scan_enabled: bool = False, scope: AccessScope = FULL_ACCESS) -> Dict[str, Any]:
    """Coverage'a eklenen yeni siniflar: UNRESOLVED_REF, NOT_ASSESSED imajlar, EOL tabanli imajlar, tarama yasi."""
    now = dt.datetime.now(dt.timezone.utc)
    current_refs = db.execute(
        select(RepoImageRef).where(RepoImageRef.is_current.is_(True), scope.clause(RepoImageRef))).scalars().all()
    unresolved = [r for r in current_refs if r.status == "unresolved"]
    unreachable = [r for r in current_refs if r.status == "resolved" and r.digest is None and r.resolve_error]
    images = db.scalars(select(Image).options(defer(Image.sbom_gz)).where(images_in_use(scope))).all()
    not_assessed = [i for i in images if i.status in ("not_assessed", "failed")]
    eosl = [i for i in images if i.eosl]
    stale = [
        i for i in images
        if i.status == "ready" and (i.last_matched_at is None or i.last_match_status != "success" or _age_hours(i.last_matched_at, now) > SCAN_STALE_HOURS)
    ]
    hb = {h.component: h for h in db.execute(select(SystemHeartbeat).where(SystemHeartbeat.component.in_(["image_scan", "mirror_trivy"]))).scalars()}
    repo_ids = {r.repo_id for r in unresolved + unreachable}
    names = get_repo_names(db, list(repo_ids))
    db_detail = (hb["mirror_trivy"].detail or {}) if "mirror_trivy" in hb else {}
    updated_at = db_detail.get("updated_at")
    total, missing = container_counts(db, scope)
    unassessed = container_assessments(db, host_scan_enabled, scope=scope, only_unassessed=True) if missing else []
    return {
        "partial": [i for i in images if i.last_match_status in ("partial", "failed")],
        "containers_total": total,
        "containers_not_assessed": unassessed,
        "enabled_seen": "image_scan" in hb or "mirror_trivy" in hb,
        "unresolved": unresolved, "unreachable": unreachable, "not_assessed": not_assessed, "eosl": eosl, "stale": stale,
        "repo_names": names,
        "scan_age_hours": _age_hours(hb["image_scan"].last_success_at, now) if "image_scan" in hb else None,
        "scan_overdue": "image_scan" in hb and _age_hours(hb["image_scan"].last_success_at, now) > SCAN_STALE_HOURS,
        "trivy_db_age_hours": _age_hours(dt.datetime.fromisoformat(updated_at), now) if updated_at else None,
        "trivy_db_sync_age_hours": _age_hours(hb["mirror_trivy"].last_success_at, now) if "mirror_trivy" in hb else None,
        "grype_db_age_hours": _mirror_age(db, "mirror_grype", now),
        "image_count": len(images),
    }


def latest_host_scan_id(condition: Any):
    """Her sunucu icin ix_host_scans_host (host_id, id) ile son uygun kaydi sec."""
    return (select(HostScan.id).where(HostScan.host_id == Host.id, condition)
            .order_by(HostScan.id.desc()).limit(1).correlate(Host).scalar_subquery())


def host_coverage(db: DbSession, rhel_validated: bool = False, scope: AccessScope = FULL_ACCESS) -> Dict[str, Any]:
    """Coverage'a eklenen sunucu siniflari: EOL host, desteklenmeyen OS, 3. parti (NOT_ASSESSED) paketler,
    toplama hatalari (host anahtari uyusmazligi dahil), tarama yasi, PARTIAL taramalar."""
    now = dt.datetime.now(dt.timezone.utc)
    scan_id = latest_host_scan_id(HostScan.status != "collect_failed")
    rows = db.execute(
        select(Host, HostScan).outerjoin(HostScan, HostScan.id == scan_id).options(defer(HostScan.sbom_gz))
        .where(scope.clause(Host)).order_by(Host.hostname)
    ).all()
    hosts = [host for host, _ in rows]
    latest = {host.id: scan for host, scan in rows if scan is not None}
    # Trivy `EOSL` (eslestirme yapildiysa) VEYA surumlu EOL tablosu.
    eol = [h for h in hosts if h.eosl or (h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "eol")]
    unsupported = [h for h in hosts if h.id in latest and latest[h.id].error == "os_unsupported"]
    collect_failed = [h for h in hosts if h.enabled and h.last_collect_status == "failed"]
    key_mismatch = [h for h in collect_failed if h.last_collect_error == "host_key_mismatch"]
    never = [h for h in hosts if h.enabled and h.last_success_scan_at is None]
    plan = host_plan(db)
    stale = [h for h in hosts if h.enabled and h.last_success_scan_at is not None
             and (now - h.last_success_scan_at).total_seconds() > 3 * host_interval(plan, h.scan_frequency_hours) * 3600]
    partial = [h for h in hosts if h.id in latest and latest[h.id].status == "partial"]
    third_party = [(h, latest[h.id]) for h in hosts if h.id in latest and (latest[h.id].third_party_count or 0) > 0]
    eol_unknown = [h for h in hosts if h.os_id and eol_status(h.os_id, h.os_version_id)[0] == "unknown"]
    outdated = [h for h in hosts if h.collector_version is not None and h.collector_version < CURRENT_COLLECTOR_VERSION]
    no_images = [h for h in hosts if h.image_inventory_status in ("no_docker_access", "no_runtime", "partial", "error")]
    origin_rows = db.execute(
        select(ImageInstance.origin, func.count()).where(
            ImageInstance.running.is_(True), ImageInstance.origin != "registry_verified", scope.clause(ImageInstance))
        .group_by(ImageInstance.origin).order_by(ImageInstance.origin)
    ).all()
    rhel_gated = [h for h in hosts if rhel_blocked(h.os_id, h.environment, rhel_validated)]
    gated_ids = {h.id for h in rhel_gated}
    rhel_open = [h for h in hosts if rhel_unverified(h.os_id, rhel_validated) and h.id not in gated_ids]
    unsupported_runtime = [
        (h, (latest[h.id].details or {}).get("unsupported_runtime")) for h in hosts
        if h.id in latest and (latest[h.id].details or {}).get("unsupported_runtime")
    ]
    runtime_unassessed = [
        (h, (latest[h.id].details or {}).get("runtime_unassessed")) for h in hosts
        if h.id in latest and (latest[h.id].details or {}).get("runtime_unassessed")
    ]
    return {
        "rhel_blocked": rhel_gated, "rhel_unverified": rhel_open, "runtime_unassessed": runtime_unassessed,
        "unsupported_runtime": unsupported_runtime,
        "grype_db_age_hours": _mirror_age(db, "mirror_grype", now),
        "hosts": hosts, "latest": latest, "eol": eol, "unsupported": unsupported, "collect_failed": collect_failed,
        "key_mismatch": key_mismatch, "never": never, "stale": stale, "partial": partial, "third_party": third_party,
        "eol_unknown": eol_unknown, "outdated": outdated, "no_images": no_images, "unverified_origins": origin_rows,
        "executor_age_hours": _executor_age(db, now),
    }


def _mirror_age(db: DbSession, component: str, now: dt.datetime) -> Optional[float]:
    """Mirror heartbeat'indeki DB YAYIN yasi (saat); kayit yoksa None."""
    hb = db.get(SystemHeartbeat, component)
    updated = (hb.detail or {}).get("updated_at") if hb else None
    return _age_hours(dt.datetime.fromisoformat(updated), now) if updated else None


def _executor_age(db: DbSession, now: dt.datetime):
    hb = db.get(SystemHeartbeat, "executor")
    return _age_hours(hb.last_success_at, now) if hb else None

