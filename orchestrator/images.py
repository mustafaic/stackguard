"""Imaj CVE boru hatti (V3-2 + A2, D1-D6): digest cozumu -> cekim -> envanter -> eslestirme -> lifecycle.
Iki kaynak: repo referanslari (yaklasik) ve hostta calisan container'lar (kesin; `HOST_IMAGE_SCAN_ENABLED`).
Anahtar = platform manifest digest'i: ayni imaj bir kez taranir, sonuc kullanan tum repo/host'lara yansir.

Akis (her adim AYRI, kisa transaction'lar halinde `run_image_cycle` icinde):
  1. resolve_refs   : repo referanslarindaki etiket -> digest -> platform digest (crane, allowlist'li)
  2. acquire_images : yeni digest'ler icin manifest limit kontrolu + OCI layout cekimi +
                      worker'da Trivy envanteri (imaj icerigi ENVANTERDEN SONRA SILINIR)
  3. match_images   : saklanan envanter + offline Trivy DB (imaji YENIDEN CEKMEDEN) -> bulgular
  4. reconcile      : kullanimda olmayan (core/image_usage.py) digest'lerin bulgulari RESOLVED
  5. enrich + purge : KEV/EPSS; kullanilmayan imajlarin envanter blob'unu temizle

RESOLVED guvenligi: bulgu yalnizca (envanter okundu + eslestirme basarili + DB taze +
sanity gate gecti) ise `not_present_in_latest_successful_scan` ile kapanir; aksi halde
tarama 'partial'/'failed' sayilir ve HICBIR bulgu kapanmaz.
"""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import logging
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_, select, true, update
from sqlalchemy.orm import Session

from adapters.trivy_image import ParsedImageReport, count_sbom_components, sanitize_cyclonedx
from core.image_model import (
    enrich_image_findings, host_fix_fn, ingest_image_findings, reopen_referenced, resolve_unreferenced,
)
from core.db import session_scope
from core.image_usage import digests_in_use, repo_digest_expr, repo_digests, running_digests
from core.models import HostScan, Image, ImageFinding, ImageInstance, RepoImageRef, Repository, ScanRun
from core.worker_protocol import WorkerJob
from orchestrator import registry as registry_mod
from orchestrator.engines import EngineSettings, match_inventory
from orchestrator.grype_db import current_grype_db
from orchestrator.registry import (
    DEFINITIVE_ERRORS, ERR_INSUFFICIENT_DISK, ERR_RATE_LIMITED, RegistryError, dir_size_bytes, parse_allowlist,
)
from orchestrator.trivy_db import DbInfo, current_db, db_is_fresh
from orchestrator.worker_runner import run_worker_job

LOG = logging.getLogger(__name__)

MAX_PULL_ATTEMPTS = 5
FAILED_RETRY_HOURS = 6
DEFINITIVE_RETRY_HOURS = 24
ERR_SBOM_FAILED = "sbom_failed"
ERR_PULL_FAILED = "pull_failed"
MAX_PULL_SOURCES = 3
_NO_LIMIT = 1 << 62


@dataclass
class ImageCfg:
    """Settings'ten gerekli alanlar (testte dogrudan olusturulur)."""
    staging_dir: Path
    store_dir: Path
    db_root: Path
    allowlist: List[str] = field(default_factory=list)  # bos = hicbir registry'ye baglanilmaz
    docker_config_dir: Optional[str] = None
    platform: str = "linux/amd64"
    max_bytes: int = 1536 * 1024 * 1024
    max_layers: int = 120
    min_free_bytes: int = 3 * 1024**3
    resolve_interval_hours: float = 24
    max_resolutions: int = 300
    max_pulls: int = 5
    pull_timeout: int = 900
    scan_timeout: int = 600
    db_max_age_seconds: int = 72 * 3600
    unreferenced_retention_days: int = 14
    include_host_images: bool = False  # calisan imajlar da cekilsin mi (HOST_IMAGE_SCAN_ENABLED)
    import_enabled: bool = False  # HOST_IMAGE_SAVE_ENABLED: onayli `docker save` arsivlerini ice aktar
    import_dir: Path = Path("/import")
    import_max_bytes: int = 3 * 1024**3
    grype_enabled: bool = False  # K4: OS paketlerinde ikinci motor
    grype_db_root: Path = Path("/grype_db")
    grype_db_max_age_seconds: int = 120 * 3600

    @classmethod
    def from_settings(cls, s: Any) -> "ImageCfg":
        return cls(
            staging_dir=Path(s.staging_dir), store_dir=Path(s.image_store_dir), db_root=Path(s.trivy_db_dir),
            allowlist=parse_allowlist(s.image_registry_allowlist), docker_config_dir=s.image_registry_docker_config_dir or None,
            platform=s.image_platform, max_bytes=s.image_max_compressed_bytes, max_layers=s.image_max_layers,
            min_free_bytes=s.image_min_free_bytes, resolve_interval_hours=s.image_resolve_interval_hours,
            max_resolutions=s.image_max_resolutions_per_cycle, max_pulls=s.image_max_pulls_per_cycle,
            pull_timeout=s.image_pull_timeout_seconds, scan_timeout=s.image_scan_timeout_seconds,
            db_max_age_seconds=s.trivy_db_max_age_seconds, unreferenced_retention_days=s.image_unreferenced_sbom_retention_days,
            include_host_images=s.host_image_scan_enabled, import_enabled=s.host_image_save_enabled,
            import_dir=Path(s.image_import_dir), import_max_bytes=s.image_save_max_bytes,
            grype_enabled=s.grype_enabled, grype_db_root=Path(s.grype_db_dir),
            grype_db_max_age_seconds=s.grype_db_max_age_seconds,
        )


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _hex(digest: str) -> str:
    return digest.split(":", 1)[1]


# --- 1. etiket -> digest -------------------------------------------------------------


def resolve_refs(session: Session, cfg: ImageCfg, reg: Any = registry_mod, *, initial_only: bool = False) -> Dict[str, int]:
    cutoff = _now() - dt.timedelta(hours=cfg.resolve_interval_hours)
    rows = session.execute(
        select(RepoImageRef).where(
            RepoImageRef.is_current.is_(True), RepoImageRef.status == "resolved", RepoImageRef.image_name.is_not(None),
        ).order_by(RepoImageRef.id)
    ).scalars().all()
    by_name: Dict[str, List[RepoImageRef]] = {}
    for r in rows:
        if initial_only and (r.platform_digest or r.resolve_error):
            continue
        stale = r.digest is None or r.digest_resolved_at is None or r.digest_resolved_at < cutoff
        if stale or (r.platform_digest is None and r.resolve_error is None):
            by_name.setdefault(r.image_name, []).append(r)
    stats = {"names": len(by_name), "resolved": 0, "failed": 0, "deferred": 0}
    for i, (name, refs) in enumerate(by_name.items()):
        if i >= cfg.max_resolutions:
            stats["deferred"] += len(by_name) - i
            break
        try:
            digest = reg.resolve_digest(name, cfg.allowlist, cfg.docker_config_dir)
            platform = next((r.platform_digest for r in refs if r.digest == digest and r.platform_digest), None)
            platform_error = None
            if platform is None:
                try:
                    info = reg.check_image_limits(
                        name, digest, cfg.allowlist, cfg.platform, _NO_LIMIT, _NO_LIMIT, cfg.docker_config_dir)
                    platform = info.platform_digest or digest
                except RegistryError as exc:
                    if exc.code not in DEFINITIVE_ERRORS:
                        raise  # etiket + platform BIRLIKTE guncellenir; yarim guncelleme bulgu kapatabilirdi
                    platform_error = f"{exc.code}: {exc.detail}"[:300]
        except RegistryError as exc:
            stats["failed"] += 1
            for r in refs:  # bilinen digest KORUNUR (gecici hata referansi dusurmez)
                r.resolve_error = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"[:300]
            if exc.code == ERR_RATE_LIMITED:
                LOG.warning("Registry hiz siniri: etiket cozumu bu turda durduruldu (%d ad bekliyor)", len(by_name) - i - 1)
                stats["deferred"] += len(by_name) - i - 1
                break
            continue
        stats["resolved"] += 1
        now = _now()
        for r in refs:
            r.digest, r.platform_digest, r.digest_resolved_at, r.resolve_error = digest, platform, now, platform_error
        if platform and platform != digest:
            adopt_index_keyed_image(session, digest, platform)
    return stats


def adopt_index_keyed_image(session: Session, index_digest: str, platform_digest: str) -> bool:
    """A2 oncesi index digest'iyle anahtarlanmis imaji (envanter + bulgu gecmisi) platform digest'ine tasir;
    aksi halde ayni bulgular 'kapandi + yeni' gorunurdu."""
    session.flush()
    old = session.get(Image, index_digest)
    if old is None or session.get(Image, platform_digest) is not None:
        return False
    if index_digest in digests_in_use(session):
        return False  # baska bir kaynak hala eski anahtari kullaniyor
    copy = {c.name: getattr(old, c.name) for c in Image.__table__.columns if c.name != "digest"}
    session.add(Image(digest=platform_digest, **copy))
    session.execute(update(ImageFinding).where(ImageFinding.image_digest == index_digest).values(image_digest=platform_digest))
    session.delete(old)
    session.flush()
    return True


# --- 2. cekim + envanter -------------------------------------------------------------


def pull_sources(session: Session, cfg: ImageCfg, digest: str) -> List[Tuple[str, str]]:
    """Digest'in cekilebilecegi (referans, platform) adaylari: once calisan imajin dogrulanmis deposu."""
    out: Dict[str, str] = {}
    if cfg.include_host_images:
        for repo, os_name, arch in session.execute(
            select(ImageInstance.registry_repo, ImageInstance.os, ImageInstance.arch).where(
                ImageInstance.platform_digest == digest, ImageInstance.running.is_(True), ImageInstance.registry_repo.is_not(None)
            ).order_by(ImageInstance.id)
        ).all():
            out.setdefault(repo, f"{os_name or 'linux'}/{arch or 'amd64'}")
    for name in session.execute(
        select(RepoImageRef.image_name).where(
            repo_digest_expr() == digest, RepoImageRef.is_current.is_(True), RepoImageRef.image_name.is_not(None)
        ).order_by(RepoImageRef.id)
    ).scalars().all():
        out.setdefault(name, cfg.platform)
    return list(out.items())[:MAX_PULL_SOURCES]


def acquisition_targets(session: Session, cfg: ImageCfg) -> List[str]:
    """Cekilecek digest'ler: once hostta CALISANLAR, sonra yalniz repo referanslari."""
    ordered = list(running_digests(session)) if cfg.include_host_images else []
    return list(dict.fromkeys(ordered + repo_digests(session)))


def _mark_not_assessed(img: Image, reason: str, detail: str = "") -> None:
    img.status, img.not_assessed_reason = "not_assessed", reason[:100]
    img.last_error = detail[:300] or None


def _mark_failed(img: Image, error: str) -> None:
    img.pull_attempts = (img.pull_attempts or 0) + 1
    img.last_error = error[:300]
    if img.pull_attempts >= MAX_PULL_ATTEMPTS:
        _mark_not_assessed(img, ERR_PULL_FAILED, error)
    else:
        img.status = "failed"


def _due_for_attempt(img: Image, now: dt.datetime) -> bool:
    age = (now - (img.updated_at or now)).total_seconds() / 3600
    if img.status == "ready":
        return False
    if img.status == "not_assessed":
        return age >= DEFINITIVE_RETRY_HOURS
    if img.status == "failed":
        return age >= FAILED_RETRY_HOURS
    return True  # pending


def acquire_image(session: Session, cfg: ImageCfg, digest: str, reg: Any = registry_mod, run_job: Any = run_worker_job) -> str:
    """Donen: sonuc etiketi ('ready'|'not_assessed'|'failed'|'deferred'|'skipped'|'rate_limited')."""
    img = session.get(Image, digest)
    now = _now()
    if img is None:
        img = Image(digest=digest, status="pending")
        session.add(img)
        session.flush()
    if img.scan_excluded:
        return "skipped"
    if not _due_for_attempt(img, now):
        return "skipped"
    sources = pull_sources(session, cfg, digest)
    if not sources:
        return "skipped"
    cfg.store_dir.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(cfg.store_dir).free < cfg.min_free_bytes:
        img.last_error = ERR_INSUFFICIENT_DISK
        return "deferred"  # deneme sayilmaz; yer acilinca tekrar

    dest = cfg.store_dir / _hex(digest)
    try:
        for index, (repo_ref, platform) in enumerate(sources):
            try:
                info = reg.check_image_limits(
                    repo_ref, digest, cfg.allowlist, platform, cfg.max_bytes, cfg.max_layers, cfg.docker_config_dir)
                img.size_bytes = info.total_bytes
                reg.pull_oci_layout(repo_ref, digest, dest, cfg.allowlist, platform, cfg.docker_config_dir, cfg.pull_timeout)
                break
            except RegistryError as exc:
                # Ayni digest baska bir depoda da olabilir (ayna): kalici hatada siradaki aday denenir.
                if exc.code not in DEFINITIVE_ERRORS or index == len(sources) - 1:
                    raise
        if dir_size_bytes(dest) > int(cfg.max_bytes * 1.1):
            raise RegistryError(registry_mod.ERR_TOO_LARGE, "pulled_dir_exceeds_limit")
        result = run_job(
            cfg.staging_dir, WorkerJob(job_id=hashlib.sha1(digest.encode()).hexdigest()[:16], job_kind="trivy_image_sbom", image_dir=_hex(digest)),
            None, cfg.scan_timeout + 30,
        )
    except RegistryError as exc:
        if exc.code == ERR_RATE_LIMITED:
            img.last_error = f"{exc.code}: {exc.detail}"[:300]
            return ERR_RATE_LIMITED
        if exc.code in DEFINITIVE_ERRORS:
            _mark_not_assessed(img, exc.code, exc.detail)
            return "not_assessed"
        _mark_failed(img, f"{exc.code}: {exc.detail}")
        return "failed"
    except RuntimeError as exc:  # worker zaman asimi
        _mark_failed(img, str(exc))
        return "failed"
    finally:
        shutil.rmtree(dest, ignore_errors=True)  # imaj icerigi HER DURUMDA silinir (yalniz envanter kalir)

    if result.exit_code != 0:
        _mark_failed(img, f"{ERR_SBOM_FAILED}: exit={result.exit_code} {result.stderr_tail[-150:]}")
        return "failed"
    try:
        store_inventory(img, result.stdout, "registry")
    except ValueError as exc:
        _mark_failed(img, f"{ERR_SBOM_FAILED}: {exc}")
        return "failed"
    return "ready"


def store_inventory(img: Image, raw_sbom: bytes, acquired_via: str) -> None:
    """Worker'in urettigi CycloneDX'i temizleyip imaj satirina yazar (gecersizse ValueError)."""
    clean = sanitize_cyclonedx(raw_sbom)
    img.sbom_gz = gzip.compress(clean)
    img.sbom_sha256 = hashlib.sha256(clean).hexdigest()
    img.component_count = count_sbom_components(clean)
    img.status, img.not_assessed_reason, img.last_error, img.pull_attempts = "ready", None, None, 0
    img.acquired_via, img.pulled_at = acquired_via, _now()


# --- 3. eslestirme -------------------------------------------------------------------


@dataclass
class MatchOutcome:
    status: str  # 'success' | 'partial' | 'failed'
    findings: int = 0
    reason: Optional[str] = None


def sanity_check(img: Image, report: ParsedImageReport) -> Optional[str]:
    """Bos/zehirli cikti RESOLVED'a donusmesin: None = gecti, aksi halde partial nedeni."""
    if (img.component_count or 0) > 0 and report.result_count == 0:
        return "empty_results_for_nonempty_inventory"
    if img.os_family and report.os_family and img.os_family != report.os_family:
        return "os_family_changed"
    if img.os_family and not report.os_family:
        return "os_lost"
    return None


def deployed_after_onboarding(session: Session, digest: str) -> bool:
    """Imaj, envanteri DAHA ONCE alinmis bir sunucuya sonradan mi kuruldu? Oyleyse ilk eslestirmesi
    'baslangic' DEGILDIR: yeni zafiyetli bir dagitim bildirim uretmelidir. Sunucu ya da repo ilk kez
    eklenirken gorulen imajlar baslangic sayilir (bildirim seli olmaz)."""
    rows = session.execute(
        select(ImageInstance.host_id, ImageInstance.first_seen_at).where(
            ImageInstance.platform_digest == digest, ImageInstance.running.is_(True))
    ).all()
    for host_id, first_seen in rows:
        earlier = session.execute(
            select(func.count()).select_from(HostScan).where(
                HostScan.host_id == host_id, HostScan.status.in_(("success", "partial", "inventory")),
                HostScan.started_at <= first_seen)
        ).scalar_one()
        if earlier >= 2:  # biri bu imaji getiren toplama, en az biri daha onceki
            return True
    return False


def match_image(session: Session, cfg: ImageCfg, img: Image, db: DbInfo, run_job: Any = run_worker_job,
                *, scheduled: bool = False) -> MatchOutcome:
    run = ScanRun(
        run_type="image_scan", repo_id=None, status="failed", scanner_name="trivy", advisory_db_as_of=db.updated_at,
        details={"digest": img.digest, "db_version": db.version,
                 "trigger_reason": "initial" if img.last_matched_at is None else
                 ("database_update" if not scheduled and img.last_match_db_as_of != db.updated_at else "scheduled")}, started_at=_now(),
    )
    session.add(run)
    session.flush()
    engines = EngineSettings(
        cfg.grype_enabled, current_grype_db(cfg.grype_db_root) if cfg.grype_enabled else None, cfg.grype_db_max_age_seconds)
    try:
        sbom = gzip.decompress(img.sbom_gz or b"")
        matched = match_inventory(
            cfg.staging_dir, sbom, db, cfg.db_max_age_seconds, engines, run_job, img.digest, img.os_family)
    except (RuntimeError, ValueError, OSError, EOFError) as exc:
        run.status, run.error, run.finished_at = "failed", str(exc)[:300], _now()
        img.last_match_status = "failed"
        img.last_error = str(exc)[:300]
        return MatchOutcome("failed", reason=str(exc)[:200])

    report = matched.report
    reasons = [r for r in [sanity_check(img, report)] if r] + matched.reasons
    reason = ";".join(reasons)[:300] or None
    scan_ok = reason is None
    is_baseline = img.last_matched_at is None and not deployed_after_onboarding(session, img.digest)
    stats, _created = ingest_image_findings(
        session, img.digest, run.id, scan_ok, matched.vulns, is_baseline,
        fix_fn=host_fix_fn(report.os_family), engines_ok=matched.engines_ok)
    run.status = "success" if scan_ok else "partial"
    run.finished_at = _now()
    run.details = {**(run.details or {}), **matched.details, "findings": len(matched.vulns), "created": stats.created,
                   "resolved": stats.resolved, "reopened": stats.reopened, "partial_reason": reason,
                   "engines_ok": sorted(matched.engines_ok)}
    img.os_family, img.os_name, img.eosl = report.os_family or img.os_family, report.os_name or img.os_name, report.eosl
    img.last_matched_at, img.last_match_status, img.last_match_db_as_of = _now(), run.status, db.updated_at
    img.last_error = None if scan_ok else reason
    return MatchOutcome(run.status, len(matched.vulns), reason)


def images_needing_match(session: Session, db: DbInfo, interval_hours: float = 6, *,
                         slot: Optional[dt.datetime] = None, initial_only: bool = False) -> List[Image]:
    cutoff = _now() - dt.timedelta(hours=interval_hours)
    digests = sorted(digests_in_use(session))
    if not digests:
        return []
    imgs = session.execute(
        select(Image).where(Image.digest.in_(digests), Image.status == "ready", Image.scan_excluded.is_(False))
    ).scalars().all()
    if initial_only:
        return [i for i in imgs if i.last_matched_at is None]
    if slot is not None:
        return [i for i in imgs if i.last_matched_at is None or i.last_matched_at < slot]
    return [
        i for i in imgs
        if i.last_matched_at is None or i.last_match_db_as_of != db.updated_at or i.last_match_status != "success" or i.last_matched_at < cutoff
    ]


# --- 4/5. reconcile + temizlik -------------------------------------------------------


def reconcile(session: Session, cfg: ImageCfg) -> Dict[str, int]:
    # Iki kaynak da koruyucudur (indirilemeyen dosya / guvenilmeyen envanter onceki referansi korur),
    # bu yuzden "kullanimda degil" bilgisi kapatmak icin yeterlidir.
    running = running_digests(session)
    if running:
        session.execute(update(Image).where(Image.digest.in_(running), Image.seen_running_at.is_(None)).values(seen_running_at=_now()))
    refd = sorted(digests_in_use(session))
    ran = session.execute(select(Image.digest).where(Image.seen_running_at.is_not(None))).scalars().all()
    reopened = reopen_referenced(session, refd)
    closed = resolve_unreferenced(session, refd, collection_ok=True, ran_on_host=ran)
    cutoff = _now() - dt.timedelta(days=cfg.unreferenced_retention_days)
    purged = 0
    stale = session.execute(
        select(Image).where(
            Image.sbom_gz.is_not(None), Image.digest.not_in(refd) if refd else true(), Image.updated_at < cutoff,
            # arsivden ice aktarilan envanter yeniden CEKILEMEZ: bir hostta gorulduyse saklanir
            or_(Image.acquired_via != "archive", Image.seen_running_at.is_(None)))
    ).scalars().all()
    for img in stale:
        img.sbom_gz, img.status = None, "pending"  # tekrar kullanilirsa yeniden cekilir
        purged += 1
    return {"reopened": reopened, "resolved_unreferenced": closed, "sbom_purged": purged}


def cleanup_store(cfg: ImageCfg, max_age_seconds: int = 3600) -> int:
    """Cokmeden kalan yarim cekimleri (1 saatten eski) sil."""
    if not cfg.store_dir.is_dir():
        return 0
    removed = 0
    import time

    for p in cfg.store_dir.iterdir():
        try:
            if p.is_dir() and time.time() - p.stat().st_mtime > max_age_seconds:
                shutil.rmtree(p, ignore_errors=True)
                removed += 1
        except OSError:
            pass
    return removed


def enqueue_image_ref_syncs(session: Session, max_per_cycle: int = 200) -> int:
    """Imaj referansi HIC toplanmamis aktif repolar icin hafif 'image_ref_sync' isleri (geri-doldurma).
    Idempotent anahtar: ayni repo icin ayni saat penceresinde tekrar eklenmez."""
    from orchestrator.jobs import build_idempotency_key, enqueue_job

    repos = session.execute(
        select(Repository.github_repo_id).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False), Repository.image_refs_synced_at.is_(None)
        ).limit(max_per_cycle)
    ).scalars().all()
    bucket = int(_now().timestamp() // 3600)
    n = 0
    for repo_id in repos:
        if enqueue_job(session, "image_ref_sync", build_idempotency_key("image_ref_sync", repo_id, str(bucket)), repo_id=repo_id, priority=60):
            n += 1
    return n


def run_image_cycle(
    cfg: ImageCfg, reg: Any = registry_mod, run_job: Any = run_worker_job, match_interval_hours: float = 6,
    *, slot: Optional[dt.datetime] = None, initial_only: bool = False,
) -> Dict[str, Any]:
    """Tam dongu. Her adim ayri transaction (uzun cekimler DB transaction'i tutmaz)."""
    summary: Dict[str, Any] = {"cleaned": cleanup_store(cfg)}
    with session_scope() as session:
        summary["backfill_enqueued"] = 0 if initial_only else enqueue_image_ref_syncs(session)
        summary["resolve"] = resolve_refs(session, cfg, reg, initial_only=initial_only)
    if cfg.import_enabled:
        from orchestrator.image_import import process_imports

        summary["imports"] = process_imports(cfg, run_job)
    with session_scope() as session:
        digests = acquisition_targets(session, cfg)
        if initial_only:
            existing = set(session.scalars(select(Image.digest).where(Image.status != "pending")))
            digests = [d for d in digests if d not in existing]
    acquired = {"ready": 0, "not_assessed": 0, "failed": 0, "deferred": 0, "skipped": 0}
    attempts = 0
    for digest in digests:
        if attempts >= cfg.max_pulls:
            break
        with session_scope() as session:
            outcome = acquire_image(session, cfg, digest, reg, run_job)
        acquired[outcome] = acquired.get(outcome, 0) + 1
        if outcome == ERR_RATE_LIMITED:
            LOG.warning("Registry hiz siniri: bu turda baska imaj cekilmeyecek")
            break
        if outcome in ("ready", "not_assessed", "failed"):
            attempts += 1
    summary["acquire"] = acquired

    db = current_db(cfg.db_root)
    matched = {"success": 0, "partial": 0, "failed": 0}
    if db is None:
        summary["match_skipped"] = "trivy_db_missing"
    else:
        with session_scope() as session:
            todo = [i.digest for i in images_needing_match(session, db, match_interval_hours, slot=slot, initial_only=initial_only)]
        for digest in todo:
            with session_scope() as session:
                img = session.get(Image, digest)
                if img is None or img.sbom_gz is None:
                    continue
                outcome = match_image(session, cfg, img, db, run_job, scheduled=slot is not None)
            matched[outcome.status] = matched.get(outcome.status, 0) + 1
    summary["match"] = matched
    with session_scope() as session:
        if not initial_only:
            summary["reconcile"] = reconcile(session, cfg)
        summary["enrich"] = enrich_image_findings(session)
        summary["images"] = image_status_counts(session)
    return summary


def image_status_counts(session: Session) -> Dict[str, int]:
    rows = session.execute(select(Image.status, func.count()).group_by(Image.status)).all()
    return {s: c for s, c in rows}
