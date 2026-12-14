"""Host OS CVE hatti (V3-3 S3/S4/S6 + A1), orchestrator tarafi. SSH anahtari BURADA YOK.

Akis: `schedule_jobs` (gunluk limit, geri cekilme, jitter) -> executor toplar -> `raw_collections` ->
burada katı ayristirma + sanity gate -> envanter (SBOM + sayilar + calisan imajlar) -> [kuru envanter
modu burada DURUR] -> [RHEL kapisi] -> worker'da eslestirme (Trivy + Grype birlesimi; ucuncu parti
container runtime paketleri icin OSV Go) -> kaynak paket bazinda bulgular.

S6 sanity gate -- asagidakilerden biri varsa tarama 'partial' olur ve HICBIR bulgu kapanmaz
(yeni bulgular yine eklenir):
  * cikti sema disi / paket sorgusu basarisiz / OS tespit edilemedi / desteklenmeyen OS -> 'failed'
  * paket sayisi TABAN envantere gore makul aralikta degil (config; taban >= 20 ise)
  * OS ailesi taban envanterden farkli
  * advisory DB (Trivy / etkinse Grype / runtime paketi varsa OSV Go) bayat ya da motor calisamadi
  * eslestirme ciktisi bos/zehirli
TABAN = gate'ten gecmis son envanter. Gate'e takilan tarama taban OLAMAZ: ayni supheli cikti tekrar
gelirse yine takilir; mesru buyuk degisiklik ancak admin onayiyla (panel, audit'li) taban olur.
Her taramanin envanteri (SBOM, host basina son N) saklanir: yeni CVE cikinca hostlara BAGLANMADAN
yeniden eslestirilir ('hangi sunucular etkilenir').
"""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import logging
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from adapters.osv_scanner import parse as parse_osv_output
from core.db import session_scope
from core.host_collector import (
    unsupported_runtime_reason,
    CollectorError, HostSnapshot, build_host_sbom, filter_kernel_packages, mark_third_party, parse_collector_output, trivy_os_for,
)
from core.engine_union import group_by_source
from core.host_schedule import due_reason, limit_remaining
from core.scan_plan import HOST_BEAT, due_slot, host_plan
from core.image_model import enrich_asset_findings, host_fix_fn, ingest_host_findings
from core.models import (
    AdvisoryMirrorSync, AuditLog, CollectionJob, Host, HostFinding, HostFindingEvent, HostScan, RawCollection, ScanRun, SystemHeartbeat,
)
from core.rhel_gate import REASON_RHEL_NOT_VALIDATED, rhel_blocked
from core.runtime_modules import ENGINE as RUNTIME_ENGINE, build_runtime_sbom, parse_runtime_matches, runtime_components
from core.settings_store import HOST_KILL_SWITCH_KEY, HOST_SCHEDULE_KEY, get_setting
from core.worker_protocol import WorkerJob
from orchestrator import registry as registry_mod
from orchestrator.engines import EngineSettings, match_inventory
from orchestrator.grype_db import current_grype_db
from orchestrator.host_images import check_origins, update_instances
from orchestrator.registry import parse_allowlist
from orchestrator.trivy_db import DbInfo, current_db, db_is_fresh
from orchestrator.worker_runner import run_worker_job

LOG = logging.getLogger(__name__)

PACKAGE_RATIO_MIN_BASELINE = 20
MAX_THIRD_PARTY_LISTED = 200
ACTIVE_JOB_STATUSES = ("pending", "running")
BASELINE_SCAN_STATUSES = ("success", "partial", "inventory")
ERR_EXECUTOR_LOST = "executor_lost"
STALE_JOB_SLACK_SECONDS = 180


@dataclass
class HostCfg:
    staging_dir: Path
    db_root: Path
    db_max_age_seconds: int = 72 * 3600
    match_interval_hours: float = 6
    keep_scans: int = 3
    dry_inventory: bool = True
    min_interval_hours: float = 24
    jitter_seconds: int = 900
    min_ratio: float = 0.5
    max_ratio: float = 2.0
    ssh_timeout_seconds: int = 90
    retry_delay_seconds: int = 30
    allowlist: List[str] = field(default_factory=list)
    docker_config_dir: Optional[str] = None
    image_checks_per_cycle: int = 100
    grype_enabled: bool = False
    grype_db_root: Path = Path("/grype_db")
    grype_db_max_age_seconds: int = 120 * 3600
    advisory_max_age_seconds: int = 48 * 3600  # OSV Go (runtime paketleri)
    rhel_validated: bool = False

    @classmethod
    def from_settings(cls, s: Any) -> "HostCfg":
        return cls(
            staging_dir=Path(s.staging_dir), db_root=Path(s.trivy_db_dir), db_max_age_seconds=s.trivy_db_max_age_seconds,
            match_interval_hours=s.host_match_interval_hours, keep_scans=s.host_sbom_keep_scans,
            dry_inventory=s.host_dry_inventory, min_interval_hours=s.host_min_collect_interval_hours,
            jitter_seconds=s.host_jitter_seconds, min_ratio=s.host_package_min_ratio, max_ratio=s.host_package_max_ratio,
            ssh_timeout_seconds=s.executor_ssh_timeout_seconds, retry_delay_seconds=s.executor_retry_delay_seconds,
            allowlist=parse_allowlist(s.image_registry_allowlist),
            docker_config_dir=s.image_registry_docker_config_dir or None, image_checks_per_cycle=s.host_image_checks_per_cycle,
            grype_enabled=s.grype_enabled, grype_db_root=Path(s.grype_db_dir),
            grype_db_max_age_seconds=s.grype_db_max_age_seconds, advisory_max_age_seconds=s.advisory_max_age_seconds,
            rhel_validated=s.rhel_validated,
        )


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# --- 1. zamanlama ---------------------------------------------------------------------------------


def kill_switch_on(session: Session) -> bool:
    return bool((get_setting(session, HOST_KILL_SWITCH_KEY, default={}) or {}).get("stopped"))


def reap_stale_jobs(session: Session, cfg: HostCfg, now: dt.datetime) -> int:
    """Executor cokerse 'running' kalan job'lar: toplayici calismis olabilir -> gunluk limite sayilir."""
    limit = dt.timedelta(seconds=2 * cfg.ssh_timeout_seconds + cfg.retry_delay_seconds + STALE_JOB_SLACK_SECONDS)
    jobs = session.execute(
        select(CollectionJob).where(CollectionJob.status == "running", CollectionJob.claimed_at < now - limit)
    ).scalars().all()
    for job in jobs:
        job.status, job.error, job.finished_at = "failed", ERR_EXECUTOR_LOST, now
        host = session.get(Host, job.host_id)
        if host is not None:
            host.last_collect_at = host.last_executed_at = job.claimed_at
            host.last_collect_status, host.last_collect_error = "failed", ERR_EXECUTOR_LOST
            session.add(HostScan(host_id=host.id, status="collect_failed", error=ERR_EXECUTOR_LOST,
                                 started_at=job.claimed_at, finished_at=now))
    return len(jobs)


def cancel_orphan_jobs(session: Session, now: dt.datetime) -> int:
    """Silinmis/devre disi host'un bekleyen job'u calismamali."""
    jobs = session.execute(select(CollectionJob).where(CollectionJob.status == "pending")).scalars().all()
    n = 0
    for job in jobs:
        host = session.get(Host, job.host_id)
        if host is None or not host.enabled:
            job.status, job.error, job.finished_at = "cancelled", "host_disabled", now
            n += 1
    return n


def schedule_jobs(session: Session, cfg: HostCfg, now: dt.datetime, rng: Callable[[], float] = random.random) -> int:
    if kill_switch_on(session):
        return 0
    # The beat and pending jobs commit together. Manual and initial requests use the
    # same lock but never depend on a scheduled slot.
    if not session.scalar(select(func.pg_try_advisory_xact_lock(734191828))):
        return 0
    plan = host_plan(session)
    beat = session.get(SystemHeartbeat, HOST_BEAT)
    slot = due_slot(plan, beat.last_success_at if beat else None, now)
    schedule_override = get_setting(session, HOST_SCHEDULE_KEY, default={}) or {}
    min_interval_hours = schedule_override.get("min_interval_hours") or cfg.min_interval_hours
    default_window = schedule_override.get("default_window") or ""
    busy = set(session.execute(
        select(CollectionJob.host_id).where(CollectionJob.status.in_(ACTIVE_JOB_STATUSES))).scalars().all())
    unprocessed = set(session.execute(
        select(CollectionJob.host_id).join(RawCollection, RawCollection.job_id == CollectionJob.id)
        .where(RawCollection.processed_at.is_(None))).scalars().all())
    created = 0
    hosts = session.execute(
        select(Host).where(Host.enabled.is_(True)).order_by(Host.last_collect_at.asc().nullsfirst(), Host.id)).scalars().all()
    for h in hosts:
        if h.id in busy or h.id in unprocessed:
            continue
        manual = h.collect_requested_at and (not h.last_collect_at or h.collect_requested_at > h.last_collect_at)
        earliest = now
        if h.last_collect_at is not None and not manual:
            if slot is None or h.last_collect_at >= slot:
                continue
            # Don't skip tomorrow's entire slot because yesterday's collection
            # finished a few minutes late. Enforce the exact limit via not_before.
            earliest += limit_remaining(h.last_executed_at, min_interval_hours, now)
            if h.scan_frequency_hours != 24 and h.last_collect_status == "ok":
                earliest = max(earliest, h.last_collect_at + dt.timedelta(hours=h.scan_frequency_hours))
            if earliest >= slot + dt.timedelta(hours=plan["interval_hours"]):
                continue
        reason = due_reason(
            now=earliest, last_collect_at=h.last_collect_at, last_status=h.last_collect_status, last_error=h.last_collect_error,
            last_executed_at=h.last_executed_at, requested_at=h.collect_requested_at,
            frequency_hours=h.scan_frequency_hours, min_interval_hours=min_interval_hours, calendar_due=slot is not None,
        )
        if reason is None:
            continue
        delay = rng() * cfg.jitter_seconds if reason == "scheduled" else 0
        session.add(CollectionJob(
            host_id=h.id, status="pending", reason=reason, not_before=max(earliest, now + dt.timedelta(seconds=delay)),
            maintenance_window=h.maintenance_window or default_window, hostname=h.hostname, ip=h.ip, ssh_port=h.ssh_port, ssh_user=h.ssh_user,
            credential_ref=h.credential_ref, host_key=h.host_key, environment=h.environment,
        ))
        created += 1
    if slot is not None:
        session.merge(SystemHeartbeat(component=HOST_BEAT, last_success_at=now, detail={"queued": created}))
    session.flush()
    return created


# --- 2. ham sonuc -> envanter ---------------------------------------------------------------------


def _baseline_scan(session: Session, host_id: int, before_scan_id: int) -> Optional[HostScan]:
    return session.execute(
        select(HostScan).where(
            HostScan.host_id == host_id, HostScan.id < before_scan_id, HostScan.status.in_(BASELINE_SCAN_STATUSES),
            HostScan.gate_reason.is_(None), HostScan.package_count.is_not(None),
        ).order_by(HostScan.id.desc()).limit(1)
    ).scalar_one_or_none()


def parse_stage_gate(
    snap: HostSnapshot, baseline_os_id: Optional[str], kept_count: int, baseline_count: Optional[int],
    min_ratio: float = 0.5, max_ratio: float = 2.0,
) -> Optional[str]:
    """Ayristirma asamasinin sanity gate'i. None = gecti, aksi halde partial nedeni."""
    if baseline_os_id and snap.os_id != baseline_os_id:
        return "os_family_changed"
    if baseline_count and baseline_count >= PACKAGE_RATIO_MIN_BASELINE:
        ratio = kept_count / baseline_count
        if ratio < min_ratio or ratio > max_ratio:
            return "package_count_out_of_range"
    return None


def _fail_scan(scan: HostScan, host: Host, error: str) -> str:
    scan.status, scan.error, scan.finished_at = "failed", error[:300], _now()
    host.last_collect_status, host.last_collect_error = "failed", error[:300]
    return "failed"


def process_collected(session: Session, scan: HostScan, host: Host, raw: bytes, cfg: HostCfg) -> str:
    """'collected' taramayi ayristirir -> SBOM + sayilar + imaj ornekleri. Sonuc: 'parsed' | 'failed'."""
    try:
        snap = parse_collector_output(raw)
    except CollectorError as exc:
        return _fail_scan(scan, host, f"collector_output_invalid: {exc}")
    baseline = _baseline_scan(session, host.id, scan.id)
    baseline_os = (baseline.details or {}).get("os_id") if baseline is not None else None
    host.os_id, host.os_version_id, host.os_pretty, host.kernel = snap.os_id, snap.os_version_id, snap.os_pretty, snap.kernel
    host.collector_version = snap.collector_version
    base_details = {
        "os_id": snap.os_id, "os_version_id": snap.os_version_id, "kernel": snap.kernel,
        "collector_version": snap.collector_version, "invalid_lines": snap.invalid_lines,
        "runtime": snap.runtime, "image_status": snap.image_status, "containers": len(snap.containers),
        "raw_sha256": hashlib.sha256(raw).hexdigest(), **(scan.details or {}),
        "unsupported_runtime": unsupported_runtime_reason(snap),
    }
    now = _now()
    if trivy_os_for(snap) is None:
        # Paket eslestirmesi yok ('taranamayan != temiz'); calisan imaj envanteri yine kaydedilir.
        update_instances(session, host, snap, False, now)
        scan.package_count, scan.details = len(snap.packages), base_details
        return _fail_scan(scan, host, "os_unsupported")
    mark_third_party(snap)
    kept, ignored = filter_kernel_packages(snap)
    third = [p for p in kept if p.third_party]
    assessed = [p for p in kept if not p.third_party]
    gate = parse_stage_gate(
        snap, baseline_os, len(kept), baseline.package_count if baseline is not None else None, cfg.min_ratio, cfg.max_ratio)
    update_instances(session, host, snap, gate is None, now)
    scan.package_count, scan.ignored_kernel_count, scan.third_party_count = len(kept), ignored, len(third)
    scan.third_party_packages = [{"name": p.name, "version": p.version[:80], "reason": p.third_party_reason} for p in third[:MAX_THIRD_PARTY_LISTED]]
    scan.sbom_gz = gzip.compress(build_host_sbom(snap, assessed))
    runtime, runtime_unassessed = runtime_components(third, snap.pkg_format)
    scan.gate_reason = gate
    scan.details = {**base_details, "assessed_packages": len(assessed), "partial_reasons": [gate] if gate else [],
                    "runtime_components": runtime, "runtime_unassessed": runtime_unassessed}
    blocked = rhel_blocked(snap.os_id, host.environment, cfg.rhel_validated)
    if blocked:
        scan.details = {**scan.details, "not_assessed": REASON_RHEL_NOT_VALIDATED}
    if cfg.dry_inventory or blocked:
        scan.status, scan.finished_at = "partial" if gate else "inventory", now
        host.last_collect_error = gate
    else:
        scan.status = "partial" if gate else "success"  # esleme asamasi nihai durumu belirler
    return "parsed"


def process_raw(session: Session, cfg: HostCfg, raw_id: int) -> Optional[HostScan]:
    """Bir `raw_collections` satirini isler. Donen: ayristirilmis (eslestirilebilir) tarama ya da None."""
    raw = session.get(RawCollection, raw_id)
    if raw is None or raw.processed_at is not None:
        return None
    job = session.get(CollectionJob, raw.job_id)
    host = session.get(Host, job.host_id) if job is not None else None
    payload, raw.payload, raw.processed_at = raw.payload, None, _now()
    if host is None:
        return None
    ok = raw.outcome == "ok" and payload is not None
    error = None if ok else (raw.outcome if raw.outcome != "ok" else "empty_output")
    initial = host.last_collect_at is None
    host.last_collect_at = raw.collected_at
    host.last_collect_status, host.last_collect_error = ("ok" if ok else "failed"), error
    if raw.executed:
        host.last_executed_at = raw.collected_at
    details = {"job_id": job.id, "duration_ms": raw.duration_ms,
               "trigger_reason": "manual" if job.reason == "manual" else ("initial" if initial else "scheduled")}
    scan = HostScan(host_id=host.id, status="collected" if ok else "collect_failed", error=error, raw_bytes=raw.payload_bytes,
                    details=details if ok else {**details, "detail": raw.detail}, started_at=raw.collected_at,
                    finished_at=None if ok else _now())
    session.add(scan)
    session.flush()
    if not ok:
        return None
    outcome = process_collected(session, scan, host, payload, cfg)
    session.add(AuditLog(
        actor_user_id=None, actor_username="orchestrator", action="host_inventory_processed", target_type="host",
        target_id=str(host.id),
        detail={"scan_id": scan.id, "job_id": job.id, "result": scan.status, "reason": scan.gate_reason or scan.error,
                "image_status": (scan.details or {}).get("image_status")},
    ))
    return scan if outcome == "parsed" else None


def _discard_raw(raw_id: int, reason: str) -> None:
    """Islenemeyen satir sonsuza dek yeniden denenmesin; host 'failed' gorunur, hicbir bulgu kapanmaz."""
    with session_scope() as session:
        raw = session.get(RawCollection, raw_id)
        if raw is None:
            return
        raw.payload, raw.processed_at, raw.detail = None, _now(), reason[:200]
        job = session.get(CollectionJob, raw.job_id)
        host = session.get(Host, job.host_id) if job is not None else None
        if host is not None:
            host.last_collect_at = host.last_executed_at = raw.collected_at
            host.last_collect_status, host.last_collect_error = "failed", reason[:300]


# --- 3. eslestirme --------------------------------------------------------------------------------


def _osv_go_fresh(session: Session, max_age_seconds: int) -> bool:
    latest = session.execute(
        select(func.max(AdvisoryMirrorSync.synced_at)).where(
            AdvisoryMirrorSync.source == "osv-Go", AdvisoryMirrorSync.succeeded.is_(True))
    ).scalar_one_or_none()
    return latest is not None and latest >= _now() - dt.timedelta(seconds=max_age_seconds)


def _match_runtime(session: Session, cfg: HostCfg, scan: HostScan, run_job: Any) -> tuple:
    """S5: (bulgular, motor saglikli mi, partial nedeni | None). Eslenecek paket yoksa motor 'saglikli'
    sayilir: kaldirilmis runtime paketinin bulgulari kapanabilmelidir."""
    components = (scan.details or {}).get("runtime_components") or []
    if not components:
        return [], True, None
    try:
        result = run_job(
            cfg.staging_dir,
            WorkerJob(job_id=hashlib.sha1(f"rt{scan.id}".encode()).hexdigest()[:16], job_kind="osv_scan",
                      input_filename="runtime.cdx.json"),
            build_runtime_sbom(components), 150,
        )
        if result.exit_code not in (0, 1):
            raise ValueError(f"osv_exit_{result.exit_code}: {result.stderr_tail[-150:]}")
        vulns = parse_runtime_matches(parse_osv_output(result.stdout), components)
    except (RuntimeError, ValueError, OSError) as exc:
        scan.details = {**(scan.details or {}), "runtime_error": str(exc)[:200]}
        return [], False, "runtime_match_failed"
    if not _osv_go_fresh(session, cfg.advisory_max_age_seconds):
        return vulns, False, "osv_go_db_stale"
    return vulns, True, None


def match_host_scan(session: Session, cfg: HostCfg, scan: HostScan, host: Host, db: DbInfo, run_job: Any = run_worker_job) -> str:
    """Saklanan SBOM'u eslestir ve bulgulari yaz. Donen: 'success' | 'partial' | 'failed' | 'blocked' (RHEL kapisi:
    hicbir bulgu yazilmaz ya da kapanmaz)."""
    if rhel_blocked((scan.details or {}).get("os_id"), host.environment, cfg.rhel_validated):
        return "blocked"
    run = ScanRun(run_type="host_scan", repo_id=None, status="failed", scanner_name="trivy", advisory_db_as_of=db.updated_at,
                  details={"host_id": host.id, "scan_id": scan.id, "db_version": db.version,
                           "trigger_reason": "database_update" if scan.last_matched_at and scan.last_match_db_as_of != db.updated_at
                           else (scan.details or {}).get("trigger_reason", "legacy")}, started_at=_now())
    session.add(run)
    session.flush()
    os_id = (scan.details or {}).get("os_id")
    expected_family = {"debian": "debian", "ubuntu": "ubuntu", "rhel": "redhat"}.get(os_id or "")
    engines = EngineSettings(
        cfg.grype_enabled, current_grype_db(cfg.grype_db_root) if cfg.grype_enabled else None, cfg.grype_db_max_age_seconds)
    try:
        sbom = gzip.decompress(scan.sbom_gz or b"")
        matched = match_inventory(
            cfg.staging_dir, sbom, db, cfg.db_max_age_seconds, engines, run_job, f"h{host.id}|{scan.id}", expected_family)
    except (RuntimeError, ValueError, OSError, EOFError) as exc:
        run.status, run.error, run.finished_at = "failed", str(exc)[:300], _now()
        scan.details = {**(scan.details or {}), "match_error": str(exc)[:200]}
        scan.last_matched_at = _now()
        return "failed"

    report = matched.report
    reasons: List[str] = []
    if scan.gate_reason:
        reasons.append(scan.gate_reason)
    assessed = (scan.details or {}).get("assessed_packages") or 0
    if assessed > 0 and report.result_count == 0:
        reasons.append("empty_results_for_nonempty_inventory")
    if expected_family and report.os_family and report.os_family != expected_family:
        reasons.append("os_family_mismatch")
    reasons += matched.reasons

    runtime_vulns, runtime_ok, runtime_reason = _match_runtime(session, cfg, scan, run_job)
    if runtime_reason:
        reasons.append(runtime_reason)
    engines_ok = set(matched.engines_ok) | ({RUNTIME_ENGINE} if runtime_ok else set())
    unassessed = {u["package"] for u in (scan.details or {}).get("runtime_unassessed") or []}
    vulns = group_by_source(matched.vulns, matched.index) + runtime_vulns

    is_baseline = not session.execute(select(HostFinding.id).where(HostFinding.host_id == host.id).limit(1)).first()
    ok = not reasons
    stats, _created = ingest_host_findings(
        session, host.id, run.id, ok, vulns, is_baseline, fix_fn=host_fix_fn(os_id), engines_ok=engines_ok,
        protected=unassessed,
    )
    status = "success" if ok else "partial"
    run.status, run.finished_at = status, _now()
    run.details = {**(run.details or {}), **matched.details, "findings": len(vulns), "created": stats.created,
                   "resolved": stats.resolved, "reopened": stats.reopened, "partial_reasons": reasons,
                   "engines_ok": sorted(engines_ok)}
    scan.status, scan.finished_at, scan.last_matched_at, scan.last_match_db_as_of = status, _now(), _now(), db.updated_at
    scan.details = {**(scan.details or {}), "partial_reasons": reasons, "engines_ok": sorted(engines_ok)}
    host.eosl = report.eosl
    host.last_collect_error = None if ok else ";".join(reasons)[:300]
    if ok:
        host.last_success_scan_at = _now()
    return status


def hosts_needing_rematch(session: Session, db: DbInfo, interval_hours: float, rhel_validated: bool = False, *, only_new: bool = False) -> List[int]:
    """Her host'un EN SON SBOM'lu taramasi: yeni DB / eski eslestirme / eslestirilmemis -> eslestir (SSH'siz)."""
    cutoff = _now() - dt.timedelta(hours=interval_hours)
    out: List[int] = []
    for host_id, environment in session.execute(select(Host.id, Host.environment).where(Host.enabled.is_(True))).all():
        scan = session.execute(
            select(HostScan).where(HostScan.host_id == host_id, HostScan.sbom_gz.is_not(None), HostScan.status.in_(BASELINE_SCAN_STATUSES))
            .order_by(HostScan.id.desc()).limit(1)
        ).scalar_one_or_none()
        if scan is None or rhel_blocked((scan.details or {}).get("os_id"), environment, rhel_validated):
            continue
        if scan.last_matched_at is None or (not only_new and (
                scan.last_match_db_as_of != db.updated_at or scan.last_matched_at < cutoff)):
            out.append(scan.id)
    return out


def purge_old_inventories(session: Session, keep: int) -> int:
    """Host basina son `keep` taramanin SBOM'u saklanir (taban karsilastirmasi sayilari kullanir, SBOM'u degil)."""
    n = 0
    for host_id in session.execute(select(Host.id)).scalars().all():
        rows = session.execute(
            select(HostScan.id).where(HostScan.host_id == host_id, HostScan.sbom_gz.is_not(None)).order_by(HostScan.id.desc())
        ).scalars().all()
        for old_id in rows[keep:]:
            session.get(HostScan, old_id).sbom_gz = None
            n += 1
    return n


def run_host_cycle(cfg: HostCfg, run_job: Any = run_worker_job, reg: Any = registry_mod) -> Dict[str, Any]:
    """Tam dongu (her adim ayri transaction)."""
    summary: Dict[str, Any] = {"mode": "inventory" if cfg.dry_inventory else "scan", "parsed": 0, "failed": 0}
    now = _now()
    with session_scope() as session:
        summary["reaped"] = reap_stale_jobs(session, cfg, now)
        summary["cancelled"] = cancel_orphan_jobs(session, now)
    with session_scope() as session:
        pending = session.execute(
            select(RawCollection.id).where(RawCollection.processed_at.is_(None)).order_by(RawCollection.id).limit(200)
        ).scalars().all()
    for raw_id in pending:
        try:
            with session_scope() as session:
                scan = process_raw(session, cfg, raw_id)
            summary["parsed" if scan is not None else "failed"] += 1
        except Exception:  # noqa: BLE001 -- tek bozuk satir donguyu kilitlemesin
            LOG.exception("Ham toplama islenemedi: raw_id=%s", raw_id)
            _discard_raw(raw_id, "processing_error")
            summary["failed"] += 1
    with session_scope() as session:  # islemeden SONRA zamanla (ayni turda yeni vade hesaplansin)
        summary["scheduled"] = schedule_jobs(session, cfg, _now())
    with session_scope() as session:
        summary["image_origins"] = check_origins(session, cfg.allowlist, cfg.image_checks_per_cycle, cfg.docker_config_dir, reg)
    if not cfg.dry_inventory:
        match = {"success": 0, "partial": 0, "failed": 0}
        db = current_db(cfg.db_root)
        if db is None:
            summary["match_skipped"] = "trivy_db_missing"
        else:
            with session_scope() as session:
                todo = hosts_needing_rematch(session, db, cfg.match_interval_hours, cfg.rhel_validated, only_new=True)
            for scan_id in todo:
                with session_scope() as session:
                    scan = session.get(HostScan, scan_id)
                    if scan is None or scan.sbom_gz is None:
                        continue
                    host = session.get(Host, scan.host_id)
                    outcome = match_host_scan(session, cfg, scan, host, db, run_job)
                    match[outcome] = match.get(outcome, 0) + 1
        summary["match"] = match
        with session_scope() as session:
            summary["enrich"] = enrich_asset_findings(session, HostFinding, HostFindingEvent)
    with session_scope() as session:
        summary["purged"] = purge_old_inventories(session, cfg.keep_scans)
    return summary
