"""Orchestrator API and background jobs.

The daily repository cycle checks for new commits and rematches the current inventory.
The claim loop handles individual scans. Mirror downloads and notifications run independently.
"""

from __future__ import annotations

import datetime as dt
import logging
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from core.config import Settings, load_settings
from core.db import init_engine, session_scope
from core.access import Audience, extra_recipients, owner_recipients
from core.daily_digest import make_digest_options
from core.enrichment import enrich_findings
from core.infra_notifications import notify_infra, notify_sca_fix_published
from core import diagnostics
from core.logging_setup import configure_logging
from core.metrics import (
    GITHUB_RATE_LIMIT_REMAINING,
    JOB_DURATION_SECONDS,
    JOBS_CLAIMED_TOTAL,
    JOBS_COMPLETED_TOTAL,
    LAST_SUCCESSFUL_CYCLE_TIMESTAMP,
    QUEUE_LENGTH,
)
from core.backup_crypto import InvalidToken, decrypt_bytes, encrypt_bytes, load_fernet_key
from core.models import (
    AuditLog,
    DEFAULT_REF, ComponentSnapshot, Finding, GithubConnection, Job, ManifestDependency, Repository, RepoCredential,
    RepoOnboardingRequest, ScanRun, SystemHeartbeat, Image, ImageInstance, RepoImageRef,
)
from core.notifications import (
    CHANNEL_EMAIL,
    EVENT_DAILY_DIGEST,
    SmtpSettings,
    TeamsSettings,
    effective_smtp,
    parse_domains,
    record_and_maybe_send,
    record_and_maybe_send_teams,
    smtp_configured,
    split_recipients,
)
from core.scan_plan import IMAGE_BEAT, due_slot, image_plan
from core.repo_cycle import cycle_status, cycle_summary, engine_result, in_daily_scope
from core.repo_scan_policy import (
    SCHEDULED_CHECK_BEAT, effective_repo_scan_policy, scheduled_check_due,
)
from core.schedule import digest_due_after_hours, effective_digest_interval_hours, effective_scan_schedule
from core.settings_store import (
    effective_panel_url,
    DEFAULT_DIGEST_SCHEDULE,
    DEFAULT_GITHUB,
    DEFAULT_NOTIFICATIONS,
    DIGEST_SCHEDULE_KEY,
    GITHUB_KEY,
    NOTIFICATIONS_KEY,
    SMTP_KEY,
    TEAMS_KEY,
    get_setting,
    kev_alert_cutoff,
    notification_rules,
)
from core.update_check import (
    RESULT_CURRENT, RESULT_FAILED, RESULT_UPDATED, STATUS_DONE, STATUS_PENDING, STATUS_RUNNING, save_state,
    update_state,
)
from core.owner_assignment import (
    OWNER_SYNC_REQUEST_KEY, run_auto_assignment, save_sync_state, sync_state,
)
from orchestrator.owner_sync import BATCH_PER_RUN as OWNER_BATCH, sync_contributors
from orchestrator.canary import record_canary_result, run_canary
from orchestrator.connections import connection_poll_batches, connections_due, sync_connection
from orchestrator.discovery import (
    fetch_repository_by_name,
    list_installation_repositories,
    upsert_repositories,
    upsert_single_repository,
)
from orchestrator.extraction import extract_repository
from orchestrator.hosts import HostCfg, run_host_cycle
from orchestrator.image_refs import sync_repo_image_refs_from_github
from orchestrator.images import ImageCfg, run_image_cycle
from orchestrator.github_auth import GitHubAppAuth, load_private_key, resolve_auth_for_repo
from orchestrator.jobs import (
    build_idempotency_key,
    claim_next_job,
    complete_job,
    count_pending_jobs,
    enqueue_job,
    fail_job,
)
from orchestrator.manifest_match import run_manifest_match
from orchestrator.matching import current_ecosystems, is_advisory_data_fresh, run_daily_match, run_immediate_match
from orchestrator.mirror import apply_mirror_result, sync_epss, sync_kev, sync_osv_ecosystem_db
from orchestrator.refs import list_candidate_refs, mark_ref_scanned, parse_patterns, sync_repo_refs
from orchestrator.secret_scan import scan_repository_secrets
from orchestrator.sync import EmptyRepositoryError, sync_repository_head
from orchestrator.triggers import consume_triggers_and_enqueue, poll_head_shas, record_trigger
from orchestrator.grype_db import current_grype_db, sync_grype_db
from orchestrator.trivy_db import current_db, sync_trivy_db

LOG = logging.getLogger(__name__)

settings: Settings = load_settings()
configure_logging("orchestrator", settings.log_level)

# master_prompt.md 3.3: gunluk tam eslestirmede taranacak ekosistemler.
OSV_ECOSYSTEMS = ["npm", "PyPI", "Go", "crates.io", "Packagist", "Maven", "NuGet", "RubyGems"]

_auth: Optional[GitHubAppAuth] = None
if settings.github_app_id and settings.github_app_installation_id and settings.github_app_private_key_path:
    try:
        _auth = GitHubAppAuth(
            api_base_url=settings.github_api_base_url,
            app_id=settings.github_app_id,
            installation_id=settings.github_app_installation_id,
            private_key_pem=load_private_key(settings.github_app_private_key_path),
        )
        LOG.info("GitHub App kimligi yuklendi (installation_id=%s)", settings.github_app_installation_id)
    except OSError:
        LOG.warning("GITHUB_APP_PRIVATE_KEY_PATH okunamadi; discovery/sync devre disi kalacak")
else:
    LOG.warning("GitHub App kimlik bilgileri eksik; discovery/sync devre disi (sadece iskelet/healthcheck calisir)")

_stop_event = threading.Event()
_osv_binary_path = "/usr/local/bin/osv-scanner"  # worker konteynerinde; orchestrator bunu CALISTIRMAZ, sadece yol bilgisini jobs.py'ye iletir


def _write_heartbeat(session: Any, component: str, detail: Optional[Dict[str, Any]] = None,
                     *, at: Optional[dt.datetime] = None) -> None:
    now = at or dt.datetime.now(dt.timezone.utc)
    stmt = (
        pg_insert(SystemHeartbeat)
        .values(component=component, last_success_at=now, detail=detail or {})
        .on_conflict_do_update(index_elements=[SystemHeartbeat.component], set_={"last_success_at": now, "detail": detail or {}})
    )
    session.execute(stmt)


def _get_heartbeat_age_seconds(session: Any, component: str) -> Optional[float]:
    row = session.execute(text("SELECT last_success_at FROM system_heartbeats WHERE component=:c"), {"c": component}).first()
    if row is None:
        return None
    return (dt.datetime.now(dt.timezone.utc) - row[0]).total_seconds()


def _repo_has_any_finding(session: Any, repo_id: int, ref: str = DEFAULT_REF) -> bool:
    return session.execute(
        select(Finding.id).where(Finding.repo_id == repo_id, Finding.ref == ref).limit(1)
    ).first() is not None


def _resolve_github_base_url(session: Any) -> str:
    """Ayarlar sayfasindan girilmis GHE adresi varsa onu, yoksa env varsayilanini
    doner. NOT: GHE'ye gecis App kimligini de (app id/installation id/private key,
    hepsi env) degistirir -- bu fonksiyon yalnizca adresi cozer."""
    gh = {**DEFAULT_GITHUB, **(get_setting(session, GITHUB_KEY) or {})}
    url = (gh.get("api_base_url") or "").strip().rstrip("/")
    return url or settings.github_api_base_url


def _github_base_url(session: Any) -> str:
    """`_resolve_github_base_url` + varsa paylasilan `_auth` (GitHubAppAuth) nesnesini
    AYNI adrese senkronlar -- aksi halde token baska bir host icin alinmis olurdu."""
    base_url = _resolve_github_base_url(session)
    if isinstance(_auth, GitHubAppAuth):
        _auth.update_api_base_url(base_url)
    return base_url


# Panel "Tarama plani" sayfasindan ayarlanan periyotlar (core/schedule.py): DB degeri varsa o, yoksa env.
# Her dongu turunda yeniden okunur -- degisiklik yeniden baslatma gerektirmez.
def _schedule_hours(session: Any, key: str) -> float:
    return effective_scan_schedule(session, settings)[key].hours


def _image_cycle_interval_hours(session: Any) -> float:
    return _schedule_hours(session, "image_cycle_interval_hours")


def _advisory_db_sync_interval_hours(session: Any) -> float:
    return _schedule_hours(session, "advisory_db_sync_interval_hours")


def _mirror_sync_interval_hours(session: Any) -> float:
    return _schedule_hours(session, "mirror_sync_interval_hours")


def _resolve_digest_schedule(session: Any) -> dict:
    return {**DEFAULT_DIGEST_SCHEDULE, **(get_setting(session, DIGEST_SCHEDULE_KEY) or {})}


def _digest_interval_hours(session: Any) -> float:
    return effective_digest_interval_hours(session, settings)[0]


def _digest_due_after_hours(session: Any) -> float:
    """Dongu esigi (kural: core/schedule.py::digest_due_after_hours)."""
    send_hour = _resolve_digest_schedule(session).get("send_hour_utc")
    row = session.execute(
        text("SELECT last_success_at FROM system_heartbeats WHERE component='daily_digest'")).first()
    return digest_due_after_hours(_digest_interval_hours(session), send_hour, row[0] if row else None)


def _build_notification_config(session: Any) -> tuple[Optional[SmtpSettings], Audience]:
    """master_prompt.md 5: 'SMTP sunucu parametreleri sunucu config'inde
    kalir' (core.config/env, BURADA) + 'kanallar admin tarafindan acilip
    kapatilir' (core.models.Setting, app/routes_settings.py'den yazilir).
    Ikisi de yoksa (varsayilan) bildirim gonderimi TAMAMEN devre disi --
    core.notifications.record_and_maybe_send zaten None/bos ile no-op."""
    notif = get_setting(session, NOTIFICATIONS_KEY, default={}) or {}
    if not notif.get("email_enabled"):
        return None, []
    smtp_settings = effective_smtp(settings, get_setting(session, SMTP_KEY, default={}))
    if smtp_settings is None:
        return None, []
    domains = parse_domains(settings.smtp_allowed_recipient_domains)
    recipients, rejected = split_recipients([r for r in notif.get("recipients", []) if r], domains)
    if rejected:
        LOG.warning(
            "%d e-posta alicisi SMTP_ALLOWED_RECIPIENT_DOMAINS disinda: gonderilmeyecek", len(rejected))
    # Ek alicilar yalniz hesabi olmayan adreslerdir: hesaba ait adres buradan cikar (yonetici kendi tercihiyle
    # her seyi, goruntuleyici yalniz kendi kaynaklarini alir -- core/access.py, 2026-12-28).
    extras = extra_recipients(session, recipients)
    if len(extras) != len(recipients):
        LOG.info("%d ek alici bir hesaba ait: hesabin kendi tercihiyle gonderilecek", len(recipients) - len(extras))
    recipients = Audience(extras, owner_recipients(session, domains))
    if not recipients:
        return None, []
    smtp_settings.events = {**DEFAULT_NOTIFICATIONS["events"], **(notif.get("events") or {})}
    rules = notification_rules(session)
    smtp_settings.scope, smtp_settings.email_format = rules["scope"], rules["email_format"]
    return smtp_settings, recipients


def _build_teams_config(session: Any) -> Optional[TeamsSettings]:
    """master_prompt.md 5 / docs/THREAT_MODEL.md 9: webhook URL'si panelden
    (DB, SIFRELI) girilir -- SMTP'nin aksine sunucu config'inde degil.
    Sifreleme anahtari (dosya yolu) env'den okunur, DB'ye asla duz metin
    yazilmaz (bkz. app/routes_settings.py, core/backup_crypto.py)."""
    teams = get_setting(session, TEAMS_KEY, default={}) or {}
    if not teams.get("enabled"):
        return None
    encrypted = teams.get("webhook_url_encrypted")
    if not encrypted or not settings.teams_encryption_key_path:
        return None
    try:
        key = load_fernet_key(settings.teams_encryption_key_path)
        webhook_url = decrypt_bytes(encrypted.encode("ascii"), key).decode("utf-8")
    except (OSError, InvalidToken):
        LOG.error("Teams webhook URL'si cozulemedi, bildirim bu dongu icin devre disi")
        return None
    return TeamsSettings(webhook_url=webhook_url, events=teams.get("events") or {},
                         scope=notification_rules(session)["scope"])


_repo_token_key_missing_logged = False


def _repo_token_fernet_key() -> Optional[bytes]:
    """Teams webhook anahtari (_build_teams_config) ile AYNI desen: her
    cagrida diskten taze okunur (Docker secret dosyasi degismedikce ucuz,
    servis yeniden baslatilmadan anahtar rotasyonunu da destekler)."""
    if not settings.repo_token_encryption_key_path:
        return None
    try:
        return load_fernet_key(settings.repo_token_encryption_key_path)
    except FileNotFoundError:
        # Compose varsayilan yolu her zaman verir; "+ Proje Ekle" kullanilmiyorsa dosya yoktur (dakikada bir
        # ERROR gercek hatalari gizliyordu). Bir kez uyarilir.
        global _repo_token_key_missing_logged
        if not _repo_token_key_missing_logged:
            LOG.warning("Repo token anahtari yok (%s): panelden token ile eklenen repolar taranamaz",
                        settings.repo_token_encryption_key_path)
            _repo_token_key_missing_logged = True
        return None
    except OSError:
        LOG.error("REPO_TOKEN_ENCRYPTION_KEY_PATH okunamadi: %s", settings.repo_token_encryption_key_path)
        return None


def _process_repo_check_job(job: Job) -> None:
    """Hat A (degisim tespiti + envanter) + anlik Hat B (S2) -- master_prompt.md 3.2/3.3."""
    staging_dir = Path(settings.staging_dir)

    with session_scope() as session:
        repo = session.get(Repository, job.repo_id)
        if repo is None:
            raise RuntimeError(f"repositories tablosunda bulunamadi: repo_id={job.repo_id}")

        # Savunma katmani: tetikleyici, haric tutma ayarindan ONCE kuyruga
        # girmis olabilir (ör. elle tetikleme + ayni anda admin'in haric
        # tutmasi) -- is burada da tekrar kontrol edilir (madde 6 A3/A10).
        if repo.scan_excluded:
            LOG.info("Repo %s tarama politikasiyla haric, is atlaniyor", repo.full_name)
            complete_job(session, job.id)
            return
        # Pasif repo (App kurulumunda / baglanti seciminde artik yok): kuyrukta kalmis is taranmaz.
        if not repo.is_active:
            LOG.info("Repo %s pasif, is atlaniyor", repo.full_name)
            complete_job(session, job.id)
            return

        # Faz 1 (panelden GitHub token ile repo ekleme, hibrit model): her
        # repo kendi dogru kimlik bilgisiyle taranir -- App'ten kesfedilenler
        # icin mevcut davranis BIT-BIT AYNI kalir (bkz. orchestrator/github_auth.py
        # resolve_auth_for_repo).
        auth = resolve_auth_for_repo(session, repo, _auth, _repo_token_fernet_key())
        # Elle "Simdi tara": yeni commit olmasa da taranir (orchestrator/triggers.py consume_triggers_and_enqueue).
        force = bool((job.payload or {}).get("force"))

        reason = "manual" if force else ("scheduled" if repo.last_seen_sha else "initial")
        try:
            changed = sync_repository_head(_github_base_url(session), auth, repo)
        except EmptyRepositoryError:
            LOG.info("Repo %s henuz commit icermiyor, atlaniyor", repo.full_name)
            complete_job(session, job.id)
            return

        if not changed and not force:
            complete_job(session, job.id)
            return

        _extract_and_match(session, repo, auth, DEFAULT_REF, force=force, reason=reason)
        # Standart tarama (2026-12-11): repo nasil eklenmis olursa olsun bagimlilik taramasinin ardindan secret
        # taramasi da yapilir. Ayri is: uzun suren ilk klon bagimlilik sonuclarini bekletmesin / geri almasin.
        _enqueue_secret_scan(session, repo, reason)
        complete_job(session, job.id)


def _enqueue_secret_scan(session: Any, repo: Repository, reason: str) -> None:
    if not settings.secret_scan_enabled:
        return
    manual = reason == "manual"
    discriminator = repo.last_seen_sha or "none"
    if manual:
        discriminator += f":manual:{int(time.time())}"
    # Oncelik (kucuk = once): elle istek bekletilmez; otomatik secret taramalari ise toplu eklenen repolarin
    # bagimlilik taramalarindan (100) SONRA gelir -- uzun ilk klonlar o sonuclari geciktirmesin.
    enqueue_job(session, "secret_scan", build_idempotency_key("secret_scan", repo.github_repo_id, discriminator),
                repo_id=repo.github_repo_id, priority=60 if manual else 150, payload={"trigger_reason": reason})


def _process_secret_scan_job(job: Job) -> None:
    """Gitleaks ile git gecmisi taramasi (kalici bare mirror; ilk tarama tum gecmis, sonrakiler yalniz yeni
    commit'ler -- bkz. orchestrator/secret_scan.py). Hata (klon/zaman asimi/worker) basarisiz bir tarama kaydi
    olarak yazilir; is yeniden denenmez (bir sonraki commit'te yeniden calisir)."""
    with session_scope() as session:
        repo = session.get(Repository, job.repo_id)
        if repo is None or repo.scan_excluded or not repo.is_active or not settings.secret_scan_enabled:
            complete_job(session, job.id)
            return
        auth = resolve_auth_for_repo(session, repo, _auth, _repo_token_fernet_key())
        smtp_settings, notify_recipients = _build_notification_config(session)
        teams_settings = _build_teams_config(session)
        run = scan_repository_secrets(
            session, Path(settings.staging_dir), Path(settings.git_mirrors_dir), _github_base_url(session), auth, repo,
            settings.gitleaks_version, smtp_settings=smtp_settings, notify_recipients=notify_recipients,
            teams_settings=teams_settings,
        )
        run.details = {**(run.details or {}), "trigger_reason": (job.payload or {}).get("trigger_reason", "legacy")}
        if run.status != "success":
            LOG.warning("Secret taramasi basarisiz: %s (%s)", repo.full_name, run.error)
        complete_job(session, job.id)


def _extract_and_match(session: Any, repo: Repository, auth: Any, ref: str, commit_sha: Optional[str] = None,
                       force: bool = False, reason: str = "scheduled") -> None:
    """Bir (repo, ref) icin Hat A + anlik Hat B. Varsayilan dal ve R2 ek
    ref'leri AYNI yolu kullanir; ilk tarama (o ref'te hic bulgu yok) baseline'dir.
    `force`: degismeyen lockfile'lar da en guncel zafiyet verisiyle yeniden eslestirilir (elle tarama)."""
    staging_dir = Path(settings.staging_dir)
    is_baseline = not _repo_has_any_finding(session, repo.github_repo_id, ref)
    scan_run, changed_contents = extract_repository(
        session, _github_base_url(session), auth, staging_dir, repo, ref=ref, commit_sha=commit_sha,
        collect_image_refs=settings.image_scan_enabled, force=force,
    )
    scan_run.details = {**(scan_run.details or {}), "trigger_reason": reason}
    if scan_run.status in ("success", "partial") and changed_contents:
        db_fresh = is_advisory_data_fresh(
            session, settings.advisory_max_age_seconds, current_ecosystems(session, repo.github_repo_id)
        )
        smtp_settings, notify_recipients = _build_notification_config(session)
        teams_settings = _build_teams_config(session)
        for lockfile_path, (blob_sha, content) in changed_contents.items():
            match = run_immediate_match(
                session, staging_dir, _osv_binary_path, settings.db_cache_dir,
                repo_id=repo.github_repo_id, lockfile_path=lockfile_path,
                lockfile_blob_sha=blob_sha,
                lockfile_content=content, db_is_fresh=db_fresh, is_baseline=is_baseline,
                smtp_settings=smtp_settings, notify_recipients=notify_recipients,
                teams_settings=teams_settings, ref=ref,
            )
            match.details = {**(match.details or {}), "trigger_reason": reason}


def _process_ref_check_job(job: Job) -> None:
    """R2: bir repo'nun ek branch/tag'lerini listeler, yeni/degisen olanlari
    tarar. Varsayilan config'te (kalip yok, tag 0) hic GitHub cagrisi yapmaz."""
    patterns = parse_patterns(settings.extra_refs_branch_patterns)
    with session_scope() as session:
        repo = session.get(Repository, job.repo_id)
        if repo is None or repo.scan_excluded or not (patterns or settings.extra_refs_last_tags > 0):
            complete_job(session, job.id)
            return
        auth = resolve_auth_for_repo(session, repo, _auth, _repo_token_fernet_key())
        candidates = list_candidate_refs(
            _github_base_url(session), auth, repo, patterns, settings.extra_refs_last_tags,
            settings.extra_refs_max_per_repo,
        )
        to_scan = sync_repo_refs(session, repo.github_repo_id, candidates)
        for info in to_scan:
            try:
                _extract_and_match(session, repo, auth, info.ref, commit_sha=info.sha)
                mark_ref_scanned(session, repo.github_repo_id, info.ref, info.sha)
            except Exception:  # noqa: BLE001 - bir ref'in hatasi digerlerini ve varsayilan dali etkilemez
                LOG.exception("Ek ref taramasi basarisiz: %s %s", repo.full_name, info.ref)
        complete_job(session, job.id)


def _process_image_ref_sync_job(job: Job) -> None:
    """V3-2 D1 geri-doldurma: tam extraction yapmadan yalniz Dockerfile/compose referanslarini toplar."""
    with session_scope() as session:
        repo = session.get(Repository, job.repo_id)
        if repo is None or repo.scan_excluded or not settings.image_scan_enabled:
            complete_job(session, job.id)
            return
        auth = resolve_auth_for_repo(session, repo, _auth, _repo_token_fernet_key())
        sync_repo_image_refs_from_github(session, _github_base_url(session), auth, repo)
        complete_job(session, job.id)


def _claim_loop_tick() -> bool:
    with session_scope() as session:
        consume_triggers_and_enqueue(session, settings.debounce_window_seconds)
        job = claim_next_job(session, ["repo_check", "ref_check", "image_ref_sync", "secret_scan"],
                             settings.job_lock_duration_seconds, locked_by="orchestrator")

    processed = job is not None
    if job is not None:
        JOBS_CLAIMED_TOTAL.labels(job_type=job.job_type).inc()
        start = time.monotonic()
        try:
            if job.job_type == "ref_check":
                _process_ref_check_job(job)
            elif job.job_type == "image_ref_sync":
                _process_image_ref_sync_job(job)
            elif job.job_type == "secret_scan":
                _process_secret_scan_job(job)
            else:
                _process_repo_check_job(job)
            JOBS_COMPLETED_TOTAL.labels(job_type=job.job_type, status="done").inc()
        except Exception as exc:  # noqa: BLE001
            LOG.exception("Job %s basarisiz", job.id)
            with session_scope() as session:
                fail_job(session, job.id, str(exc))
            JOBS_COMPLETED_TOTAL.labels(job_type=job.job_type, status="failed").inc()
        finally:
            JOB_DURATION_SECONDS.labels(job_type=job.job_type).observe(time.monotonic() - start)

    with session_scope() as session:
        # detail: panel "Bildirimler" / "Tarama plani" sayfalari e-posta kanalinin gonderebilir olup olmadigini ve
        # otomatik commit yoklamasinin (GitHub App gerekir) calisip calismadigini buradan okur -- SMTP/App kimligi
        # app'e verilmez. Yalniz var/yok; adres/kimlik YAZILMAZ.
        _write_heartbeat(session, "orchestrator", {
            "smtp_configured": smtp_configured(settings, get_setting(session, SMTP_KEY, default={})),
            "github_app": _auth is not None,
        })
        QUEUE_LENGTH.labels(job_type="repo_check").set(count_pending_jobs(session, "repo_check"))
    LAST_SUCCESSFUL_CYCLE_TIMESTAMP.labels(component="orchestrator").set_to_current_time()
    return processed


def _claim_loop() -> None:
    LOG.info("Claim loop basladi")
    while not _stop_event.is_set():
        try:
            processed = _claim_loop_tick()
        except Exception:  # noqa: BLE001
            LOG.exception("Claim loop dongusunde beklenmeyen hata")
            processed = False
        _stop_event.wait(0 if processed else settings.claim_loop_interval_seconds)


_ONBOARDING_BATCH_LIMIT = 10


def _onboarding_error_message(exc: Exception) -> str:
    """Gelistiriciye/admin'e panelde gosterilecek ANLASILIR hata metni --
    ham exception metni degil (kural: "gelistiricilerin isini kolaylastir")."""
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        if status == 401:
            return "Token geçersiz veya süresi dolmuş."
        if status == 403:
            return "Token bu repoya erişemiyor -- fine-grained PAT'te Contents: Read-only izni verildiğinden emin olun."
        if status == 404:
            return "Repo bulunamadı -- isim/URL'i kontrol edin (özel bir repoysa token'ın erişimi olmayabilir)."
        return f"GitHub beklenmeyen bir hata döndü (HTTP {status})."
    if isinstance(exc, httpx.HTTPError):
        return "GitHub'a bağlanılamadı (ağ hatası) -- daha sonra tekrar denenecek."
    return "Beklenmeyen bir hata oluştu, sunucu loglarına bakın."


def _process_onboarding_requests() -> None:
    """Faz 1 (panelden GitHub token ile repo ekleme, hibrit model): admin'in
    /repositories sayfasindan birakip gittigi "owner/repo + PAT" isteklerini
    isler. `_auth` (GitHub App) yapilandirilmamis olsa BILE calisir -- bu yol
    App'ten BAGIMSIZ (kural: App olmadan da tek bir repo eklenebilmeli)."""
    key = _repo_token_fernet_key()
    with session_scope() as session:
        pending = session.execute(
            select(RepoOnboardingRequest).where(RepoOnboardingRequest.status == "pending").limit(_ONBOARDING_BATCH_LIMIT)
        ).scalars().all()
        for req in pending:
            if key is None:
                req.status = "failed"
                req.error_message = "Sunucuda REPO_TOKEN_ENCRYPTION_KEY_PATH yapılandırılmamış."
                continue
            try:
                token = decrypt_bytes(req.encrypted_token.encode("ascii"), key).decode("utf-8")
            except InvalidToken:
                req.status = "failed"
                req.error_message = "Kayıtlı token çözülemedi (şifreleme anahtarı değişmiş olabilir)."
                continue
            try:
                repo_json = fetch_repository_by_name(_resolve_github_base_url(session), token, req.owner, req.repo_name)
                github_repo_id = upsert_single_repository(session, repo_json, discovered_via="manual_pat")
                encrypted_token = encrypt_bytes(token.encode("utf-8"), key).decode("ascii")
                now = dt.datetime.now(dt.timezone.utc)
                cred_stmt = (
                    pg_insert(RepoCredential)
                    .values(
                        github_repo_id=github_repo_id, encrypted_token=encrypted_token,
                        added_by_user_id=req.requested_by_user_id, last_validated_at=now,
                    )
                    .on_conflict_do_update(
                        index_elements=[RepoCredential.github_repo_id],
                        set_={"encrypted_token": encrypted_token, "last_validated_at": now, "last_validation_error": None},
                    )
                )
                session.execute(cred_stmt)
                job_key = build_idempotency_key("repo_check", github_repo_id, "manual_onboarding")
                enqueue_job(session, "repo_check", job_key, repo_id=github_repo_id, priority=100)
                LOG.info("Panelden repo eklendi: %s/%s (github_repo_id=%s)", req.owner, req.repo_name, github_repo_id)
                session.delete(req)
            except Exception as exc:  # noqa: BLE001
                LOG.warning("Repo onboarding basarisiz: %s/%s (%s)", req.owner, req.repo_name, exc)
                req.status = "failed"
                req.error_message = _onboarding_error_message(exc)


# Panelden PAT ile eklenen repolar App'in toplu GraphQL yoklamasina giremez (App token'i o repoyu goremez):
# onlar icin her repo kendi token'iyla `repo_check` isine girer (HEAD degismediyse is ucuzdur, tek REST cagrisi).
# Bu olmadan PAT reposundaki duzeltme hic gorulmez ve kapanan acik ozette "Hala acik" kalirdi (2026-12-08).
def _poll_pat_repos(session: Any) -> List[int]:
    repo_ids = session.execute(
        select(Repository.github_repo_id)
        .join(RepoCredential, RepoCredential.github_repo_id == Repository.github_repo_id)
        .where(Repository.discovered_via == "manual_pat", Repository.is_active.is_(True),
               Repository.scan_excluded.is_(False))
    ).scalars().all()
    for repo_id in repo_ids:
        record_trigger(session, repo_id, source="poll", note="pat")
    return list(repo_ids)


def _trigger_changed(session: Any, repos: List[Repository], head_shas: Dict[int, str]) -> List[int]:
    # Missing GraphQL results need a per-repository check, just like a failed batch.
    changed = [r.github_repo_id for r in repos if not head_shas.get(r.github_repo_id)
               or head_shas[r.github_repo_id] != r.last_seen_sha]
    for repo_id in changed:
        record_trigger(session, repo_id, source="poll")
    return changed


def _poll_connection_repos(session: Any) -> tuple[List[int], List[int]]:
    """GitHub baglantilariyla eklenen repolar: baglanti basina toplu GraphQL HEAD sorgusu (300 repo ~6 istek).
    GraphQL basarisizsa (ör. token GraphQL'e izinli degil) o baglantinin repolari tek tek kontrol edilir.
    Donen: (siraya alinan repolar, ele alinan tum repolar)."""
    key = _repo_token_fernet_key()
    if key is None:
        return [], []
    base_url = _resolve_github_base_url(session)
    batches = connection_poll_batches(session, key)
    triggered: List[int] = []
    for conn_id, auth, repos in batches:
        try:
            triggered += _trigger_changed(session, repos, poll_head_shas(base_url, auth, repos))
        except Exception:  # noqa: BLE001 - bir baglantinin hatasi digerlerini durdurmamali
            LOG.warning("Baglanti #%s toplu HEAD sorgusu basarisiz; repolar tek tek kontrol edilecek", conn_id)
            for repo in repos:
                record_trigger(session, repo.github_repo_id, source="poll", note="connection-fallback")
            triggered += [repo.github_repo_id for repo in repos]
    return triggered, [repo.github_repo_id for _, _, repos in batches for repo in repos]


def _poll_app_repos(session: Any) -> tuple[List[int], List[int]]:
    """GitHub App kurulumunun repolari (App kimligi yoksa hicbir sey yapmaz). Donen: _poll_connection_repos gibi."""
    if _auth is None:
        return [], []
    # A3/A10 (master_prompt.md 6): tarama politikasiyla haric tutulan
    # repolar yoklama/tetikleme dongusune HIC girmez. Token/baglantiyla eklenen repolari App goremez.
    repos = session.execute(
        select(Repository).where(Repository.discovered_via == "github_app", Repository.is_active.is_(True),
                                 Repository.scan_excluded.is_(False))
    ).scalars().all()
    base_url = _github_base_url(session)
    if not repos:
        return [], []
    return _trigger_changed(session, repos, poll_head_shas(base_url, _auth, repos)), [r.github_repo_id for r in repos]


# Transaction lock shared by scheduled and user-requested database rematches.
_REPO_CYCLE_LOCK = 734191826


def _poll_tick(now: Optional[dt.datetime] = None) -> None:
    now = now or dt.datetime.now(dt.timezone.utc)
    with session_scope() as session:
        policy = effective_repo_scan_policy(session)
        if scheduled_check_due(policy, None, now):
            # Serialize the slot check and its durable result across orchestrator instances.
            with _job_locks["hat_b"]:
                if session.scalar(select(func.pg_try_advisory_xact_lock(_REPO_CYCLE_LOCK))):
                    beat = session.get(SystemHeartbeat, SCHEDULED_CHECK_BEAT)
                    if scheduled_check_due(policy, beat.last_success_at if beat else None, now):
                        _scheduled_cycle(session, now)
    _process_onboarding_requests()


def _scheduled_cycle(session: Any, now: dt.datetime) -> None:
    counts = dict(session.execute(
        select(Repository.discovered_via, func.count()).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False)
        ).group_by(Repository.discovered_via)
    ).all())
    queued: set = set()
    unchanged: set = set()  # commit'i okunan ve degismemis olan; siradakilerin sonucu kendi isinden belli olur
    errors = []
    for name, eligible in counts.items():
        try:
            with session.begin_nested():
                triggered, covered = [], []
                if name == "github_app":
                    triggered, covered = _poll_app_repos(session)
                elif name == "connection":
                    triggered, covered = _poll_connection_repos(session)
                elif name == "manual_pat" and _repo_token_fernet_key():
                    triggered = covered = _poll_pat_repos(session)
            queued.update(triggered)
            unchanged.update(set(covered) - set(triggered))
            if len(covered) < eligible:
                errors.append(name)
        except Exception:  # noqa: BLE001
            LOG.exception("Repo yoklamasi basarisiz (%s)", name)
            errors.append(name)
    try:
        with session.begin_nested():
            _enqueue_ref_checks(session, now)
    except Exception:  # noqa: BLE001
        LOG.exception("Ek dal kontrolu basarisiz")
        errors.append("ref_check")
    info = {"trigger_reason": "scheduled", "repos_eligible": sum(counts.values()), "queued": len(queued),
            "queued_repo_ids": sorted(queued), "unchanged_repo_ids": sorted(unchanged), "check_errors": errors, "interval_hours": effective_repo_scan_policy(session)["interval_hours"]}
    run = _full_match(session, info)
    # This beat records the attempt, even on failure. Health uses the separate success beat.
    _write_heartbeat(session, SCHEDULED_CHECK_BEAT, {"run_id": run.id, "status": run.status}, at=now)


# Connection discovery and manual requests are independent of the scan calendar.
CONNECTION_LOOP_SECONDS = 15


def _sync_github_connections(now: Optional[dt.datetime] = None) -> int:
    """Sirasi gelen baglantilari senkronlar. Donen: senkronlanan baglanti sayisi."""
    now = now or dt.datetime.now(dt.timezone.utc)
    key = _repo_token_fernet_key()
    with session_scope() as session:
        due_ids = [c.id for c in connections_due(session, settings.connection_sync_interval_hours, now)]
    for conn_id in due_ids:
        with session_scope() as session:
            conn = session.get(GithubConnection, conn_id)
            if conn is not None:
                sync_connection(session, conn, _resolve_github_base_url(session), key, now=now)
    return len(due_ids)


def _connection_loop() -> None:
    LOG.info("GitHub baglanti dongusu basladi (%ss)", CONNECTION_LOOP_SECONDS)
    while not _stop_event.is_set():
        try:
            _sync_github_connections()
        except Exception:  # noqa: BLE001
            LOG.exception("GitHub baglanti senkronu basarisiz")
        _stop_event.wait(CONNECTION_LOOP_SECONDS)


def _poll_loop() -> None:
    LOG.info("Gunluk repo kontrolu zamanlayicisi basladi")
    while not _stop_event.is_set():
        try:
            _poll_tick()
        except Exception:  # noqa: BLE001
            LOG.exception("Poll loop dongusunde beklenmeyen hata")
        _stop_event.wait(max(1, min(60, settings.poll_interval_seconds)))


def _send_daily_digest(
    session: Any, smtp_settings: Optional[SmtpSettings], notify_recipients: List[str],
    teams_settings: Optional[TeamsSettings] = None, *, force: bool = False, interval_hours: Optional[float] = None,
) -> None:
    """master_prompt.md 6: 'Bulgu basina mesaj yok, konsolide'. Icerik sade: kategori basina CVSS >= 7
    'Kapanan' / 'Hala acik' sayilari (core/digest.py). dedup_key=gun bazli -> ayni gun icin ikinci cagri
    idempotent ATLANIR; `force` (yalniz tools/send_daily_digest.py, sunum/deneme) anahtara zaman ekler.
    `interval_hours`: Zamanlayici araligi zaten okuduysa tekrar kullanilir."""
    if not (smtp_settings and notify_recipients) and not teams_settings:
        return
    now = dt.datetime.now(dt.timezone.utc)
    options = make_digest_options(session, settings, now, interval_hours=interval_hours)
    counts = options.counts(session)
    dedup_key = f"daily_digest:{now.date().isoformat()}"
    if force:
        dedup_key += f":manual:{now.strftime('%H%M%S%f')}"
    # Excel eki bildirim esigi ve yama kosulundan bagimsiz tum aciklari icerir (core/digest_report.py).
    # E-posta HTML + ayni icerikli duz metin;
    # Teams'e yalniz sayi giden metin.
    def send_email_digest(digest_counts_: dict, recipients: List[str], email_format: Optional[str] = None) -> dict:
        opts = options.with_format(email_format)
        attachments = opts.attachments(session, digest_counts_)
        digest_ = opts.render(digest_counts_)
        record_and_maybe_send(
            session, event_type=EVENT_DAILY_DIGEST, dedup_key=dedup_key, channel=CHANNEL_EMAIL,
            recipients=recipients, subject=digest_["subject"], body=digest_["body"], smtp_settings=smtp_settings,
            attachments=attachments, html=digest_["html"],
        )
        return digest_

    digest = None
    general = [r for r in notify_recipients or []]
    if smtp_settings and general:
        digest = send_email_digest(counts, general)
    # Hesap sahipleri: her biri kendi kapsamindaki ozeti alir -- yonetici tum kaynaklari, goruntuleyici YALNIZ
    # kendi kaynaklarini (ek alici listesinde de olan adres genel ozeti zaten aldi, tekrar gonderilmez).
    if smtp_settings and smtp_settings.wants(EVENT_DAILY_DIGEST):
        for owner in getattr(notify_recipients, "owners", ()):
            if owner.email in general or not owner.wants(EVENT_DAILY_DIGEST):
                continue
            try:
                with session.begin_nested():
                    owner_counts = options.counts(session, access=owner.scope)
                    send_email_digest(owner_counts, [owner.email], owner.digest_format)
            except Exception:  # noqa: BLE001 - bir sahibin ozeti digerlerini durdurmamali
                LOG.exception("Kaynak sahibi ozeti gonderilemedi: user=%s", owner.username)
    if digest is None:
        digest = options.render(counts, for_email=False)
    if teams_settings:
        # E-posta govdesi isim icerir; Teams'e AYRI, yalniz sayi iceren metin gider (docs/THREAT_MODEL.md 9).
        record_and_maybe_send_teams(
            session, event_type=EVENT_DAILY_DIGEST, dedup_key=dedup_key,
            title=digest["subject"], text=digest["teams"], teams_settings=teams_settings,
        )


# Ayni indirme/eslestirme isini periyodik dongu ile elle "Guncellemeleri denetle" (core/update_check.py) ayni anda
# calistirmasin: is basina kilit. Elle istek, suren periyodik isin bitmesini bekler.
_job_locks: Dict[str, threading.Lock] = {name: threading.Lock() for name in ("mirror", "trivy", "grype", "hat_b")}


def _last_checksums(sources: List[str]) -> Dict[str, Optional[str]]:
    """Kaynak -> son BASARILI senkronun icerik ozeti (elle denetimde "guncellendi mi" karari icin)."""
    from core.models import AdvisoryMirrorSync

    out: Dict[str, Optional[str]] = {}
    with session_scope() as session:
        for source in sources:
            out[source] = session.execute(
                select(AdvisoryMirrorSync.checksum).where(
                    AdvisoryMirrorSync.source == source, AdvisoryMirrorSync.succeeded.is_(True))
                .order_by(AdvisoryMirrorSync.synced_at.desc()).limit(1)
            ).scalar_one_or_none()
    return out


def _collect(collect: Optional[List[Dict[str, Any]]], result: Any, previous: Optional[str]) -> None:
    if collect is None:
        return
    if not result.succeeded:
        state = RESULT_FAILED
    elif result.checksum == "skipped_up_to_date" or (previous is not None and result.checksum == previous):
        state = RESULT_CURRENT
    else:
        state = RESULT_UPDATED
    collect.append({"source": result.source, "result": state, "error": (result.error or "")[:200] or None})


def _run_mirror_sync(collect: Optional[List[Dict[str, Any]]] = None) -> None:
    """V3 R3: mirror (OSV/KEV/EPSS) senkronu ARTIK kendi periyodunda ve
    kaynak basina AYRI transaction'da (PERF.md 1: eskiden tek ~3 dk'lik
    transaction). Sonunda KEV/EPSS zenginlestirmesi (V3-0 B1) tum acik
    bulgulara uygulanir -- yeni KEV eklemeleri/EPSS degisimleri burada yakalanir.
    `collect`: elle denetimde kaynak basina sonuc (updated/current/failed) buraya eklenir."""
    with _job_locks["mirror"]:
        previous = _last_checksums([f"osv-{e}" for e in OSV_ECOSYSTEMS] + ["kev", "epss"]) if collect is not None else {}
        for ecosystem in OSV_ECOSYSTEMS:
            result = sync_osv_ecosystem_db(Path(settings.db_cache_dir), ecosystem)
            with session_scope() as session:
                apply_mirror_result(session, result)
            _collect(collect, result, previous.get(result.source))
        for sync_fn in (sync_kev, sync_epss):
            result = sync_fn()
            with session_scope() as session:
                apply_mirror_result(session, result)
            _collect(collect, result, previous.get(result.source))
        with session_scope() as session:
            stats = enrich_findings(session)
            _write_heartbeat(session, "mirror_sync", stats)
        try:
            # Existing findings newly added to KEV: announce once per recipient (dedup keys make a second run a no-op).
            with session_scope() as session:
                smtp_settings, notify_recipients = _build_notification_config(session)
                notify_sca_fix_published(
                    session, smtp_settings, notify_recipients, _build_teams_config(session),
                    effective_panel_url(session, settings.panel_base_url), tz_name=settings.display_timezone)
        except Exception:  # noqa: BLE001
            LOG.exception("Repo bulgu bildirimleri islenemedi")


def _has_inventory(session: Any) -> bool:
    """Hat B'nin eslestirecegi guncel bir bilesen (lockfile) ya da manifest bagimliligi var mi."""
    for model in (ComponentSnapshot, ManifestDependency):
        if session.execute(select(model.id).where(model.is_current.is_(True), in_daily_scope(model)).limit(1)).first() is not None:
            return True
    return False


def _run_hat_b_full_match() -> None:
    """A requested database update does not consume the daily slot."""
    with _job_locks["hat_b"], session_scope() as session:
        session.execute(select(func.pg_advisory_xact_lock(_REPO_CYCLE_LOCK)))
        run = _full_match(session, {"trigger_reason": "database_update"})
        run_id, status = run.id, run.status
    if status != "success":
        raise RuntimeError(f"Repo eslestirmesi tamamlanamadi (#{run_id}, {status})")


def _full_match(session: Any, info: dict) -> ScanRun:
    try:
        with session.begin_nested():
            if _has_inventory(session):
                run = _match_inventory(session)
            else:
                run = ScanRun(run_type="daily_match", status="success",
                              details={**cycle_summary([]), "empty_inventory": True})
                session.add(run)
    except Exception:  # noqa: BLE001 - retain the failed attempt in history
        LOG.exception("Repo eslestirmesi basarisiz")
        run = ScanRun(run_type="daily_match", status="failed", error="repo_match_failed")
        session.add(run)
    if info.get("check_errors") and run.status == "success":
        run.status = "partial"
    run.details = {**(run.details or {}), **info}
    run.scanner_name = "repo-cycle"
    run.finished_at = dt.datetime.now(dt.timezone.utc)
    session.flush()
    if run.status == "success":
        _write_heartbeat(session, "hat_b")
    return run


def _match_inventory(session: Any) -> ScanRun:
    ecosystems = set(current_ecosystems(session))
    ecosystems.update(session.scalars(select(ManifestDependency.ecosystem)
                                      .where(ManifestDependency.is_current.is_(True), in_daily_scope(ManifestDependency)).distinct()))
    db_fresh = is_advisory_data_fresh(session, settings.advisory_max_age_seconds, ecosystems)
    smtp_settings, notify_recipients = _build_notification_config(session)
    teams_settings = _build_teams_config(session)
    run = run_daily_match(
        session, Path(settings.staging_dir), _osv_binary_path, settings.db_cache_dir, db_is_fresh=db_fresh,
        smtp_settings=smtp_settings, notify_recipients=notify_recipients, teams_settings=teams_settings,
    )
    engines = [engine_result(run)]
    try:
        with session.begin_nested():
            manifest, _stats = run_manifest_match(session, Path(settings.db_cache_dir), db_fresh, parent_id=run.id)
            result = engine_result(manifest)
    except Exception:  # noqa: BLE001
        LOG.exception("Manifest aralik eslestirmesi basarisiz")
        result = engine_result(ScanRun(scanner_name="manifest-range", status="failed"))
    engines.append(result)
    run.status = cycle_status(e["status"] for e in engines)
    if not db_fresh and run.status == "success":
        run.status = "needs_review"
    run.details = {**(run.details or {}), **cycle_summary(engines), "db_fresh": db_fresh}
    try:
        with session.begin_nested():
            notify_sca_fix_published(session, smtp_settings, notify_recipients, teams_settings,
                                     effective_panel_url(session, settings.panel_base_url),
                                     tz_name=settings.display_timezone)
    except Exception:  # noqa: BLE001
        LOG.exception("Yama yayimlandi bildirimleri islenemedi")
    return run


def _recent_trivy_attempt(session: Any, min_gap_seconds: int = 3600) -> bool:
    """Basarisiz indirmeler 1.8 GB'lik tekrar deneme firtinasi yaratmasin: son deneme (basarili/basarisiz) cok yeniyse atla."""
    from core.models import AdvisoryMirrorSync

    last = session.execute(select(func.max(AdvisoryMirrorSync.synced_at)).where(AdvisoryMirrorSync.source == "trivy-db")).scalar_one_or_none()
    return last is not None and (dt.datetime.now(dt.timezone.utc) - last).total_seconds() < min_gap_seconds


def _run_trivy_db_sync(min_gap_seconds: int = 3600, collect: Optional[List[Dict[str, Any]]] = None) -> None:
    """V3-2 D4: Trivy zafiyet DB'sini surumlu dizine indir (orchestrator); worker salt-okunur kullanir.
    Elle denetimde (`collect`) daha kisa bekleme araligi kullanilir ve sonuc listeye eklenir."""
    with _job_locks["trivy"]:
        _run_trivy_db_sync_locked(min_gap_seconds, collect)


def _run_trivy_db_sync_locked(min_gap_seconds: int, collect: Optional[List[Dict[str, Any]]]) -> None:
    with session_scope() as session:
        if _recent_trivy_attempt(session, min_gap_seconds):
            if collect is not None:
                collect.append({"source": "trivy-db", "result": RESULT_CURRENT, "error": None, "recent": True})
            return
    result = sync_trivy_db(settings.trivy_binary, Path(settings.trivy_db_dir), settings.trivy_db_repository)
    _collect(collect, result, None)
    with session_scope() as session:
        apply_mirror_result(session, result)
        if result.succeeded:
            info = current_db(Path(settings.trivy_db_dir))
            _write_heartbeat(session, "mirror_trivy", {
                "version": info.version if info else None,
                "updated_at": info.updated_at.isoformat() if info else None,
                "skipped": result.checksum == "skipped_up_to_date",
            })
        else:
            LOG.error("Trivy DB senkronu basarisiz: %s", result.error)


def _run_grype_db_sync(min_gap_seconds: int = 3600, collect: Optional[List[Dict[str, Any]]] = None) -> None:
    """K4: Grype DB'sini surumlu dizine indir (orchestrator); worker salt-okunur kullanir."""
    with _job_locks["grype"]:
        _run_grype_db_sync_locked(min_gap_seconds, collect)


def _run_grype_db_sync_locked(min_gap_seconds: int, collect: Optional[List[Dict[str, Any]]]) -> None:
    from core.models import AdvisoryMirrorSync

    with session_scope() as session:  # basarisiz indirme saatte birden sik denenmez
        last = session.execute(
            select(func.max(AdvisoryMirrorSync.synced_at)).where(AdvisoryMirrorSync.source == "grype-db")).scalar_one_or_none()
        if last is not None and (dt.datetime.now(dt.timezone.utc) - last).total_seconds() < min_gap_seconds:
            if collect is not None:
                collect.append({"source": "grype-db", "result": RESULT_CURRENT, "error": None, "recent": True})
            return
    root = Path(settings.grype_db_dir)
    result = sync_grype_db(settings.grype_binary, root, settings.grype_db_update_url)
    _collect(collect, result, None)
    with session_scope() as session:
        apply_mirror_result(session, result)
        if result.succeeded:
            info = current_grype_db(root)
            _write_heartbeat(session, "mirror_grype", {
                "version": info.version if info else None,
                "updated_at": info.updated_at.isoformat() if info else None,
                "skipped": result.checksum == "skipped_up_to_date",
            })
        else:
            LOG.error("Grype DB senkronu basarisiz: %s", result.error)


def _grype_db_loop() -> None:
    _interval_loop("Grype DB mirror", "mirror_grype", _advisory_db_sync_interval_hours, _run_grype_db_sync)


# Elle "Guncellemeleri denetle" (core/update_check.py): Trivy/Grype yalniz bu orchestrator onlari indiriyorsa.
_TRIVY_DB_ENABLED = settings.image_scan_enabled or (settings.host_scan_enabled and not settings.host_dry_inventory)
_MANUAL_DB_MIN_GAP_SECONDS = 120  # elle denetimde Trivy/Grype icin: az once denendiyse yeniden indirilmez


def _process_update_request(resume_running: bool = False) -> bool:
    """Bekleyen elle denetim istegi varsa calistirir. `resume_running`: orchestrator yeniden basladiysa yarim
    kalan ("running") istek de yeniden calistirilir. Donen: bir istek islendi mi."""
    now = dt.datetime.now(dt.timezone.utc)
    with session_scope() as session:
        state = update_state(session)
        status = state.get("status")
        if status != STATUS_PENDING and not (resume_running and status == STATUS_RUNNING):
            return False
        state.update(status=STATUS_RUNNING, started_at=now, results=[], error=None, rematched=False)
        save_state(session, state)
    LOG.info("Elle veritabani denetimi basladi (isteyen: %s)", state.get("requested_by"))
    results: List[Dict[str, Any]] = []
    error: Optional[str] = None
    rematched = False
    try:
        _run_mirror_sync(collect=results)
        if _TRIVY_DB_ENABLED:
            _run_trivy_db_sync(_MANUAL_DB_MIN_GAP_SECONDS, collect=results)
            if settings.grype_enabled:
                _run_grype_db_sync(_MANUAL_DB_MIN_GAP_SECONDS, collect=results)
        # Yeni OSV verisi ancak tam eslestirmeyle bulguya donusur: hemen calistir.
        if any(r["source"].startswith("osv-") and r["result"] == RESULT_UPDATED for r in results):
            _run_hat_b_full_match()
            rematched = True
    except Exception:  # noqa: BLE001 - sonuc yine yazilmali; ayrinti logda
        LOG.exception("Elle veritabani denetimi basarisiz")
        error = "unexpected_error"
    with session_scope() as session:
        state = update_state(session)
        state.update(status=STATUS_DONE, finished_at=dt.datetime.now(dt.timezone.utc), results=results,
                     rematched=rematched, error=error)
        save_state(session, state)
    LOG.info("Elle veritabani denetimi bitti: %s", {r["source"]: r["result"] for r in results})
    return True


OWNER_SYNC_CHECK_SECONDS = 10      # elle "yenile" istegi icin yoklama
OWNER_SYNC_PERIODIC_SECONDS = 3600  # kural aciksa saatte bir bayat repo var mi diye bakilir (24 saatte bir cekilir)
_OWNER_SYNC_MAX_BATCHES = 20       # tek tur siniri: 20 x 60 = 1200 repo


def _owner_token_for(session: Any, repo: Any) -> str:
    return resolve_auth_for_repo(session, repo, _auth, _repo_token_fernet_key()).get_token()


def _owner_sync_run(older_than: Optional[dt.datetime]) -> Dict[str, Any]:
    """Bayat repolarin katki verisini ceker, sonra (mod 'auto' ise) otomatik atamayi uygular."""
    checked = failed = 0
    for _ in range(_OWNER_SYNC_MAX_BATCHES):
        with session_scope() as session:
            result = sync_contributors(session, _github_base_url(session), _owner_token_for, older_than=older_than,
                                       limit=OWNER_BATCH)
        checked += result["checked"]
        failed += result["failed"]
        if result["checked"] + result["failed"] < OWNER_BATCH or result["checked"] == 0:
            break  # son parti ya da hicbiri ilerlemedi (hepsi hatali): sonsuz donguye girme
    changes: List[Dict[str, Any]] = []
    with session_scope() as session:
        changes = run_auto_assignment(session)
        for change in changes:
            session.add(AuditLog(actor_username="otomatik", action="owner_auto_assigned", target_type="repo",
                                 target_id=str(change["repo_id"]), detail=change))
    return {"checked": checked, "failed": failed, "changes": len(changes)}


def _owner_sync_tick(last_periodic: float) -> float:
    """Elle istek varsa hemen, yoksa saatte bir calisir. Donen: son periyodik calisma zamani."""
    import time as _time

    with session_scope() as session:
        state = sync_state(session)
    requested = state.get("status") == "pending"
    periodic = _time.monotonic() - last_periodic >= OWNER_SYNC_PERIODIC_SECONDS
    if not requested and not periodic:
        return last_periodic
    older_than = None
    if requested:
        with session_scope() as session:
            state = sync_state(session)
            state.update(status="running", started_at=dt.datetime.now(dt.timezone.utc).isoformat())
            save_sync_state(session, state)
        older_than = state.get("requested_at")
    outcome: Dict[str, Any] = {}
    error: Optional[str] = None
    try:
        outcome = _owner_sync_run(older_than)
    except Exception:  # noqa: BLE001
        LOG.exception("Sahip atama (katki verisi) senkronu basarisiz")
        error = "unexpected_error"
    if requested:
        with session_scope() as session:
            state = sync_state(session)
            state.update(status="done", finished_at=dt.datetime.now(dt.timezone.utc), error=error, **outcome)
            save_sync_state(session, state)
    return _time.monotonic() if periodic or requested else last_periodic


def _owner_sync_loop() -> None:
    import time as _time

    last_periodic = _time.monotonic() - OWNER_SYNC_PERIODIC_SECONDS  # acilista bir kez bakilir
    while not _stop_event.is_set():
        try:
            last_periodic = _owner_sync_tick(last_periodic)
        except Exception:  # noqa: BLE001
            LOG.exception("Sahip atama dongusunde beklenmeyen hata")
        _stop_event.wait(OWNER_SYNC_CHECK_SECONDS)


def _update_check_loop() -> None:
    first = True
    while not _stop_event.is_set():
        try:
            _process_update_request(resume_running=first)
        except Exception:  # noqa: BLE001
            LOG.exception("Elle veritabani denetimi dongusunde beklenmeyen hata")
        first = False
        _stop_event.wait(10)


def _notify_infra() -> None:
    """A4: kritik imaj/sunucu bulgusu ve host anahtari uyusmazligi. Bildirim hatasi tarama dongusunu bozmaz."""
    try:
        with session_scope() as session:
            smtp_settings, recipients = _build_notification_config(session)
            teams_settings = _build_teams_config(session)
            notify_infra(session, smtp_settings, recipients, teams_settings,
                         effective_panel_url(session, settings.panel_base_url), tz_name=settings.display_timezone)
    except Exception:  # noqa: BLE001
        LOG.exception("Altyapi bildirimleri islenemedi")


def _run_image_cycle(*, slot: Optional[dt.datetime] = None, initial_only: bool = False) -> None:
    """V3-2 D3-D5: referans cozumu -> cekim/envanter -> eslestirme -> lifecycle."""
    with session_scope() as session:
        interval_hours = _image_cycle_interval_hours(session)
    summary = run_image_cycle(ImageCfg.from_settings(settings), match_interval_hours=interval_hours,
                              slot=slot, initial_only=initial_only)
    with session_scope() as session:
        _write_heartbeat(session, "image_initial" if initial_only else "image_scan", summary)
    _notify_infra()


def _run_host_cycle() -> None:
    """V3-3: toplanan host ciktisini isle (ayristir -> SBOM -> esle -> lifecycle) + SSH'siz yeniden esleme."""
    summary = run_host_cycle(HostCfg.from_settings(settings))
    with session_scope() as session:
        _write_heartbeat(session, "host_scan", summary)
    _notify_infra()


def _run_daily_digest() -> None:
    with session_scope() as session:
        schedule = _resolve_digest_schedule(session)
        send_hour = schedule.get("send_hour_utc")
        if send_hour is not None and dt.datetime.now(dt.timezone.utc).hour != int(send_hour):
            # Esik (interval) dolmus ama hedef saat henuz gelmedi -- heartbeat YAZILMAZ, bir
            # sonraki 10 dk'lik kontrolde tekrar denenir (saat eslesince gonderilir).
            return
        interval_hours = _digest_interval_hours(session)
        smtp_settings, notify_recipients = _build_notification_config(session)
        teams_settings = _build_teams_config(session)
        _send_daily_digest(session, smtp_settings, notify_recipients, teams_settings, interval_hours=interval_hours)
        _write_heartbeat(session, "daily_digest")


def _run_canary() -> None:
    """R7: sentetik bilesen + sentetik advisory ile hattin bulgu URETTIGINI dogrular."""
    with session_scope() as session:
        result = run_canary(session, Path(settings.staging_dir), _osv_binary_path, settings.db_cache_dir)
        record_canary_result(session, result)


def _interval_loop(
    name: str, heartbeat_component: str, interval_hours: Any, fn: Any, requires_heartbeat: Optional[str] = None,
) -> None:
    """Heartbeat yasina bagli periyodik dongu (yeniden baslatmaya dayanikli).
    `requires_heartbeat`: o bilesen en az BIR KEZ calismadan baslama (ör. Hat B,
    mirror'dan once calisirsa DB yok -> anlamsiz 'failed' kaydi).
    `interval_hours`: sabit bir sayi OLABILIR ya da `fn(session) -> float` imzali bir fonksiyon --
    ikinci durumda Ayarlar sayfasindan degistirilen periyot bir sonraki dongude HEMEN uygulanir
    (yeniden baslatma gerekmez)."""
    LOG.info("%s loop basladi", name)
    interval_seconds = (interval_hours if not callable(interval_hours) else 24.0) * 3600
    while not _stop_event.is_set():
        prereq_age: Optional[float] = None
        try:
            with session_scope() as session:
                hours = interval_hours(session) if callable(interval_hours) else interval_hours
                age = _get_heartbeat_age_seconds(session, heartbeat_component)
                prereq_age = _get_heartbeat_age_seconds(session, requires_heartbeat) if requires_heartbeat else 0
            interval_seconds = hours * 3600
            if prereq_age is not None and (age is None or age >= interval_seconds):
                LOG.info("%s calistiriliyor (interval=%sh)", name, hours)
                fn()
        except Exception:  # noqa: BLE001
            LOG.exception("%s loop dongusunde beklenmeyen hata", name)
        # On kosul (ornegin ilk DB indirmesi) henuz yoksa 10 dakika degil 1 dakika sonra yeniden bakilir.
        _stop_event.wait(min(interval_seconds, 600 if prereq_age is not None else 60))


def _mirror_loop() -> None:
    _interval_loop("Mirror sync", "mirror_sync", _mirror_sync_interval_hours, _run_mirror_sync)


def _enqueue_ref_checks(session: Any, now: dt.datetime) -> None:
    """R2: aktif/dahil her repo icin gunluk bir 'ref_check' isi (idempotent anahtar)."""
    if not (parse_patterns(settings.extra_refs_branch_patterns) or settings.extra_refs_last_tags > 0):
        return
    bucket = int(now.timestamp() // 3600)
    repos = session.execute(
        select(Repository.github_repo_id).where(Repository.is_active.is_(True), Repository.scan_excluded.is_(False))
    ).scalars().all()
    for repo_id in repos:
        enqueue_job(session, "ref_check", build_idempotency_key("ref_check", repo_id, str(bucket)), repo_id=repo_id, priority=50)
    _write_heartbeat(session, "ref_check")


def _trivy_db_loop() -> None:
    _interval_loop("Trivy DB mirror", "mirror_trivy", _advisory_db_sync_interval_hours, _run_trivy_db_sync)


def _new_images(session: Any, since: Optional[dt.datetime]) -> bool:
    # First scans do not rematch existing inventory or advance the calendar.
    since = since or dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    sources = [
        select(RepoImageRef.id).where(RepoImageRef.is_current.is_(True), RepoImageRef.status == "resolved",
                                      RepoImageRef.first_seen_at > since),
        select(Image.digest).where(Image.status.in_(("ready", "pending")), Image.last_matched_at.is_(None),
                                   Image.scan_excluded.is_(False), Image.created_at > since),
    ]
    if settings.host_image_scan_enabled:
        sources.append(select(ImageInstance.id).where(
            ImageInstance.running.is_(True), ImageInstance.platform_digest.is_not(None),
            ImageInstance.origin_checked_at > since, ~ImageInstance.platform_digest.in_(select(Image.digest))))
    return any(session.scalar(query.limit(1)) is not None for query in sources)


def _image_tick(now: Optional[dt.datetime] = None) -> None:
    now = now or dt.datetime.now(dt.timezone.utc)
    with session_scope() as session:
        if not session.scalar(select(func.pg_try_advisory_xact_lock(734191827))):
            return
        if session.get(SystemHeartbeat, "mirror_trivy") is None:
            return
        beat = session.get(SystemHeartbeat, IMAGE_BEAT)
        slot = due_slot(image_plan(session, settings), beat.last_success_at if beat else None, now)
        if slot is not None:
            _run_image_cycle(slot=slot)
            _write_heartbeat(session, IMAGE_BEAT, at=now)
        else:
            cursor = session.get(SystemHeartbeat, "image_discovery")
            if not _new_images(session, cursor.last_success_at if cursor else None):
                return
            _run_image_cycle(initial_only=True)
        _write_heartbeat(session, "image_discovery", at=now)


def _image_loop() -> None:
    while not _stop_event.is_set():
        try:
            _image_tick()
        except Exception:  # noqa: BLE001
            LOG.exception("Imaj zamanlayicisi basarisiz")
        _stop_event.wait(60)


def _host_loop() -> None:
    # Kuru envanter modunda zafiyet DB'si gerekmez (eslestirme yok).
    _interval_loop(
        "Host taramasi", "host_scan", settings.host_cycle_interval_minutes / 60, _run_host_cycle,
        requires_heartbeat=None if settings.host_dry_inventory else "mirror_trivy",
    )


def _canary_loop() -> None:
    _interval_loop("Canary", "canary", settings.canary_interval_hours, _run_canary)


def _daily_digest_loop() -> None:
    _interval_loop("Gunluk ozet", "daily_digest", _digest_due_after_hours, _run_daily_digest)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_engine(settings.database_url)
    # Fix the KEV instant-alert cutoff before any worker runs. The insert is idempotent (restarts and parallel
    # starts keep the first value). If it fails here, workers create it on first use, never earlier than now,
    # and an unreadable value makes the alert queries fail instead of replaying old events.
    try:
        with session_scope() as session:
            kev_alert_cutoff(session)
    except Exception:  # noqa: BLE001
        LOG.exception("KEV uyari esigi yazilamadi")
    threads = [
        threading.Thread(target=_claim_loop, daemon=True, name="claim-loop"),
        threading.Thread(target=_poll_loop, daemon=True, name="poll-loop"),
        threading.Thread(target=_connection_loop, daemon=True, name="connection-loop"),
        threading.Thread(target=_mirror_loop, daemon=True, name="mirror-loop"),
        threading.Thread(target=_daily_digest_loop, daemon=True, name="daily-digest-loop"),
        threading.Thread(target=_canary_loop, daemon=True, name="canary-loop"),
        threading.Thread(target=_update_check_loop, daemon=True, name="update-check-loop"),
        threading.Thread(target=_owner_sync_loop, daemon=True, name="owner-sync-loop"),
    ]
    # V3-2/V3-3: varsayilan KAPALI; DB mirror ortak. Kuru envanter modu DB indirmez.
    if _TRIVY_DB_ENABLED:
        threads.append(threading.Thread(target=_trivy_db_loop, daemon=True, name="trivy-db-loop"))
        if settings.grype_enabled:
            threads.append(threading.Thread(target=_grype_db_loop, daemon=True, name="grype-db-loop"))
    if settings.image_scan_enabled:
        threads.append(threading.Thread(target=_image_loop, daemon=True, name="image-loop"))
    elif settings.host_image_scan_enabled:
        LOG.warning("HOST_IMAGE_SCAN_ENABLED=true ama IMAGE_SCAN_ENABLED=false: calisan imajlar TARANMAYACAK")
    if settings.host_scan_enabled:
        threads.append(threading.Thread(target=_host_loop, daemon=True, name="host-loop"))
    for t in threads:
        t.start()
    yield
    _stop_event.set()


app = FastAPI(lifespan=lifespan)
if diagnostics.enabled():
    app.add_middleware(diagnostics.IncidentMiddleware, service="orchestrator")


@app.get("/healthz")
def healthz() -> Dict[str, str]:
    try:
        with session_scope() as session:
            session.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail="db unavailable") from exc
    return {"status": "ok"}


@app.get("/metrics")
def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/internal/discover")
def discover() -> Dict[str, int]:
    # NOT: Bu uc nokta henuz RBAC/auth ile korunmuyor (Asama 3 kapsami).
    # Orchestrator sadece ic Docker agindan erisilebilir oldugu icin bu
    # iskelette kabul edilebilir; dis aga ASLA acilmamali.
    if _auth is None:
        raise HTTPException(status_code=503, detail="GitHub App kimligi yapilandirilmamis")
    with session_scope() as session:
        base_url = _github_base_url(session)
    repos_json = list_installation_repositories(base_url, _auth)
    with session_scope() as session:
        count = upsert_repositories(session, repos_json)
        for repo_json in repos_json:
            key = build_idempotency_key("repo_check", repo_json["id"], "discovery")
            enqueue_job(session, "repo_check", key, repo_id=repo_json["id"], priority=100)
    return {"discovered": count}


@app.post("/internal/trigger/{repo_id}")
def trigger_repo(repo_id: int) -> Dict[str, str]:
    """Elle tetikleme (master_prompt.md 3.5.2): repo bazli 'Simdi kontrol et'.
    RBAC Asama 3 kapsami; su an sadece ic agdan erisilebilir."""
    with session_scope() as session:
        repo = session.get(Repository, repo_id)
        if repo is None:
            raise HTTPException(status_code=404, detail="repo bulunamadi")
        record_trigger(session, repo_id, source="manual")
    return {"status": "triggered"}
