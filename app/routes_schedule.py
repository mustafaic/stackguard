"""Tarama plani (2026-12-06): hangi taramanin ne zaman calistigini HERKES gorur, plani yalniz admin degistirir.

Etkin degerler core/schedule.py ile cozulur (panel degeri varsa o, yoksa sunucu varsayilani) -- orchestrator
donguleri, "Sistem sagligi" esikleri ve watchdog ile AYNI kaynak. "Sonraki calisma" son basarili calisma +
periyottan hesaplanan TAHMINDIR (dongu ~10 dk'da bir kontrol eder). Saatler gosterim diliminde girilir/gosterilir,
DB'de UTC saklanir (app/time_display.py). Form adresleri eski Ayarlar sayfasindakiyle ayni (`/settings/...`)."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Form
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin, require_user
from app.i18n import N_, gettext as _
from app.routes_settings import _settings
from app.time_display import local_hour_to_utc, local_window_to_utc, utc_hour_to_local, utc_window_to_local
from core.access import AccessScope, FULL_ACCESS, scope_for_user
from core.health import components
from core.host_schedule import PERMANENT_ERRORS, PERMANENT_RETRY_HOURS, TRANSIENT_RETRY_MINUTES
from app.image_inventory import image_inventory
from core.models import Host, Repository, SystemHeartbeat, User
from core.repo_scan_policy import (
    INTERVAL_CHOICES, INTERVAL_MAX, INTERVAL_MIN, MODE_SCHEDULED, MODES as REPO_POLICY_MODES, SCHEDULED_CHECK_BEAT,
    effective_repo_scan_policy, next_scheduled_check, normalize_policy,
)
from core.schedule import (
    HOST_MIN_INTERVAL_CHOICES, SCAN_SCHEDULE_FIELDS, SCHEDULE_CHOICES, SOURCE_PANEL, effective_scan_schedule,
    field_bounds, parse_schedule_field, stored_scan_schedule, with_current,
)
from core.settings_store import (
    DEFAULT_HOST_SCHEDULE, DEFAULT_VIEWER_TRIGGER, HOST_KILL_SWITCH_KEY, HOST_SCHEDULE_KEY, REPO_SCAN_POLICY_KEY,
    SCAN_SCHEDULE_KEY, VIEWER_TRIGGER_KEY, get_setting, set_setting,
)

router = APIRouter()

# Form alani -> hata metni (sinirlar core/schedule.py ile ayni).
_FIELD_ERRORS = {
    "repo_poll_interval_minutes": N_("Yeni commit kontrol aralığı 1-60 dakika olmalı (boş = varsayılan)."),
    "hat_b_interval_hours": N_("Tüm repoları yeniden eşleştirme aralığı 1-336 saat olmalı (boş = varsayılan)."),
    "mirror_sync_interval_hours": N_("OSV / KEV / EPSS güncelleme aralığı 1-336 saat olmalı (boş = varsayılan)."),
    "advisory_db_sync_interval_hours": N_("CVE veritabanı (Trivy/Grype) senkron periyodu 1-336 saat arasında olmalı (boş = varsayılanı kullan)."),
    "image_cycle_interval_hours": N_("İmaj tarama periyodu 1-336 saat arasında olmalı (boş = varsayılanı kullan)."),
}


def _beats(db: DbSession) -> Dict[str, dt.datetime]:
    return {h.component: h.last_success_at for h in db.execute(select(SystemHeartbeat)).scalars()}


def _next(last: Optional[dt.datetime], hours: float) -> Optional[dt.datetime]:
    return None if last is None else last + dt.timedelta(hours=hours)


def _job(key: str, title: str, desc: str, hours: float, *, beat: str, beats: Dict[str, dt.datetime],
         source: Optional[str] = None, enabled: bool = True, off_reason: str = "") -> Dict[str, Any]:
    last = beats.get(beat)
    return {"key": key, "title": title, "desc": desc, "hours": hours, "source": source, "last": last,
            "next": _next(last, hours) if enabled else None, "enabled": enabled, "off_reason": off_reason,
            "editable": True}


def _repo_check_job(db: DbSession, sched: Dict[str, Any], beats: Dict[str, dt.datetime], policy: Dict[str, Any],
                    now: dt.datetime) -> Dict[str, Any]:
    """"Repolar" grubunun ilk satiri repo tarama politikasina gore (core/repo_scan_policy.py). Yoklama GitHub App,
    GitHub baglantisi ve tekil token repolarinin HEPSINI kapsar (2026-12-11: eskiden App yoksa "kapali" yaziyordu)."""
    if policy["mode"] == MODE_SCHEDULED:
        job = _job("repo_scan_policy", N_("Değişiklik kontrolü"),
                   N_("Son kontrolden bu yana yeni commit'i olan repolar taranır. Sıklığı aşağıdaki \"Repo tarama politikası\" kartından değişir."),
                   policy["interval_hours"], beat=SCHEDULED_CHECK_BEAT, beats=beats,
                   source=SOURCE_PANEL if get_setting(db, REPO_SCAN_POLICY_KEY) else "default")
        job["editable"] = False
        job["next"] = next_scheduled_check(policy, beats.get(SCHEDULED_CHECK_BEAT), now)
        return job
    poll = sched["repo_poll_interval_minutes"]
    return _job("repo_poll_interval_minutes", N_("Yeni commit kontrolü"),
                N_("GitHub'da yeni commit var mı diye bakılır; yeni commit bulunan repo hemen taranır."),
                poll.hours, beat="poll_loop", beats=beats, source=poll.source)


def _host_rows(db: DbSession, min_interval: float, default_window: str, kill_on: bool, now: dt.datetime,
               scope: AccessScope = FULL_ACCESS) -> List[dict]:
    rows = []
    for h in db.execute(select(Host).where(scope.clause(Host)).order_by(Host.environment.desc(), Host.hostname)).scalars():
        window_utc = h.maintenance_window or default_window
        window_source = "own" if h.maintenance_window else ("default" if default_window else "none")
        every = max(h.scan_frequency_hours, min_interval)
        state, next_at = "scheduled", None
        if kill_on:
            state = "stopped"
        elif not h.enabled:
            state = "disabled"
        elif h.collect_requested_at and (h.last_collect_at is None or h.collect_requested_at > h.last_collect_at):
            state = "requested"
        elif h.last_collect_at is None:
            state = "first"
        else:
            # orchestrator/hosts.py::due_reason ile ayni bekleme kurali (tahmin; pencere ve jitter ayrica eklenir).
            if h.last_collect_status == "ok":
                wait = dt.timedelta(hours=every)
            elif h.last_collect_error in PERMANENT_ERRORS:
                wait = dt.timedelta(hours=PERMANENT_RETRY_HOURS)
            else:
                wait = dt.timedelta(minutes=TRANSIENT_RETRY_MINUTES)
            next_at = h.last_collect_at + wait
            if h.last_executed_at is not None:
                next_at = max(next_at, h.last_executed_at + dt.timedelta(hours=min_interval))
            if next_at <= now:
                state, next_at = "due", None
        rows.append({"host": h, "every": every, "own_every": h.scan_frequency_hours, "window": utc_window_to_local(window_utc),
                     "window_source": window_source, "state": state, "next": next_at})
    return rows


def _scope_context(db: DbSession, scope: AccessScope = FULL_ACCESS, params=None) -> Dict[str, Any]:
    """"Taranacak kaynaklar" (2026-12-06): repo / imaj / sunucu icin taramadan muaf tutma tek yerde.
    Mekanizmalar mevcut alanlar: repositories.scan_excluded, images.scan_excluded, hosts.enabled.
    Goruntuleyici yalniz kendi kaynaklarini gorur."""
    repos = db.execute(select(Repository).where(scope.clause(Repository))
                       .order_by(Repository.is_active.desc(), Repository.full_name)).scalars().all()
    inventory = image_inventory(db, scope, params or {})
    hosts = db.execute(select(Host).where(scope.clause(Host)).order_by(Host.environment.desc(), Host.hostname)).scalars().all()
    return {
        "repos": repos,
        "repos_excluded": sum(1 for r in repos if r.scan_excluded),
        "repos_inactive": sum(1 for r in repos if not r.is_active),
        **inventory,
        "hosts": hosts,
        "hosts_excluded": sum(1 for h in hosts if not h.enabled),
    }


def _window_hours(local_window: str) -> tuple:
    """'01:00-07:00' -> ('01:00', '07:00'); bos -> ('', '')."""
    if not local_window or "-" not in local_window:
        return "", ""
    start, _sep, end = local_window.partition("-")
    return start, end


def _schedule_context(db: DbSession, scope: AccessScope = FULL_ACCESS, params=None) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    sched = effective_scan_schedule(db, _settings)
    beats = _beats(db)
    enabled = {c.name: c.enabled for c in components(_settings, sched)}
    host_schedule = {**DEFAULT_HOST_SCHEDULE, **(get_setting(db, HOST_SCHEDULE_KEY) or {})}
    min_interval = float(host_schedule.get("min_interval_hours") or _settings.host_min_collect_interval_hours)
    default_window = host_schedule.get("default_window") or ""
    kill = get_setting(db, HOST_KILL_SWITCH_KEY, default={}) or {}
    kill_on = bool(kill.get("stopped"))
    policy = effective_repo_scan_policy(db)
    vuln_db_off = N_("İmaj ve sunucu taraması kapalı olduğu için gerekmiyor.")

    def item(key: str) -> Any:
        return sched[key]

    groups = [
        {"title": N_("Repolar"), "jobs": [
            _repo_check_job(db, sched, beats, policy, now),
            _job("hat_b_interval_hours", N_("Tüm repoları yeniden eşleştirme"),
                 N_("Kod değişmese bile yeni yayımlanan zafiyetler mevcut bağımlılıklarla eşleştirilir."),
                 item("hat_b_interval_hours").hours, beat="hat_b", beats=beats, source=item("hat_b_interval_hours").source),
        ]},
        {"title": N_("Zafiyet verisi"), "jobs": [
            _job("mirror_sync_interval_hours", N_("OSV / KEV / EPSS güncellemesi"),
                 N_("Repo bulgularının dayandığı zafiyet ve istismar verisi indirilir."),
                 item("mirror_sync_interval_hours").hours, beat="mirror_sync", beats=beats,
                 source=item("mirror_sync_interval_hours").source),
            _job("advisory_db_sync_interval_hours", N_("Trivy / Grype veritabanı güncellemesi"),
                 N_("İmaj ve sunucu taramalarının kullandığı CVE veritabanı yenilenir (yeni sürüm yoksa indirme atlanır)."),
                 item("advisory_db_sync_interval_hours").hours, beat="mirror_trivy", beats=beats,
                 source=item("advisory_db_sync_interval_hours").source,
                 enabled=enabled.get("mirror_trivy", False), off_reason=vuln_db_off),
        ]},
        {"title": N_("Docker imajları"), "jobs": [
            _job("image_cycle_interval_hours", N_("İmaj taraması"),
                 N_("Kayıtlı imajlar yeniden taranır ve son zafiyet verisiyle eşleştirilir."),
                 item("image_cycle_interval_hours").hours, beat="image_scan", beats=beats,
                 source=item("image_cycle_interval_hours").source, enabled=enabled.get("image_scan", False),
                 off_reason=N_("İmaj taraması sunucuda kapalı (IMAGE_SCAN_ENABLED).")),
        ]},
    ]
    technical = [
        _job("canary", N_("Uçtan uca kontrol (canary)"),
             N_("Sahte bir zafiyetle hattın bulgu üretebildiği doğrulanır."),
             float(_settings.canary_interval_hours), beat="canary", beats=beats),
        _job("ref_check", N_("Ek dal / etiket kontrolü"),
             N_("Yalnız sunucuda ek dal veya etiket kuralı tanımlıysa çalışır."),
             _settings.extra_refs_check_interval_minutes / 60, beat="ref_check", beats=beats),
        _job("host_scan", N_("Sunucu zamanlayıcısı"),
             N_("Sırası gelen sunucular için toplama işi oluşturur ve toplanan veriyi işler."),
             _settings.host_cycle_interval_minutes / 60, beat="host_scan", beats=beats,
             enabled=enabled.get("host_scan", False), off_reason=N_("Sunucu taraması sunucuda kapalı (HOST_SCAN_ENABLED).")),
    ]
    stored = stored_scan_schedule(db)
    default_window_local = utc_window_to_local(default_window)
    window_start, window_end = _window_hours(default_window_local)
    hour_options = [f"{h:02d}:00" for h in range(24)]
    for value in (window_start, window_end):
        if value and value not in hour_options:
            hour_options.append(value)
    return {
        "choices": {k: with_current(SCHEDULE_CHOICES[k], stored.get(k)) for k in SCAN_SCHEDULE_FIELDS},
        "host_min_choices": with_current(HOST_MIN_INTERVAL_CHOICES, host_schedule.get("min_interval_hours")),
        "window_start": window_start,
        "window_end": window_end,
        "hour_options": sorted(hour_options),
        "scope": _scope_context(db, scope, params),
        "groups": groups,
        "technical": technical,
        "sched": sched,
        "stored": {k: ("" if stored.get(k) in (None, "") else stored.get(k)) for k in SCAN_SCHEDULE_FIELDS},
        "bounds": {k: field_bounds(k) for k in SCAN_SCHEDULE_FIELDS},
        "defaults": {k: v.value for k, v in effective_scan_schedule(None, _settings).items()},
        "SOURCE_PANEL": SOURCE_PANEL,
        "host_rows": _host_rows(db, min_interval, default_window, kill_on, now, scope),
        "host_scan_enabled": _settings.host_scan_enabled,
        "host_dry": _settings.host_dry_inventory,
        "kill": kill,
        "host_schedule": host_schedule,
        "host_min_interval": min_interval,
        "host_min_interval_default": _settings.host_min_collect_interval_hours,
        "host_min_interval_is_panel": bool(host_schedule.get("min_interval_hours")),
        "default_window_local": default_window_local,
        "viewer_trigger": {**DEFAULT_VIEWER_TRIGGER, **(get_setting(db, VIEWER_TRIGGER_KEY) or {})},
        "repo_policy": policy,
        "repo_policy_hour_local": None if policy["hour_utc"] is None else utc_hour_to_local(policy["hour_utc"]),
        "repo_policy_choices": sorted(set(INTERVAL_CHOICES) | {policy["interval_hours"]}),
        "now": now,
    }


def _page(request: Request, db: DbSession, user: User, *, status_code: int = 200, **extra: Any):
    return render_page(request, "schedule.html", {**_schedule_context(db, scope_for_user(db, user), request.query_params), **extra}, user=user,
                       status_code=status_code)


@router.get("/schedule")
def schedule_page(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return _page(request, db, user)


async def _schedule_form_keys(request: Request) -> set[str]:
    # FastAPI maps both an omitted field and the empty "default" option to Form(None).
    return set(await request.form())


@router.post("/settings/scan-schedule")
def update_scan_schedule(
    request: Request,
    submitted_keys: set[str] = Depends(_schedule_form_keys),
    repo_poll_interval_minutes: Optional[str] = Form(None),
    hat_b_interval_hours: Optional[str] = Form(None),
    mirror_sync_interval_hours: Optional[str] = Form(None),
    advisory_db_sync_interval_hours: Optional[str] = Form(None),
    image_cycle_interval_hours: Optional[str] = Form(None),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Her kart yalniz kendi alanlarini gonderir: formda OLMAYAN alan (None) kayitli degerini korur,
    BOS gonderilen alan varsayilana doner."""
    submitted = {
        "repo_poll_interval_minutes": repo_poll_interval_minutes, "hat_b_interval_hours": hat_b_interval_hours,
        "mirror_sync_interval_hours": mirror_sync_interval_hours,
        "advisory_db_sync_interval_hours": advisory_db_sync_interval_hours,
        "image_cycle_interval_hours": image_cycle_interval_hours,
    }
    stored = stored_scan_schedule(db)
    value = {k: stored.get(k) for k in SCAN_SCHEDULE_FIELDS}
    for key, raw in submitted.items():
        if key not in submitted_keys:
            continue
        parsed, ok = parse_schedule_field(key, raw or "")
        if not ok:
            return _page(request, db, user, status_code=400, error=_FIELD_ERRORS[key])
        value[key] = parsed
    set_setting(db, SCAN_SCHEDULE_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_scan_schedule_updated", "settings", SCAN_SCHEDULE_KEY, value)
    return _page(request, db, user, flash_ok=_("Tarama periyotları kaydedildi."))


@router.post("/settings/host-schedule")
def update_host_schedule(
    request: Request, min_interval_hours: str = Form(""), default_window: Optional[str] = Form(None),
    window_start: str = Form(""), window_end: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Varsayilan bakim penceresi gosterim diliminde (Turkiye saati) girilir, UTC saklanir. Panel formu
    baslangic/bitis saatini iki acilir listeden gonderir (`window_start`/`window_end`); eski istemciler
    tek `default_window` metni ('01:00-07:00') gonderebilir."""
    if default_window is None:
        window_start, window_end = window_start.strip(), window_end.strip()
        if bool(window_start) != bool(window_end):
            return _page(request, db, user, status_code=400,
                         error=_("Bakım penceresi için hem başlangıç hem bitiş saati seçin (ya da ikisini de \"Sınır yok\" bırakın)."))
        default_window = f"{window_start}-{window_end}" if window_start else ""
    min_interval_hours = min_interval_hours.strip()
    value_hours: Optional[float] = None
    if min_interval_hours:
        try:
            value_hours = float(min_interval_hours.replace(",", "."))
        except ValueError:
            value_hours = None
        if value_hours is None or not 1 <= value_hours <= 336:
            return _page(request, db, user, status_code=400,
                         error=_("Toplama sıklığı 1-336 saat arasında olmalı (boş = varsayılanı kullan)."))
    window_utc = local_window_to_utc(default_window)
    if window_utc is None:
        return _page(request, db, user, status_code=400,
                     error=_("Varsayılan bakım penceresi 'SS:DD-SS:DD' biçiminde olmalı, örn. 01:00-07:00."))
    value = {"min_interval_hours": value_hours, "default_window": window_utc}
    set_setting(db, HOST_SCHEDULE_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_host_schedule_updated", "settings", HOST_SCHEDULE_KEY, value)
    return _page(request, db, user, flash_ok=_("Sunucu tarama zamanlaması kaydedildi."))


@router.post("/settings/viewer-trigger")
def update_viewer_trigger(
    request: Request, enabled: bool = Form(False), max_per_hour: int = Form(DEFAULT_VIEWER_TRIGGER["max_per_hour"]),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    if max_per_hour <= 0:
        return _page(request, db, user, status_code=400, error=_("Saatlik limit pozitif bir tam sayı olmalı."))
    value = {"enabled": enabled, "max_per_hour": max_per_hour}
    set_setting(db, VIEWER_TRIGGER_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_viewer_trigger_updated", "settings", VIEWER_TRIGGER_KEY, value)
    return _page(request, db, user, flash_ok=_("Elle tetikleme izni kaydedildi."))


@router.post("/settings/repo-scan-policy")
def update_repo_scan_policy(
    request: Request, mode: str = Form(""), interval_hours: str = Form(""), hour: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Yeni commit'ler ne zaman taransin (repo nasil eklenmis olursa olsun AYNI kural). Saat gosterim diliminde
    (Turkiye saati) secilir, UTC saklanir; yalniz gunde bir ya da daha seyrek kontrolde uygulanir."""
    if mode not in REPO_POLICY_MODES:
        return _page(request, db, user, status_code=400, error=_("Geçersiz tarama politikası."))
    current = effective_repo_scan_policy(db)
    hours = current["interval_hours"]
    if interval_hours.strip():
        try:
            hours = float(interval_hours.replace(",", "."))
        except ValueError:
            hours = -1.0
        if not INTERVAL_MIN <= hours <= INTERVAL_MAX:
            return _page(request, db, user, status_code=400,
                         error=_("Kontrol sıklığı 1-336 saat arasında olmalı."))
    hour_utc = None
    if hour.strip():
        try:
            local_hour = int(hour)
        except ValueError:
            local_hour = -1
        if not 0 <= local_hour <= 23:
            return _page(request, db, user, status_code=400, error=_("Kontrol saati 0-23 arasında olmalı."))
        hour_utc = local_hour_to_utc(local_hour)
    value = normalize_policy({"mode": mode, "interval_hours": hours, "hour_utc": hour_utc})
    set_setting(db, REPO_SCAN_POLICY_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_repo_scan_policy_updated", "settings", REPO_SCAN_POLICY_KEY, value)
    return _page(request, db, user, flash_ok=_("Repo tarama politikası kaydedildi."))
