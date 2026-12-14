"""One atomic edit for calendar slots, mirror intervals, collection limits and viewer permissions."""
from __future__ import annotations

import datetime as dt
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import _display_tz, get_db, render_page, require_admin, require_user
from app.i18n import N_, gettext as _
from app.routes_settings import _settings
from app.time_display import local_hour_to_utc, local_window_to_utc, utc_window_to_local
from core.models import SystemHeartbeat, User
from core.scan_plan import HOST_BEAT, IMAGE_BEAT, PERIODS, anchor, host_plan, image_plan, make_plan, next_check
from core.repo_scan_policy import (
    SCHEDULED_CHECK_BEAT,
    effective_repo_scan_policy, normalize_policy,
)
from core.schedule import (
    HOST_MIN_INTERVAL_CHOICES, SCHEDULE_CHOICES, effective_scan_schedule,
    parse_schedule_field, stored_scan_schedule, with_current,
)
from core.settings_store import (
    DEFAULT_HOST_SCHEDULE, DEFAULT_VIEWER_TRIGGER, HOST_KILL_SWITCH_KEY, HOST_SCHEDULE_KEY, REPO_SCAN_POLICY_KEY,
    SCAN_SCHEDULE_KEY, VIEWER_TRIGGER_KEY, get_setting, set_setting,
)

router = APIRouter()

# Form alani -> hata metni (sinirlar core/schedule.py ile ayni).
_FIELD_ERRORS = {
    "mirror_sync_interval_hours": N_("OSV / KEV / EPSS güncelleme aralığı 1-336 saat olmalı (boş = varsayılan)."),
    "advisory_db_sync_interval_hours": N_("CVE veritabanı (Trivy/Grype) senkron periyodu 1-336 saat arasında olmalı (boş = varsayılanı kullan)."),
    "image_cycle_interval_hours": N_("İmaj tarama periyodu 1-336 saat arasında olmalı (boş = varsayılanı kullan)."),
}


_DAYS = (N_("Pazartesi"), N_("Salı"), N_("Çarşamba"), N_("Perşembe"), N_("Cuma"), N_("Cumartesi"), N_("Pazar"))
_MIRRORS = ("mirror_sync_interval_hours", "advisory_db_sync_interval_hours")
_NAMES = {"repo": N_("Repolar"), "image": N_("Docker imajları"), "host": N_("Sunucular")}


def _plans(db):
    return {"repo": effective_repo_scan_policy(db), "image": image_plan(db, _settings), "host": host_plan(db)}


def _schedule_context(db: DbSession) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    tz = _display_tz()
    beats = dict(db.execute(select(SystemHeartbeat.component, SystemHeartbeat.last_success_at)).all())
    kill = (get_setting(db, HOST_KILL_SWITCH_KEY) or {}).get("stopped", False)
    available = {"repo": True, "image": _settings.image_scan_enabled, "host": _settings.host_scan_enabled and not kill}
    clocks = {"repo": SCHEDULED_CHECK_BEAT, "image": IMAGE_BEAT, "host": HOST_BEAT}
    rows = []
    for key, plan in _plans(db).items():
        last = beats.get(clocks[key])
        when = anchor(plan).astimezone(tz)
        rows.append(dict(key=key, name=_NAMES[key], available=available[key],
                         stopped=key == "host" and kill, enabled=plan.get("enabled", True),
                         hour=when.hour, weekday=when.weekday(), interval=plan["interval_hours"],
                         choices=with_current(PERIODS, plan["interval_hours"]),
                         last=last, next=next_check(plan, last, now) if available[key] else None))
    stored = stored_scan_schedule(db)
    host = {**DEFAULT_HOST_SCHEDULE, **(get_setting(db, HOST_SCHEDULE_KEY) or {})}
    window = utc_window_to_local(host["default_window"]) or ""
    start, _, end = window.partition("-")
    hours = {f"{h:02d}:00" for h in range(24)}
    defaults = effective_scan_schedule(None, _settings)
    return {
        "rows": rows, "now": now, "days": _DAYS, "local_now": now.astimezone(tz).strftime("%Y-%m-%dT%H:%M:%S"),
        "choices": {k: with_current(SCHEDULE_CHOICES[k], stored.get(k)) for k in _MIRRORS},
        "stored": stored, "defaults": {k: defaults[k].value for k in _MIRRORS},
        "host_min_choices": with_current(HOST_MIN_INTERVAL_CHOICES, host.get("min_interval_hours")),
        "host_schedule": host, "host_min_interval_default": _settings.host_min_collect_interval_hours,
        "host_dry": _settings.host_dry_inventory, "window_start": start, "window_end": end,
        "hour_options": sorted(hours | ({start, end} - {""})), "beats": beats,
        "canary_hours": _settings.canary_interval_hours,
        "viewer_trigger": {**DEFAULT_VIEWER_TRIGGER, **(get_setting(db, VIEWER_TRIGGER_KEY) or {})},
    }


def _page(request: Request, db: DbSession, user: User, *, status_code: int = 200, **extra: Any):
    return render_page(request, "schedule.html", {**_schedule_context(db), **extra}, user=user,
                       status_code=status_code)


@router.get("/schedule")
def schedule_page(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return _page(request, db, user)


async def _plan_form(request: Request):
    return await request.form()


@router.post("/settings/asset-plan")
def save_asset_plan(request: Request, form=Depends(_plan_form), db: DbSession = Depends(get_db),
                    user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    # Validate the entire form before making any changes. All settings and audit data
    # are committed by the same request transaction.
    now = dt.datetime.now(dt.timezone.utc)
    try:
        plans = {}
        for key, current in _plans(db).items():
            state = form[f"{key}_state"]
            if state not in ("active", "paused"):
                raise ValueError("state")
            hours = float(form[f"{key}_interval"])
            if hours.is_integer():
                hours = int(hours)
            plans[key] = make_plan(current, hours, int(form[f"{key}_hour"]), int(form[f"{key}_weekday"]),
                                   now, _display_tz(), state == "active")
        schedule = stored_scan_schedule(db)
        for key in _MIRRORS:
            schedule[key], ok = parse_schedule_field(key, form[key])
            if not ok:
                raise ValueError(key)
        minimum = float(form["min_interval_hours"]) if form["min_interval_hours"] else None
        start, end = form["window_start"], form["window_end"]
        window = local_window_to_utc(f"{start}-{end}" if start or end else "")
        limit = int(form["max_per_hour"])
        if (minimum is not None and not 1 <= minimum <= 336) or window is None or limit <= 0:
            raise ValueError("limits")
    except (KeyError, TypeError, ValueError, OverflowError):
        return _page(request, db, user, status_code=400, error=_("Plan kaydedilemedi. Saatleri, aralıkları ve bakım penceresini kontrol edin."))

    # Keep legacy readers and health thresholds in sync without duplicating a clock.
    schedule["image_cycle_interval_hours"] = plans["image"]["interval_hours"]
    schedule["image_plan"] = {k: v for k, v in plans["image"].items() if k != "interval_hours"}
    changes = {
        REPO_SCAN_POLICY_KEY: {"mode": "scheduled", **plans["repo"]},
        SCAN_SCHEDULE_KEY: schedule,
        HOST_SCHEDULE_KEY: {"plan": plans["host"], "min_interval_hours": minimum, "default_window": window},
        VIEWER_TRIGGER_KEY: {"enabled": form.get("enabled") == "true", "max_per_hour": limit},
    }
    for key, value in changes.items():
        set_setting(db, key, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_scan_schedule_updated", "settings", SCAN_SCHEDULE_KEY, changes)
    db.expire_all()
    return _page(request, db, user, flash_ok=_("Tarama planı kaydedildi."))


async def _schedule_form_keys(request: Request) -> set[str]:
    # FastAPI maps both an omitted field and the empty "default" option to Form(None).
    return set(await request.form())


@router.post("/settings/scan-schedule")
def update_scan_schedule(
    request: Request,
    submitted_keys: set[str] = Depends(_schedule_form_keys),
    mirror_sync_interval_hours: Optional[str] = Form(None),
    advisory_db_sync_interval_hours: Optional[str] = Form(None),
    image_cycle_interval_hours: Optional[str] = Form(None),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Her kart yalniz kendi alanlarini gonderir: formda OLMAYAN alan (None) kayitli degerini korur,
    BOS gonderilen alan varsayilana doner."""
    if submitted_keys.intersection({"repo_poll_interval_minutes", "hat_b_interval_hours"}):
        return _page(request, db, user, status_code=400, error=_("Geçersiz tarama politikası."))
    submitted = {
        "mirror_sync_interval_hours": mirror_sync_interval_hours,
        "advisory_db_sync_interval_hours": advisory_db_sync_interval_hours,
        "image_cycle_interval_hours": image_cycle_interval_hours,
    }
    stored = stored_scan_schedule(db)
    value = dict(stored)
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
    value = {**(get_setting(db, HOST_SCHEDULE_KEY) or {}), "min_interval_hours": value_hours, "default_window": window_utc}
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
    if mode not in ("", "scheduled") or interval_hours not in ("", "24", "24.0"):
        return _page(request, db, user, status_code=400, error=_("Geçersiz tarama politikası."))
    try:
        local_hour = int(hour)
    except ValueError:
        local_hour = -1
    if not 0 <= local_hour <= 23:
        return _page(request, db, user, status_code=400, error=_("Kontrol saati 0-23 arasında olmalı."))
    value = normalize_policy({"hour_utc": local_hour_to_utc(local_hour)})
    set_setting(db, REPO_SCAN_POLICY_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_repo_scan_policy_updated", "settings", REPO_SCAN_POLICY_KEY, value)
    return _page(request, db, user, flash_ok=_("Repo tarama politikası kaydedildi."))
