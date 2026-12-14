"""Fixed calendar slots shared by the panel and the three schedulers.

The anchor is a UTC date and hour, independent of the operating system time zone.
A completed slot never shifts the following slot, even after a slow run or a restart.
"""
from __future__ import annotations

import datetime as dt

from core.settings_store import HOST_SCHEDULE_KEY, SCAN_SCHEDULE_KEY, get_setting

UTC = dt.timezone.utc
PERIODS = (6, 12, 24, 48, 168)
IMAGE_BEAT = "image_plan"
HOST_BEAT = "host_plan"
_EPOCH = dt.date(2024, 1, 1)  # Monday


def normalized_clock(raw, *, hour, interval=24):
    raw = raw if isinstance(raw, dict) else {}
    try:
        date = dt.date.fromisoformat(raw.get("anchor_date"))
    except (ValueError, TypeError):
        date = _EPOCH
    stored = raw.get("hour_utc")
    if type(stored) is int and 0 <= stored < 24:
        hour = stored
    return {"interval_hours": interval, "hour_utc": hour, "anchor_date": date.isoformat(),
            "enabled": raw.get("enabled") is not False}


def image_plan(session, settings, stored=None):
    if stored is None:
        stored = (get_setting(session, SCAN_SCHEDULE_KEY) or {}) if session is not None else {}
    interval = stored.get("image_cycle_interval_hours")
    try:
        hours = float(interval)
    except (TypeError, ValueError):
        hours = 0
    if not 1 <= hours <= 336:
        hours = float(settings.image_cycle_interval_hours)
    return normalized_clock(stored.get("image_plan"), hour=1, interval=max(1, hours))


def host_plan(session):
    raw = (get_setting(session, HOST_SCHEDULE_KEY) or {}).get("plan") or {}
    interval = raw.get("interval_hours")
    return normalized_clock(raw, hour=2, interval=interval if interval in PERIODS else 24)


def host_interval(plan, frequency_hours):
    # A host created with the old default follows the shared plan.
    return max(plan["interval_hours"], frequency_hours if frequency_hours != 24 else 0)


def anchor(plan):
    date = dt.date.fromisoformat(plan["anchor_date"]) if "anchor_date" in plan else _EPOCH
    return dt.datetime.combine(date, dt.time(plan["hour_utc"]), UTC)


def next_check(plan, last, now):
    """During the scheduled hour a missed start can still run. No out-of-hours catch-up."""
    if not plan.get("enabled", True):
        return None
    start = anchor(plan)
    period = dt.timedelta(hours=plan["interval_hours"])
    slot = start + ((now - start) // period) * period
    if last and last >= slot:
        return slot + ((last - slot) // period + 1) * period
    if now - slot >= dt.timedelta(hours=1):
        return slot + period
    return now


def due_slot(plan, last, now):
    if next_check(plan, last, now) != now:
        return None
    start = anchor(plan)
    period = dt.timedelta(hours=plan["interval_hours"])
    return start + ((now - start) // period) * period


def make_plan(current, hours, hour, weekday, now, tz, enabled):
    """Keep the phase of an unchanged two-day plan when another field is saved."""
    if hours not in PERIODS and hours != current["interval_hours"]:
        raise ValueError("period")
    if not 0 <= hour < 24 or not 0 <= weekday < 7:
        raise ValueError("clock")
    old = anchor(current).astimezone(tz)
    if (hours == current["interval_hours"] and hour == old.hour
            and (hours != 168 or weekday == old.weekday())):
        return {**normalized_clock(current, hour=current["hour_utc"], interval=hours), "enabled": enabled}
    local = now.astimezone(tz)
    start = local.replace(hour=hour, minute=0, second=0, microsecond=0)
    if hours == 168:
        start += dt.timedelta(days=(weekday - start.weekday()) % 7)
    elif hours == 48 and start + dt.timedelta(hours=1) <= local:
        start += dt.timedelta(days=1)
    utc = start.astimezone(UTC)
    return {"interval_hours": hours, "hour_utc": utc.hour,
            "anchor_date": utc.date().isoformat(), "enabled": enabled}
