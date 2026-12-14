"""Commit kontrolu ve mevcut bagimliliklarin yeniden eslestirilmesi icin ortak takvim."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, Optional

from core.scan_plan import PERIODS, next_check, normalized_clock
from core.settings_store import DEFAULT_REPO_SCAN_POLICY, REPO_SCAN_POLICY_KEY, get_setting

SCHEDULED_CHECK_BEAT = "repo_scan_cycle"


def normalize_policy(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    # Only the new, anchored plans opt in to configurable intervals.
    if raw and "anchor_date" in raw and raw.get("interval_hours") in PERIODS:
        return {"mode": "scheduled", **normalized_clock(raw, hour=0, interval=raw["interval_hours"])}
    # Retain the configured hour across upgrades, including midnight UTC.
    hour = (raw or {}).get("hour_utc")
    if type(hour) is not int or not 0 <= hour < 24:
        hour = DEFAULT_REPO_SCAN_POLICY["hour_utc"]
    return {**DEFAULT_REPO_SCAN_POLICY, "hour_utc": hour}


def effective_repo_scan_policy(session: Any) -> Dict[str, Any]:
    return normalize_policy(get_setting(session, REPO_SCAN_POLICY_KEY) if session is not None else None)


def next_scheduled_check(policy: Dict[str, Any], last_check: Optional[dt.datetime],
                         now: dt.datetime) -> Optional[dt.datetime]:
    return next_check(policy, last_check, now)


def scheduled_check_due(policy: Dict[str, Any], last_check: Optional[dt.datetime], now: dt.datetime) -> bool:
    return next_scheduled_check(policy, last_check, now) == now
