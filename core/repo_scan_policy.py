"""Commit kontrolu ve mevcut bagimliliklarin yeniden eslestirilmesi icin tek gunluk saat."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, Optional

from core.settings_store import DEFAULT_REPO_SCAN_POLICY, REPO_SCAN_POLICY_KEY, get_setting

SCHEDULED_CHECK_BEAT = "repo_scan_cycle"


def normalize_policy(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    # Retain the configured hour across upgrades, including midnight UTC.
    hour = (raw or {}).get("hour_utc")
    if type(hour) is not int or not 0 <= hour < 24:
        hour = DEFAULT_REPO_SCAN_POLICY["hour_utc"]
    return {**DEFAULT_REPO_SCAN_POLICY, "hour_utc": hour}


def effective_repo_scan_policy(session: Any) -> Dict[str, Any]:
    return normalize_policy(get_setting(session, REPO_SCAN_POLICY_KEY) if session is not None else None)


def next_scheduled_check(policy: Dict[str, Any], last_check: Optional[dt.datetime],
                         now: dt.datetime) -> dt.datetime:
    """Allow catch-up inside the selected hour only. Never drift with the previous finish time."""
    slot = now.astimezone(dt.timezone.utc).replace(hour=policy["hour_utc"], minute=0, second=0, microsecond=0)
    if now >= slot + dt.timedelta(hours=1) or (last_check is not None and last_check >= slot):
        return slot + dt.timedelta(days=1)
    return max(now, slot)


def scheduled_check_due(policy: Dict[str, Any], last_check: Optional[dt.datetime], now: dt.datetime) -> bool:
    return next_scheduled_check(policy, last_check, now) == now
