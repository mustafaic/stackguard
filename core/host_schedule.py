"""A1: toplama zamanlamasi -- gunluk limit, geri cekilme, bakim penceresi, jitter. SAF fonksiyonlar
(orchestrator zamanlar, executor pencereyi baglanmadan hemen once TEKRAR kontrol eder)."""

from __future__ import annotations

import datetime as dt
import re
from typing import Optional, Tuple

# Kalici hata: otomatik yeniden deneme gunde 1 (hesap kilitleme / SOC alarmi yaratma).
PERMANENT_ERRORS = frozenset({
    "host_key_mismatch", "auth_failed", "credential_missing", "credential_environment_mismatch",
    "invalid_host_record", "output_too_large", "target_not_allowed",
})
PERMANENT_RETRY_HOURS = 24
TRANSIENT_RETRY_MINUTES = 60

_WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")


def parse_window(value: str) -> Optional[Tuple[int, int]]:
    """'HH:MM-HH:MM' (UTC) -> (baslangic_dk, bitis_dk). Gecersiz veya bos aralik -> None."""
    m = _WINDOW_RE.match(value or "")
    if not m:
        return None
    start = int(m.group(1)) * 60 + int(m.group(2))
    end = int(m.group(3)) * 60 + int(m.group(4))
    return None if start == end else (start, end)


def in_window(window: Optional[str], now: dt.datetime) -> bool:
    """Pencere yoksa her zaman True. Bozuk pencere -> False (guvenli taraf: toplama yapma).
    Gece yarisini asan pencere desteklenir ('22:00-04:00')."""
    if not window:
        return True
    parsed = parse_window(window)
    if parsed is None:
        return False
    start, end = parsed
    current = now.astimezone(dt.timezone.utc)
    minute = current.hour * 60 + current.minute
    return start <= minute < end if start < end else (minute >= start or minute < end)


def limit_remaining(last_executed_at: Optional[dt.datetime], min_interval_hours: float, now: dt.datetime) -> dt.timedelta:
    """Gunluk limit: toplayici en son calismis olabilecegi andan itibaren kalan bekleme (0 = serbest)."""
    if last_executed_at is None:
        return dt.timedelta(0)
    left = last_executed_at + dt.timedelta(hours=min_interval_hours) - now
    return max(left, dt.timedelta(0))


def due_reason(
    *, now: dt.datetime, last_collect_at: Optional[dt.datetime], last_status: Optional[str], last_error: Optional[str],
    last_executed_at: Optional[dt.datetime], requested_at: Optional[dt.datetime], frequency_hours: int,
    min_interval_hours: float, calendar_due: bool = False,
) -> Optional[str]:
    """'manual' | 'scheduled' | None. Gunluk limit HER ZAMAN once gelir (elle istek de asamaz)."""
    if limit_remaining(last_executed_at, min_interval_hours, now) > dt.timedelta(0):
        return None
    if requested_at is not None and (last_collect_at is None or requested_at > last_collect_at):
        return "manual"
    if last_collect_at is None:
        return "scheduled"
    age = now - last_collect_at
    if last_status == "ok":
        if calendar_due:
            return "scheduled"  # The absolute slot replaces the rolling frequency, never the safety limit.
        wait = dt.timedelta(hours=max(frequency_hours, min_interval_hours))
    elif last_error in PERMANENT_ERRORS:
        wait = dt.timedelta(hours=PERMANENT_RETRY_HOURS)
    else:
        wait = dt.timedelta(minutes=TRANSIENT_RETRY_MINUTES)
    return "scheduled" if age >= wait else None
