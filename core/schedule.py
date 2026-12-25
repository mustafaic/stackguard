"""Etkin tarama plani: panelden (DB `settings.scan_schedule`) verilen deger varsa o, yoksa env
varsayilani (core/config.py). Orchestrator donguleri, panel "Tarama plani" sayfasi, "Sistem sagligi"
esikleri ve watchdog AYNI cozumlemeyi kullanir -- boylece panelden degisen bir periyot hem bir sonraki
turda uygulanir hem de yanlis "gecikmis" alarmi uretmez (2026-12-06).

Kalemler ve sinirlar (bos deger = varsayilan):
  mirror_sync_interval_hours      1-336 sa  OSV / KEV / EPSS advisory aynasi
  advisory_db_sync_interval_hours 1-336 sa  Trivy / Grype zafiyet veritabani senkronu
  image_cycle_interval_hours      1-336 sa  Docker imaj tarama dongusu"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, replace
from typing import Any, Dict, Optional, Tuple

from core.repo_scan_policy import effective_repo_scan_policy
from core.settings_store import (
    DEFAULT_DIGEST_SCHEDULE, DEFAULT_SCAN_SCHEDULE, DIGEST_SCHEDULE_KEY, SCAN_SCHEDULE_KEY, get_setting,
)

SOURCE_PANEL = "panel"
SOURCE_DEFAULT = "default"


@dataclass(frozen=True)
class ScheduleItem:
    key: str
    value: float  # birimi `unit`
    unit: str  # "hours" | "minutes"
    source: str  # SOURCE_PANEL | SOURCE_DEFAULT
    minimum: float
    maximum: float
    enabled: bool = True

    @property
    def hours(self) -> float:
        return self.value / 60 if self.unit == "minutes" else self.value


# anahtar -> (env Settings alani, birim, env degerini birime ceviren carpan, min, max)
_ITEMS: Dict[str, Tuple[str, str, float, float, float]] = {
    "mirror_sync_interval_hours": ("mirror_sync_interval_hours", "hours", 1, 1, 336),
    "advisory_db_sync_interval_hours": ("trivy_db_sync_interval_hours", "hours", 1, 1, 336),
    "image_cycle_interval_hours": ("image_cycle_interval_hours", "hours", 1, 1, 336),
}
SCAN_SCHEDULE_FIELDS = tuple(_ITEMS)


def stored_scan_schedule(session: Any) -> Dict[str, Any]:
    return {**DEFAULT_SCAN_SCHEDULE, **(get_setting(session, SCAN_SCHEDULE_KEY) or {})}


def _panel_value(raw: Any, lo: float, hi: float) -> Optional[float]:
    if raw in (None, ""):
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if lo <= value <= hi else None


def effective_scan_schedule(session: Any, settings: Any) -> Dict[str, ScheduleItem]:
    """`session` None ise yalniz env varsayilanlari doner (DB'siz testler / baslangic)."""
    stored = stored_scan_schedule(session) if session is not None else {}
    out: Dict[str, ScheduleItem] = {}
    for key, (attr, unit, factor, lo, hi) in _ITEMS.items():
        panel = _panel_value(stored.get(key), lo, hi)
        if panel is not None:
            out[key] = ScheduleItem(key, panel, unit, SOURCE_PANEL, lo, hi)
        else:
            out[key] = ScheduleItem(key, round(float(getattr(settings, attr)) * factor, 4), unit, SOURCE_DEFAULT, lo, hi)
    policy = effective_repo_scan_policy(session)
    out["repo_cycle_interval_hours"] = ScheduleItem(
        "repo_cycle_interval_hours", policy["interval_hours"], "hours", SOURCE_PANEL, 6, 168,
        policy.get("enabled", True))
    if (stored.get("image_plan") or {}).get("enabled") is False:
        out["image_cycle_interval_hours"] = replace(out["image_cycle_interval_hours"], enabled=False)
    return out


def effective_digest_interval_hours(session: Any, settings: Any) -> Tuple[float, str]:
    stored = {**DEFAULT_DIGEST_SCHEDULE, **(get_setting(session, DIGEST_SCHEDULE_KEY) or {})} if session is not None else {}
    panel = _panel_value(stored.get("interval_hours"), 1, 168)
    if panel is not None:
        return panel, SOURCE_PANEL
    return float(settings.daily_jobs_interval_hours), SOURCE_DEFAULT


def digest_due_after_hours(interval_hours: float, send_hour_utc: Optional[int], last: Optional[dt.datetime]) -> float:
    """Gunluk ozet esigi (saat); orchestrator dongusu ve panel tahmini AYNI kurali kullanir. Gonderim saati
    secilmisse esik 1 saat erken dolar, gonderim o saatin BASINDA olur (aksi halde her gun ~10 dk kayardi).
    Son ozet o saatte gonderilmediyse (kurulum ani, saat sonradan secildi) esik 1 saat: ilk gelen hedef saatte
    gider. Aksi halde kurulumdan sonraki ilk gun atlanirdi (2026-12-25)."""
    if send_hour_utc is None:
        return interval_hours
    if last is not None and last.astimezone(dt.timezone.utc).hour != int(send_hour_utc):
        return 1.0
    return max(interval_hours - 1, 1)


def parse_schedule_field(key: str, raw: str) -> Tuple[Optional[float], bool]:
    """Form degeri -> (deger | None=varsayilan, gecerli_mi). Bos = varsayilana don (gecerli)."""
    _attr, _unit, _factor, lo, hi = _ITEMS[key]
    raw = (raw or "").strip().replace(",", ".")
    if not raw:
        return None, True
    try:
        value = float(raw)
    except ValueError:
        return None, False
    if not lo <= value <= hi:
        return None, False
    return (int(value) if value.is_integer() else value), True


def field_bounds(key: str) -> Tuple[float, float]:
    _attr, _unit, _factor, lo, hi = _ITEMS[key]
    return lo, hi


# Panel acilir liste secenekleri (2026-12-06 kullanici istegi: serbest metin yerine listeden secim). Sunucu
# tarafi dogrulama (parse_schedule_field / sinirlar) AYNEN gecerli; kayitli deger listede yoksa (eski elle
# girilmis deger) sayfa onu da secenek olarak gosterir, boylece sessizce degismez.
_HOUR_CHOICES = (1, 2, 3, 6, 12, 24, 48, 72, 168, 336)
SCHEDULE_CHOICES: Dict[str, Tuple[float, ...]] = {
    "mirror_sync_interval_hours": _HOUR_CHOICES,
    "advisory_db_sync_interval_hours": _HOUR_CHOICES,
    "image_cycle_interval_hours": _HOUR_CHOICES,
}
HOST_MIN_INTERVAL_CHOICES: Tuple[float, ...] = (1, 2, 3, 6, 12, 24, 48, 72, 168)
DIGEST_INTERVAL_CHOICES: Tuple[float, ...] = (6, 12, 24, 48, 72, 168)


def with_current(choices: Tuple[float, ...], current: Any) -> Tuple[float, ...]:
    """Secenek listesine (yoksa) kayitli degeri ekler, sirali doner."""
    try:
        value = float(current) if current not in (None, "") else None
    except (TypeError, ValueError):
        value = None
    if value is None or value in choices:
        return choices
    return tuple(sorted({*choices, int(value) if value.is_integer() else value}))
