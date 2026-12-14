"""Dongu saglik esikleri: watchdog (log/ping) ve panel "Sistem Sagligi" sayfasi AYNI kurali kullanir.

Esik = 2 x periyot + 1 saat (tek kacirilan tur alarm uretmesin). `orchestrator` icin ayri, daha siki esik
(`heartbeat_stale_threshold_seconds`). Saf fonksiyonlar: DB/IO yok."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

STATUS_OK = "ok"
STATUS_STALE = "stale"
STATUS_NEVER = "never"
STATUS_DISABLED = "disabled"

EXECUTOR_INTERVAL_HOURS = 0.1  # executor ~15-30 sn'de bir yazar


@dataclass(frozen=True)
class Component:
    name: str
    label: str
    interval_hours: float
    enabled: bool
    watched: bool = True  # watchdog alarm uretir mi

    @property
    def stale_after_seconds(self) -> float:
        return (2 * self.interval_hours + 1) * 3600


def components(settings: Any, schedule: Optional[Dict[str, Any]] = None,
               digest_interval_hours: Optional[float] = None) -> List[Component]:
    """Orchestrator disindaki periyodik donguler. `enabled` orchestrator/main.py'deki baslatma kosullariyla
    aynidir; kapali ozellik panelde "kapali" gorunur. `schedule`: core/schedule.effective_scan_schedule
    ciktisi -- verilirse esikler panelden ayarlanan ETKIN periyotlarla hesaplanir (yanlis "gecikmis" yok)."""
    host_matching = settings.host_scan_enabled and not settings.host_dry_inventory
    vuln_db = settings.image_scan_enabled or host_matching

    def hours(key: str, default: float) -> float:
        item = (schedule or {}).get(key)
        return item.hours if item is not None else default

    def planned(key: str) -> bool:
        return getattr((schedule or {}).get(key), "enabled", True)

    db_sync = hours("advisory_db_sync_interval_hours", settings.trivy_db_sync_interval_hours)
    return [
        Component("mirror_sync", "Advisory aynası (OSV / KEV / EPSS)", hours("mirror_sync_interval_hours", settings.mirror_sync_interval_hours), True),
        Component("hat_b", "Repo tam eşleştirme", hours("repo_cycle_interval_hours", 24), planned("repo_cycle_interval_hours")),
        Component("canary", "Uçtan uca canary testi", settings.canary_interval_hours, True),
        Component("daily_digest", "Günlük özet bildirimi", digest_interval_hours or settings.daily_jobs_interval_hours, True, watched=False),
        Component("mirror_trivy", "Trivy veritabanı senkronu", db_sync, vuln_db),
        Component("mirror_grype", "Grype veritabanı senkronu", db_sync, vuln_db and settings.grype_enabled),
        Component("image_scan", "İmaj tarama döngüsü", hours("image_cycle_interval_hours", settings.image_cycle_interval_hours),
                  settings.image_scan_enabled and planned("image_cycle_interval_hours")),
        Component("host_scan", "Sunucu tarama döngüsü", settings.host_cycle_interval_minutes / 60, settings.host_scan_enabled),
        Component("executor", "Sunucu toplama servisi (executor)", EXECUTOR_INTERVAL_HOURS, settings.host_scan_enabled),
    ]


def component_status(component: Component, age_seconds: Optional[float]) -> str:
    if not component.enabled:
        return STATUS_DISABLED
    if age_seconds is None:
        return STATUS_NEVER
    return STATUS_STALE if age_seconds > component.stale_after_seconds else STATUS_OK
