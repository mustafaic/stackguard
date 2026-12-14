"""Zafiyet veritabanlarini ELLE denetle / guncelle (2026-12-11 kullanici istegi: Sistem sagligi sayfasinda
"Guncellemeleri denetle" dugmesi).

Panel GitHub'a / internete baglanmaz (docs/THREAT_MODEL.md): dugme yalniz bir ISTEK kaydeder (`settings`
tablosunda `advisory_update_check`); orchestrator'in denetim dongusu istegi gorur, OSV / KEV / EPSS (ve aciksa
Trivy / Grype) veritabanlarini indirir, her kaynak icin sonucu yazar:
  updated : yeni veri indirildi (icerik ozeti oncekinden farkli)
  current : zaten guncel (ayni icerik / Trivy-Grype "guncel, indirme atlandi")
  failed  : indirilemedi (hata metniyle)
OSV verisi degistiyse repolar yeni veriyle hemen yeniden eslestirilir. Panel sonucu
Sistem sagligi sayfasinda ve kose bildirimiyle gosterir.

Durum: pending (istendi) -> running (calisiyor) -> done. Orchestrator yeniden baslarsa yarim kalan istek
yeniden calistirilir."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from core.settings_store import get_setting, set_setting

ADVISORY_UPDATE_KEY = "advisory_update_check"
STATUS_PENDING = "pending"
STATUS_RUNNING = "running"
STATUS_DONE = "done"
RESULT_UPDATED = "updated"
RESULT_CURRENT = "current"
RESULT_FAILED = "failed"
# Bu sureden eski "pending/running" istek takilmis sayilir: yeni istek kabul edilir.
STALE_AFTER = dt.timedelta(hours=2)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _parse(value: Any) -> Optional[dt.datetime]:
    try:
        return dt.datetime.fromisoformat(value) if value else None
    except (TypeError, ValueError):
        return None


def update_state(session: Session) -> Dict[str, Any]:
    """Son istegin durumu (zamanlar datetime'a cevrilmis). Hic istek yoksa bos sozluk."""
    raw = dict(get_setting(session, ADVISORY_UPDATE_KEY) or {})
    for key in ("requested_at", "started_at", "finished_at"):
        raw[key] = _parse(raw.get(key))
    raw.setdefault("results", [])
    return raw


def in_progress(state: Dict[str, Any], now: Optional[dt.datetime] = None) -> bool:
    if state.get("status") not in (STATUS_PENDING, STATUS_RUNNING):
        return False
    since = state.get("started_at") or state.get("requested_at")
    return since is not None and (now or _now()) - since < STALE_AFTER


def request_update(session: Session, username: str, user_id: Optional[int] = None) -> bool:
    """Yeni denetim istegi. Zaten bekleyen / calisan bir istek varsa False (ikinci istek eklenmez)."""
    if in_progress(update_state(session)):
        return False
    set_setting(session, ADVISORY_UPDATE_KEY, {
        "status": STATUS_PENDING, "requested_at": _now().isoformat(), "requested_by": username, "results": [],
    }, updated_by_user_id=user_id)
    return True


def save_state(session: Session, state: Dict[str, Any]) -> None:
    stored = {k: (v.isoformat() if isinstance(v, dt.datetime) else v) for k, v in state.items()}
    set_setting(session, ADVISORY_UPDATE_KEY, stored)


def summarize(results: List[Dict[str, Any]]) -> Dict[str, int]:
    out = {RESULT_UPDATED: 0, RESULT_CURRENT: 0, RESULT_FAILED: 0}
    for row in results:
        out[row.get("result", RESULT_FAILED)] = out.get(row.get("result", RESULT_FAILED), 0) + 1
    return out


__all__ = [
    "ADVISORY_UPDATE_KEY", "RESULT_CURRENT", "RESULT_FAILED", "RESULT_UPDATED", "STATUS_DONE", "STATUS_PENDING",
    "STATUS_RUNNING", "in_progress", "request_update", "save_state", "summarize", "update_state",
]
