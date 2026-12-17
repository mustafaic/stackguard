"""core.models.Setting icin paylasilan okuma/yazma yardimcilari (app VE
orchestrator kullanir -- app admin'in degistirdigi degerleri yazar,
orchestrator bildirim gonderirken okur). Upsert deseni, orchestrator/main.py
_write_heartbeat() ile AYNI (pg_insert ... on_conflict_do_update)."""

from __future__ import annotations

import datetime as dt
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.models import Setting

SLA_DAYS_KEY = "sla_days"
NOTIFICATIONS_KEY = "notifications"
VIEWER_TRIGGER_KEY = "viewer_manual_trigger"
TEAMS_KEY = "teams"
KEV_ALERT_CUTOFF_KEY = "kev_instant_alert_cutoff"
# Panelden girilen e-posta sunucusu (Bildirimler > E-posta > Kanal ayarlari). Dolu ise env'deki SMTP_* ayarlarinin
# yerine gecer; bos ise env kullanilir. security: "starttls" (587/25) | "ssl" (bastan TLS, 465) | "none" (sifresiz,
# yalniz kimliksiz ic relay). password_encrypted: Fernet token -- DUZ METIN PAROLA BURADA ASLA TUTULMAZ.
SMTP_KEY = "smtp"
SMTP_SECURITY = ("starttls", "ssl", "none")
DEFAULT_SMTP: dict[str, Any] = {
    "host": "", "port": 587, "security": "starttls", "username": "", "password_encrypted": None, "from_address": "",
}
# V3-3 S7: kill-switch -- {"stopped": bool, "by": str, "at": iso}. stopped=True iken executor HICBIR SSH baglantisi kurmaz.
HOST_KILL_SWITCH_KEY = "host_scan_kill_switch"
# Admin panelden ayarlanabilir sunucu tarama zamanlamasi (kullanici istegi: "saat kacta
# yapilacak, siklik ne olacak"). min_interval_hours ENV HOST_MIN_COLLECT_INTERVAL_HOURS'u
# (core/config.py) ezer -- DB'de deger varsa o kullanilir. default_window: host'un kendi
# maintenance_window'u BOSSA uygulanan varsayilan 'HH:MM-HH:MM' (UTC); bos string = sinir yok.
HOST_SCHEDULE_KEY = "host_schedule"
NETBOX_KEY = "netbox"
# Admin panelden GitHub API adresi (GHE icin -- ornek: https://ghe.sirket.local/api/v3).
# Bos = core/config.py GITHUB_API_BASE_URL (env) kullanilir. NOT: GHE'ye gecis GitHub App
# KIMLIGINI de degistirir (app id / installation id / private key, hepsi env) -- bu alan
# yalniz adresi degistirir, kimlik degisikligi orchestrator'in yeniden baslatilmasini gerektirir.
GITHUB_KEY = "github"
# Admin panelden tarama periyotlari (kullanici istegi: "hangi periyotla tarama yapilacak").
# Degerler None ise core/config.py'deki ENV varsayilani kullanilir.
SCAN_SCHEDULE_KEY = "scan_schedule"
# Gunluk ozetin (e-posta + Teams) gonderim periyodu/saati. send_hour_utc belirtilmisse
# ozet o saate kadar BEKLER (gun icinde erken tetiklenmez); None = esik dolar dolmaz gonderilir.
DIGEST_SCHEDULE_KEY = "digest_schedule"

DEFAULT_HOST_SCHEDULE: dict[str, Any] = {"min_interval_hours": None, "default_window": ""}
# api_key_encrypted: Fernet token (str) ya da None -- DUZ METIN API KEY BURADA ASLA
# TUTULMAZ (bkz. core/backup_crypto.py, Teams webhook ile AYNI desen).
DEFAULT_NETBOX: dict[str, Any] = {"base_url": "", "api_key_encrypted": None}
DEFAULT_GITHUB: dict[str, Any] = {"api_base_url": ""}
DEFAULT_SCAN_SCHEDULE: dict[str, Any] = {
    "image_cycle_interval_hours": None, "advisory_db_sync_interval_hours": None,
    "mirror_sync_interval_hours": None,
}
DEFAULT_DIGEST_SCHEDULE: dict[str, Any] = {"interval_hours": None, "send_hour_utc": None}
# Repo tarama politikasi (2026-12-11 kullanici istegi: "her commit'te taramaya gerek yok ya da bir ayar olsun").
# Nasil eklendigine bakmadan (GitHub App, baglanti, eski tekil token) TUM repolara ayni kural uygulanir.
# Gunluk ortak kontrol saati UTC saklanir. 00 UTC = 03 Europe/Istanbul.
REPO_SCAN_POLICY_KEY = "repo_scan_policy"
DEFAULT_REPO_SCAN_POLICY: dict[str, Any] = {"mode": "scheduled", "interval_hours": 24, "hour_utc": 0}

# events: e-posta kanalinda hangi olaylarin gonderilecegi (Teams'teki olay setiyle ayni). Kayitli
# deger yoksa/anahtar eksikse olay ACIK sayilir -- 2026-12-06 oncesi davranis korunur.
NOTIFICATION_EVENTS = (
    "critical_sca_finding", "new_secret_finding", "daily_digest", "critical_infra_finding", "host_key_mismatch",
)
DEFAULT_NOTIFICATIONS: dict[str, Any] = {"email_enabled": False, "recipients": [], "events": {e: True for e in NOTIFICATION_EVENTS}}
# webhook_url_encrypted: Fernet token (str) ya da None -- DUZ METIN URL
# BURADA ASLA TUTULMAZ (bkz. core/backup_crypto.py, docs/THREAT_MODEL.md 9).
DEFAULT_TEAMS: dict[str, Any] = {
    "enabled": False,
    "webhook_url_encrypted": None,
    "events": {"critical_sca_finding": True, "new_secret_finding": True, "daily_digest": True},
}
# Bildirim kurallari (2026-12-06, Bildirimler sayfasi): iki kanal icin ORTAK.
#   scope        : "all" = tum kritik bulgular | "patchable" = yalniz yamasi yayimlanmis (fix_status=PATCH_AVAILABLE)
#                  olanlar + aktif istismar edilenler (KEV, yamasi olmasa da). Yamasi SONRADAN cikan bulgu, yama ciktigi turda bildirilir (FIX_AVAILABLE olayi).
#                  Gunluk ozetteki acik/kapanan sayilari da ayni kapsamla sayilir. Secret ve host anahtari
#                  olaylarinda yama kavrami yok: her zaman gonderilir.
#   email_format : "text" = yalniz ozet metni | "both" = ozet metni + ayrinti listesi eki (tek .md dosyasi,
#                  core/digest_report.py). Eski "md" degeri "both" olarak okunur.
#                  Teams webhook dosya eki tasiyamaz: Teams'e her zaman kisa metin gider.
#   critical_min_cvss : ANINDA bildirim esigi (kritik repo / imaj / sunucu bulgusu): CVSS >= bu deger. Varsayilan 9.
#   kev_always        : True = KEV listesindeki (aktif somurulen) bulgu skoru esigin altinda da bildirilir.
#   digest_min_cvss   : gunluk ozetin kapsadigi acik/kapanan sayilarinin CVSS alt siniri. Varsayilan 7.
#   (2026-12-11 kullanici istegi: "biri 7.5 isteyebilir, biri duz 8 ve uzeri" -> 0.1 adimli, 0.1-10 arasi.)
NOTIFICATION_RULES_KEY = "notification_rules"
SCOPE_ALL = "all"
SCOPE_PATCHABLE = "patchable"
NOTIFICATION_SCOPES = (SCOPE_ALL, SCOPE_PATCHABLE)
EMAIL_FORMATS = ("text", "both")
DEFAULT_CRITICAL_MIN_CVSS = 9.0
DEFAULT_DIGEST_MIN_CVSS = 7.0
DEFAULT_NOTIFICATION_RULES: dict[str, Any] = {
    "scope": SCOPE_ALL, "email_format": "both", "critical_min_cvss": DEFAULT_CRITICAL_MIN_CVSS,
    "kev_always": True, "digest_min_cvss": DEFAULT_DIGEST_MIN_CVSS,
}


def parse_cvss_threshold(value: Any) -> Optional[float]:
    """'7,5' / '7.5' / 7.5 -> 7.5 (0.1 hassasiyet); 0.1-10 disi ya da sayi degil -> None."""
    try:
        number = round(float(str(value).strip().replace(",", ".")), 1)
    except (TypeError, ValueError):
        return None
    return number if 0.1 <= number <= 10.0 else None


def notification_rules(session: Session) -> dict[str, Any]:
    stored = get_setting(session, NOTIFICATION_RULES_KEY) or {}
    rules = {**DEFAULT_NOTIFICATION_RULES, **stored}
    if rules["scope"] not in NOTIFICATION_SCOPES:
        rules["scope"] = SCOPE_ALL
    if rules["email_format"] not in EMAIL_FORMATS:
        rules["email_format"] = "both"
    rules["critical_min_cvss"] = parse_cvss_threshold(rules["critical_min_cvss"]) or DEFAULT_CRITICAL_MIN_CVSS
    rules["digest_min_cvss"] = parse_cvss_threshold(rules["digest_min_cvss"]) or DEFAULT_DIGEST_MIN_CVSS
    rules["kev_always"] = rules["kev_always"] is not False
    return rules


# Bildirimlerdeki panel linki (2026-12-09): kurulumda adres (DNS / TLS) belli olmayabilir; yonetici Bildirimler
# sayfasindan girer. Bos = env PANEL_BASE_URL (core/config.py), o da bossa link eklenmez.
PANEL_URL_KEY = "panel_url"


def effective_panel_url(session: Session, env_value: Optional[str] = None) -> Optional[str]:
    stored = get_setting(session, PANEL_URL_KEY) or {}
    value = stored.get("url") if isinstance(stored, dict) else None
    return value or env_value or None


# master_prompt.md 6 A10: "viewer'lara elle tetikleme izni (varsayilan
# kapali, hiz limitli)".
DEFAULT_VIEWER_TRIGGER: dict[str, Any] = {"enabled": False, "max_per_hour": 3}


def get_setting(session: Session, key: str, default: Optional[Any] = None) -> Any:
    row = session.get(Setting, key)
    return row.value if row is not None else default


def set_setting(session: Session, key: str, value: Any, updated_by_user_id: Optional[int] = None) -> None:
    stmt = (
        pg_insert(Setting)
        .values(key=key, value=value, updated_by_user_id=updated_by_user_id)
        .on_conflict_do_update(index_elements=["key"], set_={"value": value, "updated_by_user_id": updated_by_user_id})
    )
    session.execute(stmt)


def kev_alert_cutoff(session: Session) -> dt.datetime:
    """Persist the database time of activation once, including across concurrent starts."""
    value = get_setting(session, KEV_ALERT_CUTOFF_KEY)
    if value is None:
        now = session.scalar(select(func.now()))
        value = session.scalar(
            pg_insert(Setting).values(key=KEV_ALERT_CUTOFF_KEY, value=now.isoformat())
            .on_conflict_do_nothing(index_elements=[Setting.key]).returning(Setting.value)
        )
        if value is None:
            value = session.scalar(select(Setting.value).where(Setting.key == KEV_ALERT_CUTOFF_KEY))
    return dt.datetime.fromisoformat(value)
