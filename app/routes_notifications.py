"""Bildirimler (2026-12-06): hangi olayda hangi kanala ne gittigini HERKES gorur, ayarlari yalniz admin degistirir.

E-posta: SMTP sunucusu panelden girilebilir (`/settings/smtp`, parola SIFRELI saklanir); girilmezse sunucu
config'indeki (orchestrator env) SMTP_* ayarlari kullanilir. Burada ayrica ac/kapat, alici listesi ve olay secimi.
Izinli alici alan adlari yine yalniz sunucu config'indedir (panelden degistirilemez). Teams: webhook URL'si SIFRELI saklanir (docs/THREAT_MODEL.md 9). Gunluk ozet saati
gosterim diliminde (Turkiye saati) girilir, `send_hour_utc` olarak saklanir. Form adresleri eski Ayarlar
sayfasindakiyle ayni (`/settings/...`). `_settings` app/routes_settings.py ile ORTAK nesnedir."""

from __future__ import annotations

import datetime as dt
import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, Form
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin, require_user
from app.i18n import N_, gettext as _
from app.routes_settings import _settings
from app.time_display import local_hour_to_utc, utc_hour_to_local
from app.finding_sources import image_names_in_scope
from core.access import (
    AccessScope, FULL_ACCESS, account_emails, extra_recipients, owner_counts, owner_recipients, scope_for_user,
)
from core.daily_digest import make_digest_options
from core.backup_crypto import InvalidToken, decrypt_bytes, encrypt_bytes, load_fernet_key
from core.digest import build_digest, digest_counts
from core.digest_report import XLSX_MEDIA_TYPE, digest_list_filename, digest_list_xlsx
from core.models import SystemHeartbeat, User
from core.notifications import parse_domains, send_teams_message, smtp_stored_complete, split_recipients
from core.schedule import DIGEST_INTERVAL_CHOICES, digest_due_after_hours, effective_digest_interval_hours, with_current
from core.settings_store import (
    DEFAULT_DIGEST_SCHEDULE, DEFAULT_NOTIFICATIONS, DEFAULT_SMTP, DEFAULT_TEAMS, DIGEST_SCHEDULE_KEY, EMAIL_FORMATS,
    NOTIFICATIONS_KEY, NOTIFICATION_EVENTS, NOTIFICATION_RULES_KEY, NOTIFICATION_SCOPES, PANEL_URL_KEY, SMTP_KEY,
    SMTP_SECURITY, TEAMS_KEY,
    effective_panel_url, get_setting, notification_rules, parse_cvss_threshold, set_setting,
)

LOG = logging.getLogger(__name__)
router = APIRouter()

# docs/THREAT_MODEL.md madde 9/10: webhook URL'si admin panelden girilir (SSRF: sunucu bu URL'ye POST atar) --
# yalniz resmi MS Teams/Power Automate webhook host'larina izin verilir.
# - .webhook.office.com: klasik Office 365 Connector (Incoming Webhook).
# - .logic.azure.com: klasik Azure Logic Apps HTTP trigger.
# - .environment.api.powerplatform.com: guncel Power Automate "Instant cloud flow" HTTP tetikleyicisi.
_ALLOWED_WEBHOOK_HOST_SUFFIXES = (
    ".webhook.office.com",
    ".logic.azure.com",
    ".environment.api.powerplatform.com",
)

# Olay -> (form alani, ad, ne zaman tetiklenir). Sira = sayfadaki sira. Anahtarlar Teams ve e-posta icin ORTAK.
EVENTS = (
    ("critical_sca_finding", "event_critical_sca", N_("Kritik repo bulgusu"),
     N_("Bir repoda KEV listesinde olan ya da CVSS ≥ 9 yeni bir bağımlılık zafiyeti bulununca, hemen.")),
    ("new_secret_finding", "event_new_secret", N_("Yeni secret bulgusu"),
     N_("Bir repoda yeni sızdırılmış parola/anahtar bulununca, hemen (ilk taramadaki mevcutlar hariç).")),
    ("critical_infra_finding", "event_critical_infra", N_("Kritik imaj/sunucu bulgusu"),
     N_("Bir imaj ya da sunucuda KEV listesinde olan ya da CVSS ≥ 9 yeni bir zafiyet bulununca.")),
    ("host_key_mismatch", "event_host_key", N_("Sunucu host anahtarı uyuşmazlığı"),
     N_("Bir sunucunun SSH anahtarı kayıtlı olandan farklı çıkınca (araya girme şüphesi; toplama durdurulur).")),
    ("daily_digest", "event_daily_digest", N_("Günlük özet"),
     N_("Planlanan saatte: CVSS 7 ve üzeri açıkların kapanan ve hâlâ açık sayıları.")),
)
assert {e[0] for e in EVENTS} == set(NOTIFICATION_EVENTS)
# Esige bagli olaylarin GUNCEL aciklamasi (2026-12-11: esikler Bildirim ayarlarindan degistirilebilir). Yukaridaki
# sabit metinler eski/varsayilan halidir; sayfa bunlari kurallara gore yeniden yazar.
_WHEN_CRITICAL = {
    ("critical_sca_finding", True): N_("Bir repoda KEV listesinde olan ya da CVSS ≥ %(cvss)s yeni bir bağımlılık zafiyeti bulununca, hemen."),
    ("critical_sca_finding", False): N_("Bir repoda CVSS ≥ %(cvss)s yeni bir bağımlılık zafiyeti bulununca, hemen."),
    ("critical_infra_finding", True): N_("Bir imaj ya da sunucuda KEV listesinde olan ya da CVSS ≥ %(cvss)s yeni bir zafiyet bulununca."),
    ("critical_infra_finding", False): N_("Bir imaj ya da sunucuda CVSS ≥ %(cvss)s yeni bir zafiyet bulununca."),
}
_WHEN_DIGEST = N_("Planlanan saatte: CVSS %(cvss)s ve üzeri açıkların kapanan ve hâlâ açık sayıları.")


def _event_when(key: str, default: str, rules: Dict[str, Any]) -> str:
    """Olay aciklamasi, guncel esiklerle (cevrilmis metin)."""
    if (key, rules["kev_always"]) in _WHEN_CRITICAL:
        return _(_WHEN_CRITICAL[(key, rules["kev_always"])]) % {"cvss": f"{rules['critical_min_cvss']:g}"}
    if key == "daily_digest":
        return _(_WHEN_DIGEST) % {"cvss": f"{rules['digest_min_cvss']:g}"}
    return _(default)


# Yama kavrami olan olaylar: "Yalniz yamasi yayimlanmislar" kapsami bunlara uygulanir.
PATCH_SCOPED_EVENTS = ("critical_sca_finding", "critical_infra_finding", "daily_digest")

SCOPE_LABELS = {
    "all": N_("Tüm kritik bulgular"),
    "patchable": N_("Yalnız yaması yayımlanmış olanlar"),
}
SMTP_SECURITY_LABELS = {
    "starttls": N_("STARTTLS (genellikle 587 ya da 25)"),
    "ssl": N_("Baştan TLS / SSL (genellikle 465)"),
    "none": N_("Şifresiz (yalnız kimlik doğrulamasız iç sunucu)"),
}
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_FROM_RE = re.compile(r"^[^@\s<>\"',;]{1,64}@[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,}$")
EMAIL_FORMAT_LABELS = {
    "text": N_("Yalnız özet metni"),
    "both": N_("Özet metni + açık listesi eki (Excel)"),
}


def _teams_fernet_key() -> Optional[bytes]:
    if not _settings.teams_encryption_key_path:
        return None
    try:
        return load_fernet_key(_settings.teams_encryption_key_path)
    except OSError:
        LOG.error("TEAMS_ENCRYPTION_KEY_PATH okunamadi: %s", _settings.teams_encryption_key_path)
        return None


def _encrypt_webhook_url(url: str) -> str:
    key = _teams_fernet_key()
    if key is None:
        raise RuntimeError("teams_encryption_key_path yapilandirilmamis")
    return encrypt_bytes(url.encode("utf-8"), key).decode("ascii")


def _decrypt_webhook_url(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    key = _teams_fernet_key()
    if key is None:
        return None
    try:
        return decrypt_bytes(token.encode("ascii"), key).decode("utf-8")
    except InvalidToken:
        LOG.error("Teams webhook URL'si cozulemedi (anahtar degismis olabilir)")
        return None


def _validate_webhook_url(url: str) -> Optional[str]:
    """Gecersizse kullaniciya gosterilecek hata metnini, gecerliyse None doner."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return N_("Webhook URL'si https:// ile başlamalı.")
    if not any(parts.hostname.endswith(suffix) for suffix in _ALLOWED_WEBHOOK_HOST_SUFFIXES):
        return N_("Webhook URL'si resmi bir Microsoft Teams/Power Automate adresi olmalı (*.webhook.office.com, *.logic.azure.com veya *.environment.api.powerplatform.com).")
    return None


PANEL_URL_MAX = 200


def _validate_panel_url(url: str) -> Optional[str]:
    """Bildirimlerdeki panel linki: yalniz http(s), host zorunlu; kullanici adi / parola / sorgu / parca yok (link
    alicilara gider, kimlik bilgisi tasimamali). Gecersizse hata metni, gecerliyse None."""
    if len(url) > PANEL_URL_MAX or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return N_("Panel adresi geçersiz (boşluk içeremez, en çok 200 karakter).")
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 - gecersiz port ValueError atar
    except ValueError:
        return N_("Panel adresi geçersiz.")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return N_("Panel adresi http:// ya da https:// ile başlamalı (ör. https://secscan.sirket.local).")
    if parts.username or parts.password or parts.query or parts.fragment:
        return N_("Panel adresi kullanıcı adı, parola, ? ya da # içeremez.")
    return None


def _panel_url(db: DbSession) -> Optional[str]:
    return effective_panel_url(db, _settings.panel_base_url)


def _preview_counts(db: DbSession, digest_hours: float, access: AccessScope = FULL_ACCESS) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    return digest_counts(
        db, now - dt.timedelta(hours=digest_hours), images=_settings.image_scan_enabled or _settings.host_image_scan_enabled,
        servers=_settings.host_scan_enabled, scope=notification_rules(db)["scope"], now=now, access=access,
        tz_name=_settings.display_timezone)


def _digest_preview(db: DbSession, digest_hours: float, access: AccessScope = FULL_ACCESS) -> dict:
    """Gunluk ozetin SIMDI gonderilseydi nasil gorunecegi (orchestrator ile ayni core/digest.py ve kurallar).
    Goruntuleyici kendi kaynaklarini kapsayan (kendisine gidecek) ozeti gorur."""
    counts = _preview_counts(db, digest_hours, access)
    return build_digest(counts, panel_url=_panel_url(db), tz_name=_settings.display_timezone)


# Kisisel tercihte hangi olay kime gosterilir: yalniz ilgili kaynagi olan kullaniciya (2026-12-25).
_EVENT_KINDS = {
    "critical_sca_finding": ("repo",), "new_secret_finding": ("repo",),
    "critical_infra_finding": ("image", "host"), "host_key_mismatch": ("host",), "daily_digest": (),
}


def personal_event_rows(user: User, counts: Optional[Dict[str, int]], email_events: Dict[str, bool],
                        rules: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Kullanicinin kendi bildirim secenekleri: ilgili kaynagi olan olaylar (kaynagi yoksa ya da yoneticide --
    `counts` None -- hepsi), yoneticinin kapattigi olay `admin_on=False` (kutu pasif). `on` = kullanicinin secimi
    (eksik = acik)."""
    counts = counts or {}
    owned_any = any(counts.get(k) for k in ("repo", "host", "image"))
    choices = user.notify_events or {}
    rows = []
    for key, _field, label, when in EVENTS:
        kinds = _EVENT_KINDS[key]
        if owned_any and kinds and not any(counts.get(k) for k in kinds):
            continue
        rows.append({"key": key, "label": label, "when": _event_when(key, when, rules),
                     "admin_on": bool(email_events.get(key, True)), "on": bool(choices.get(key, True))})
    return rows


def delivery_status(db: DbSession, users: Optional[List[User]] = None) -> Dict[int, Dict[str, Any]]:
    """Kullanici -> e-posta bildirimi alip almadigi ve nedenleri (Bildirimler "Kimler alır", Kullanicilar ve profil
    ayni sonucu gosterir). 2026-12-28: yonetici de hesabindaki adrese kisisel tercihiyle alir (tum kaynaklar);
    goruntuleyici yalniz kendi kaynaklarinin bildirimlerini."""
    notifications = {**DEFAULT_NOTIFICATIONS, **(get_setting(db, NOTIFICATIONS_KEY) or {})}
    email_on = bool(notifications.get("email_enabled"))
    email_events = {**DEFAULT_NOTIFICATIONS["events"], **(notifications.get("events") or {})}
    domains = parse_domains(_settings.smtp_allowed_recipient_domains)
    reachable = {o.user_id for o in owner_recipients(db, domains)} if domains else set()
    counts = owner_counts(db)
    rules = notification_rules(db)
    if users is None:
        users = list(db.execute(select(User).order_by(User.username)).scalars())
    out: Dict[int, Dict[str, Any]] = {}
    for u in users:
        problems: List[str] = []
        c = None if u.role == "admin" else counts.get(u.id, {"repo": 0, "host": 0, "image": 0})
        events = personal_event_rows(u, c, email_events, rules)
        if not u.is_active:
            problems.append(N_("Hesap devre dışı."))
        if c is not None and not (c["repo"] or c["host"] or c["image"]):
            problems.append(N_("Kaynak atanmadı."))
        if not u.email:
            problems.append(N_("E-posta adresi yok."))
        elif not u.notify_email or not any(e["on"] and e["admin_on"] for e in events):
            problems.append(N_("Kullanıcı kişisel bildirimleri kapattı."))
        elif u.id not in reachable and not problems:
            problems.append(N_("Adres izinli alan adlarında değil."))
        if not email_on:
            problems.append(N_("E-posta kanalı kapalı."))
        out[u.id] = {"user": u, "counts": c, "problems": problems, "receives": not problems, "events": events,
                     "digest_format": u.digest_format}
    return out


def _recipient_rows(db: DbSession, notifications: dict) -> List[Dict[str, Any]]:
    """Kimler alir (2026-12-28): yoneticiler (tum kaynaklar), goruntuleyiciler (kendi kaynaklari), sonra ek alicilar
    (hesabi olmayan adresler, tum bildirimler). Hesaba ait bir adres ek alici olarak kullanilmaz: satirda nedeni."""
    users = list(db.execute(select(User).order_by(User.role, User.username)).scalars())
    status = delivery_status(db, users)
    rows: List[Dict[str, Any]] = [status[u.id] for u in users]
    email_on = bool(notifications.get("email_enabled"))
    domains = parse_domains(_settings.smtp_allowed_recipient_domains)
    accounts = account_emails(db)
    for address in [r for r in notifications.get("recipients") or [] if r]:
        problems: List[str] = []
        owner = accounts.get(address.strip().lower())
        if owner is not None:
            problems.append(N_("Bir görüntüleyici hesabına ait: ek alıcı olarak kullanılmaz, yalnız kendi kaynaklarını alır.")
                            if owner.role != "admin" else
                            N_("Bir yönetici hesabına ait: ek alıcı olarak kullanılmaz, hesabından alır."))
        elif not domains or not split_recipients([address], domains)[0]:
            problems.append(N_("Adres izinli alan adlarında değil."))
        if not email_on:
            problems.append(N_("E-posta kanalı kapalı."))
        rows.append({"user": None, "address": address, "account": owner, "counts": None, "problems": problems,
                     "receives": not problems, "events": [], "digest_format": None})
    return rows


def next_digest_at(last: Optional[dt.datetime], interval_hours: float, send_hour_utc: Optional[int],
                   now: dt.datetime) -> dt.datetime:
    """Tahmini sonraki ozet ani (esik: core/schedule.py::digest_due_after_hours, orchestrator ile ayni kural): esik
    dolunca, saat secilmisse o saatin basinda. Gecmise dusen tahmin `now` olur (sirada)."""
    threshold = digest_due_after_hours(interval_hours, send_hour_utc, last)
    earliest = last + dt.timedelta(hours=threshold) if last else now
    start = max(earliest, now)
    if send_hour_utc is None:
        return start
    if start.hour == send_hour_utc:
        return start
    candidate = start.replace(hour=send_hour_utc, minute=0, second=0, microsecond=0)
    return candidate if candidate > start else candidate + dt.timedelta(days=1)


def _channel_states(db: DbSession, notifications: dict, teams: dict) -> Dict[str, Dict[str, Any]]:
    """Kanal 'acik' isaretli olsa bile gonderim yapamayabilir: nedenleri kullaniciya acikca gosterilir."""
    orch = db.get(SystemHeartbeat, "orchestrator")
    smtp_known = orch is not None and "smtp_configured" in (orch.detail or {})
    smtp_ok = bool((orch.detail or {}).get("smtp_configured")) if smtp_known else None
    if smtp_stored_complete(get_setting(db, SMTP_KEY)):
        smtp_ok = True
    domains = parse_domains(_settings.smtp_allowed_recipient_domains)
    recipients = [r for r in notifications.get("recipients") or [] if r]
    allowed = extra_recipients(db, split_recipients(recipients, domains)[0]) if domains else []
    accounts = account_emails(db)
    viewer_extras = [r for r in recipients if getattr(accounts.get(r.strip().lower()), "role", None) == "viewer"]
    # Yoneticiler ve goruntuleyiciler hesaplarindaki adrese kendi tercihleriyle alir (2026-12-28).
    account_count = len(owner_recipients(db, domains)) if domains else 0
    email_problems: List[str] = []
    if smtp_ok is False:
        email_problems.append(N_("E-posta sunucusu (SMTP) tanımlı değil: aşağıdaki Kanal ayarlarından girin."))
    if not domains:
        email_problems.append(N_("Sunucuda izinli alıcı alan adı (SMTP_ALLOWED_RECIPIENT_DOMAINS) tanımlı değil."))
    if not allowed and not account_count:
        email_problems.append(N_("Geçerli alıcı yok."))
    teams_problems: List[str] = []
    if not teams.get("webhook_url_encrypted"):
        teams_problems.append(N_("Webhook URL'si kayıtlı değil."))
    if not _settings.teams_encryption_key_path:
        teams_problems.append(N_("Sunucuda TEAMS_ENCRYPTION_KEY_PATH yapılandırılmamış."))
    return {
        "email": {"on": bool(notifications.get("email_enabled")), "problems": email_problems,
                  "recipients": allowed, "recipient_count": len(allowed) + account_count, "domains": domains,
                  "smtp_ok": smtp_ok, "viewer_extras": viewer_extras},
        "teams": {"on": bool(teams.get("enabled")), "problems": teams_problems,
                  "webhook_configured": bool(teams.get("webhook_url_encrypted"))},
    }


def _smtp_view(db: DbSession) -> Dict[str, Any]:
    """Forma gosterilecek e-posta sunucusu ayari (parola ASLA donmez: yalniz kayitli olup olmadigi)."""
    stored = {**DEFAULT_SMTP, **(get_setting(db, SMTP_KEY) or {})}
    return {"host": stored["host"], "port": stored["port"], "security": stored["security"],
            "username": stored["username"], "from_address": stored["from_address"],
            "password_configured": bool(stored["password_encrypted"]), "stored": smtp_stored_complete(stored),
            "env": bool(_settings.smtp_host and _settings.smtp_from_address)}


def _notifications_context(db: DbSession, user: Optional[User] = None) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    is_admin = user is None or user.role == "admin"
    access = FULL_ACCESS if is_admin else scope_for_user(db, user)
    visible_names = set() if is_admin else set(image_names_in_scope(db, access))
    notifications = {**DEFAULT_NOTIFICATIONS, **(get_setting(db, NOTIFICATIONS_KEY) or {})}
    email_events = {**DEFAULT_NOTIFICATIONS["events"], **(notifications.get("events") or {})}
    teams = {**DEFAULT_TEAMS, **(get_setting(db, TEAMS_KEY) or {})}
    teams_events = teams.get("events") or {}
    digest_schedule = {**DEFAULT_DIGEST_SCHEDULE, **(get_setting(db, DIGEST_SCHEDULE_KEY) or {})}
    digest_hours, digest_source = effective_digest_interval_hours(db, _settings)
    send_hour_utc = digest_schedule.get("send_hour_utc")
    beat = db.get(SystemHeartbeat, "daily_digest")
    last_digest = beat.last_success_at if beat else None
    channels = _channel_states(db, notifications, teams)
    rules = notification_rules(db)
    events = [
        {"key": key, "field": field, "label": label, "when": _event_when(key, when, rules),
         "email": bool(email_events.get(key, True)), "teams": bool(teams_events.get(key, False))}
        for key, field, label, when in EVENTS
    ]
    return {
        "rules": rules,
        "scope_labels": SCOPE_LABELS,
        "email_format_labels": EMAIL_FORMAT_LABELS,
        "patch_scoped_events": PATCH_SCOPED_EVENTS,
        "digest_interval_choices": with_current(DIGEST_INTERVAL_CHOICES, digest_schedule.get("interval_hours")),
        "notifications": notifications,
        "teams": {**teams, "events": teams_events, "webhook_configured": bool(teams.get("webhook_url_encrypted"))},
        "teams_crypto_ready": _settings.teams_encryption_key_path is not None,
        "smtp": _smtp_view(db),
        "smtp_security_labels": SMTP_SECURITY_LABELS,
        "channels": channels,
        "events": events,
        "mail_domains": channels["email"]["domains"],
        "digest_hours": digest_hours,
        "digest_hours_is_panel": digest_source == "panel",
        "digest_hours_default": _settings.daily_jobs_interval_hours,
        "digest_send_hour_local": None if send_hour_utc is None else utc_hour_to_local(int(send_hour_utc)),
        "digest_last": last_digest,
        "digest_next": next_digest_at(last_digest, digest_hours, None if send_hour_utc is None else int(send_hour_utc), now),
        "digest_schedule": digest_schedule,
        "digest_preview": _digest_preview(db, digest_hours, access),
        "recipient_rows": _recipient_rows(db, notifications) if is_admin else [],
        "my_status": delivery_status(db, [user])[user.id] if user is not None else None,
        "my_counts": None if is_admin else {
            "repo": len(access.repo_ids), "host": len(access.host_ids), "image": len(visible_names),
            "direct": len(visible_names & access.image_names), "related": len(visible_names - access.image_names)},
        "panel_url": _panel_url(db),
        "panel_url_stored": (get_setting(db, PANEL_URL_KEY) or {}).get("url"),
        "panel_url_env": _settings.panel_base_url or None,
        "now": now,
    }


def _page(request: Request, db: DbSession, user: User, *, status_code: int = 200, **extra: Any):
    # Yoneticinin bu sayfayi actigi adres: panel adresi bos ise oneri olarak gosterilir.
    suggested = str(request.base_url).rstrip("/")
    return render_page(request, "notifications.html",
                       {**_notifications_context(db, user), "panel_url_suggested": suggested, **extra}, user=user,
                       status_code=status_code)


@router.get("/notifications")
def notifications_page(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    return _page(request, db, user)


@router.post("/notifications/me")
def update_my_notifications(
    request: Request,
    notify_email: bool = Form(False),
    events_submitted: bool = Form(False),
    shown_event: List[str] = Form([]),
    event_critical_sca_finding: bool = Form(False),
    event_new_secret_finding: bool = Form(False),
    event_critical_infra_finding: bool = Form(False),
    event_host_key_mismatch: bool = Form(False),
    event_daily_digest: bool = Form(False),
    digest_format: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    """Kullanicinin KENDI tercihi (2026-12-25): sahibi oldugu kaynaklarin hangi bildirimlerini e-postayla alacagi
    (olay basina) ve gunluk ozet bicimi. Yalniz formda gosterilen olaylar degisir; gosterilmeyenin secimi korunur.
    `events_submitted` yoksa (eski istemci) tek `notify_email` kutusu hepsini acar/kapatir."""
    if digest_format and digest_format not in EMAIL_FORMATS:
        return _page(request, db, user, status_code=400, error=_("Geçersiz özet biçimi."))
    if events_submitted:
        submitted = {"critical_sca_finding": event_critical_sca_finding, "new_secret_finding": event_new_secret_finding,
                     "critical_infra_finding": event_critical_infra_finding, "host_key_mismatch": event_host_key_mismatch,
                     "daily_digest": event_daily_digest}
        shown = [key for key in shown_event if key in submitted]
        events = {**(user.notify_events or {}), **{key: submitted[key] for key in shown}}
        user.notify_events = events
        user.notify_email = any(events.get(key, True) for key in NOTIFICATION_EVENTS)
        user.digest_format = digest_format or None
    else:
        user.notify_email = notify_email
    record_audit(db, user, "user_notify_email_updated", "user", str(user.id),
                 {"notify_email": user.notify_email, "events": user.notify_events, "digest_format": user.digest_format})
    return _page(request, db, user, flash_ok=_("Kişisel bildirim tercihiniz kaydedildi."))


@router.post("/settings/notifications")
def update_notifications(
    request: Request,
    email_enabled: bool = Form(False),
    recipients: str = Form(""),
    events_submitted: bool = Form(False),
    event_critical_sca: bool = Form(False),
    event_new_secret: bool = Form(False),
    event_daily_digest: bool = Form(False),
    event_critical_infra: bool = Form(False),
    event_host_key: bool = Form(False),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """`events_submitted` yoksa (eski istemci/otomasyon) kayitli olay secimi KORUNUR."""
    recipient_list = [r.strip() for r in recipients.replace("\n", ",").split(",") if r.strip()]
    domains = parse_domains(_settings.smtp_allowed_recipient_domains)
    if domains:
        rejected = split_recipients(recipient_list, domains)[1]
        if rejected:
            return _page(request, db, user, status_code=400,
                         error=_("İzinli alan adı dışında ya da geçersiz alıcı: {rejected}. İzinli: {allowed}").format(
                             rejected=", ".join(rejected[:5]), allowed=", ".join(domains)))
    # Ek alicilar yalniz hesabi olmayan adreslerdir (2026-12-28): goruntuleyici adresi reddedilir (yalniz kendi
    # kaynaklarini alabilir), yonetici adresi listeden cikarilir (hesabindan zaten alir).
    accounts = account_emails(db)
    viewer_hits = [r for r in recipient_list if getattr(accounts.get(r.lower()), "role", None) == "viewer"]
    if viewer_hits:
        return _page(request, db, user, status_code=400,
                     error=_("Görüntüleyici hesabına ait adres ek alıcıya yazılamaz: {addresses}. Görüntüleyici yalnız "
                             "kendi kaynaklarının bildirimini alır.").format(addresses=", ".join(viewer_hits[:5])))
    admin_hits = [r for r in recipient_list if r.lower() in accounts]
    recipient_list = [r for r in recipient_list if r not in admin_hits]
    existing = {**DEFAULT_NOTIFICATIONS, **(get_setting(db, NOTIFICATIONS_KEY) or {})}
    if events_submitted:
        flags = {"event_critical_sca": event_critical_sca, "event_new_secret": event_new_secret,
                 "event_daily_digest": event_daily_digest, "event_critical_infra": event_critical_infra,
                 "event_host_key": event_host_key}
        events = {key: flags[field] for key, field, _label, _when in EVENTS}
    else:
        events = {**DEFAULT_NOTIFICATIONS["events"], **(existing.get("events") or {})}
    value = {"email_enabled": email_enabled, "recipients": recipient_list, "events": events}
    set_setting(db, NOTIFICATIONS_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_notifications_updated", "settings", NOTIFICATIONS_KEY,
                 {"email_enabled": email_enabled, "recipient_count": len(recipient_list), "events": events})
    flash = _("E-posta bildirim ayarları kaydedildi.")
    if admin_hits:
        flash += " " + _("Yönetici adresleri ek alıcılardan çıkarıldı, hesaplarından zaten alıyorlar: {addresses}.").format(
            addresses=", ".join(admin_hits[:5]))
    return _page(request, db, user, flash_ok=flash)


def _encrypt_smtp_password(password: str) -> str:
    key = _teams_fernet_key()
    if key is None:
        raise RuntimeError("teams_encryption_key_path yapilandirilmamis")
    return encrypt_bytes(password.encode("utf-8"), key).decode("ascii")


@router.post("/settings/smtp")
def update_smtp(
    request: Request,
    smtp_host: str = Form(""),
    smtp_port: str = Form("587"),
    smtp_security: str = Form("starttls"),
    smtp_username: str = Form(""),
    smtp_password: str = Form(""),
    smtp_from_address: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """E-posta sunucusu. Sunucu ve gonderen adresi BOSSA panel ayari silinir (sunucu config'indeki SMTP_* gecerli
    olur). Parola bos birakilirsa kayitli parola korunur; kullanici adi bos birakilirsa parola da silinir."""
    existing = {**DEFAULT_SMTP, **(get_setting(db, SMTP_KEY) or {})}
    host, from_address = smtp_host.strip(), smtp_from_address.strip()
    username, password = smtp_username.strip(), smtp_password
    if not host and not from_address:
        set_setting(db, SMTP_KEY, dict(DEFAULT_SMTP), updated_by_user_id=user.id)
        record_audit(db, user, "settings_smtp_cleared", "settings", SMTP_KEY, {})
        return _page(request, db, user, flash_ok=_("E-posta sunucusu ayarı kaldırıldı (sunucu yapılandırması geçerli)."))

    def fail(message: str):
        return _page(request, db, user, status_code=400, error=message)

    if not host or not _HOST_RE.fullmatch(host):
        return fail(_("Sunucu adresi geçersiz (ör. smtp.sirket.local)."))
    try:
        port = int(smtp_port.strip())
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        return fail(_("Port 1-65535 arasında olmalı."))
    if smtp_security not in SMTP_SECURITY:
        return fail(_("Geçersiz bağlantı güvenliği seçimi."))
    if not _FROM_RE.fullmatch(from_address):
        return fail(_("Gönderen adresi geçersiz (ör. stackguard@sirket.com.tr)."))
    if any(ch in username for ch in "\r\n") or len(username) > 256 or len(password) > 1024:
        return fail(_("Kullanıcı adı ya da parola geçersiz."))
    password_encrypted = existing.get("password_encrypted") if username else None
    if username and smtp_security == "none":
        return fail(_("Kimlik doğrulama şifresiz bağlantıda kullanılamaz: STARTTLS ya da SSL seçin."))
    if username and password:
        if _settings.teams_encryption_key_path is None:
            return fail(_("Sunucuda TEAMS_ENCRYPTION_KEY_PATH yapılandırılmamış -- parola kaydedilemez."))
        password_encrypted = _encrypt_smtp_password(password)
    if username and not password_encrypted:
        return fail(_("Kullanıcı adı girildi: parola da gerekli."))
    value = {"host": host, "port": port, "security": smtp_security, "username": username,
             "password_encrypted": password_encrypted, "from_address": from_address}
    set_setting(db, SMTP_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_smtp_updated", "settings", SMTP_KEY,
                 {"host": host, "port": port, "security": smtp_security, "username_set": bool(username),
                  "password_set": bool(password_encrypted), "from_address": from_address})
    return _page(request, db, user, flash_ok=_("E-posta sunucusu ayarları kaydedildi."))


@router.post("/settings/teams")
def update_teams(
    request: Request,
    enabled: bool = Form(False),
    webhook_url: str = Form(""),
    events_submitted: Optional[bool] = Form(None),
    event_critical_sca: bool = Form(False),
    event_new_secret: bool = Form(False),
    event_daily_digest: bool = Form(False),
    event_critical_infra: bool = Form(False),
    event_host_key: bool = Form(False),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    existing = {**DEFAULT_TEAMS, **(get_setting(db, TEAMS_KEY) or {})}
    webhook_url = webhook_url.strip()
    webhook_url_encrypted = existing.get("webhook_url_encrypted")
    if webhook_url:
        error = _validate_webhook_url(webhook_url)
        if error is None and _settings.teams_encryption_key_path is None:
            error = N_("Sunucuda TEAMS_ENCRYPTION_KEY_PATH yapılandırılmamış -- RUNBOOK.md'ye bakın.")
        if error:
            return _page(request, db, user, status_code=400, error=error)
        webhook_url_encrypted = _encrypt_webhook_url(webhook_url)
    flags = {"event_critical_sca": event_critical_sca, "event_new_secret": event_new_secret,
             "event_daily_digest": event_daily_digest, "event_critical_infra": event_critical_infra,
             "event_host_key": event_host_key}
    if events_submitted is False:
        # Panelin "Kanal ayarlari" formu olay secimini gondermez (olaylar "Ne gonderilsin" tablosunda): kayitli
        # secim KORUNUR. Alan hic yoksa (eski istemci) eski davranis: formdaki olay kutulari esas alinir.
        events = dict(existing.get("events") or {})
    else:
        events = {key: flags[field] for key, field, _label, _when in EVENTS}
    value = {"enabled": enabled, "webhook_url_encrypted": webhook_url_encrypted, "events": events}
    set_setting(db, TEAMS_KEY, value, updated_by_user_id=user.id)
    record_audit(
        db, user, "settings_teams_updated", "settings", TEAMS_KEY,
        {"enabled": enabled, "webhook_configured": bool(webhook_url_encrypted), "events": events},
    )
    return _page(request, db, user, flash_ok=_("Teams ayarları kaydedildi."))


@router.post("/settings/teams/test")
def test_teams(
    request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    teams = {**DEFAULT_TEAMS, **(get_setting(db, TEAMS_KEY) or {})}
    webhook_url = _decrypt_webhook_url(teams.get("webhook_url_encrypted"))
    if not webhook_url:
        return _page(request, db, user, status_code=400, error=_("Önce geçerli bir webhook URL'si kaydedin."))
    try:
        send_teams_message(
            webhook_url, _("Bağlantı testi"),
            _("Bu mesajı görüyorsanız Teams entegrasyonu doğru çalışıyor."),
        )
    except httpx.HTTPError:
        LOG.exception("Teams test mesaji gonderilemedi")
        return _page(request, db, user, status_code=502,
                     error=_("Teams'e test mesajı gönderilemedi (sunucu loglarına bakın)."))
    record_audit(db, user, "settings_teams_test_sent", "settings", TEAMS_KEY, {})
    return _page(request, db, user, flash_ok=_("Test mesajı Teams'e gönderildi."))


@router.post("/settings/digest-schedule")
def update_digest_schedule(
    request: Request, interval_hours: str = Form(""), send_hour: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Gonderim saati gosterim diliminde (Turkiye saati) girilir, `send_hour_utc` olarak saklanir."""
    raw_hours = interval_hours.strip().replace(",", ".")
    hours: Optional[float] = None
    if raw_hours:
        try:
            hours = float(raw_hours)
        except ValueError:
            hours = None
        if hours is None or not 1 <= hours <= 168:
            return _page(request, db, user, status_code=400,
                         error=_("Özet periyodu 1-168 saat arasında olmalı (boş = varsayılanı kullan)."))
        hours = int(hours) if hours.is_integer() else hours
    send_hour = send_hour.strip()
    hour_utc: Optional[int] = None
    if send_hour:
        try:
            local_hour = int(send_hour.split(":")[0])
        except ValueError:
            local_hour = -1
        if not 0 <= local_hour <= 23:
            return _page(request, db, user, status_code=400,
                         error=_("Gönderim saati 0-23 arasında olmalı (boş = eşik dolar dolmaz gönder)."))
        hour_utc = local_hour_to_utc(local_hour)
    value = {"interval_hours": hours, "send_hour_utc": hour_utc}
    set_setting(db, DIGEST_SCHEDULE_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_digest_schedule_updated", "settings", DIGEST_SCHEDULE_KEY, value)
    return _page(request, db, user, flash_ok=_("Günlük özet zamanlaması kaydedildi."))


@router.post("/settings/notification-rules")
def update_notification_rules(
    request: Request,
    scope: str = Form("all"),
    email_format: str = Form("both"),
    critical_min_cvss: str = Form("9"),
    digest_min_cvss: str = Form("7"),
    kev_always: bool = Form(False),
    kev_rule_present: bool = Form(False),
    email_critical_sca_finding: bool = Form(False),
    teams_critical_sca_finding: bool = Form(False),
    email_new_secret_finding: bool = Form(False),
    teams_new_secret_finding: bool = Form(False),
    email_critical_infra_finding: bool = Form(False),
    teams_critical_infra_finding: bool = Form(False),
    email_host_key_mismatch: bool = Form(False),
    teams_host_key_mismatch: bool = Form(False),
    email_daily_digest: bool = Form(False),
    teams_daily_digest: bool = Form(False),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """"Ne gonderilsin" tablosu: olay x kanal secimi + kapsam (hepsi / yalniz yamali) + e-posta bicimi + CVSS
    esikleri (anlik bildirim ve gunluk ozet; 0.1-10, ör. 7.5) + KEV kurali, TEK form.
    Olay alanlari `email_<olay>` / `teams_<olay>` adlariyla gelir (isaretli olmayan gelmez = kapali)."""
    if scope not in NOTIFICATION_SCOPES or email_format not in EMAIL_FORMATS:
        return _page(request, db, user, status_code=400, error=_("Geçersiz bildirim kuralı."))
    critical_cvss = parse_cvss_threshold(critical_min_cvss)
    digest_cvss = parse_cvss_threshold(digest_min_cvss)
    if critical_cvss is None or digest_cvss is None:
        return _page(request, db, user, status_code=400,
                     error=_("CVSS eşiği 0.1 ile 10 arasında bir sayı olmalı (ör. 7.5)."))
    flags = locals()
    email_events = {key: bool(flags[f"email_{key}"]) for key in NOTIFICATION_EVENTS}
    teams_events = {key: bool(flags[f"teams_{key}"]) for key in NOTIFICATION_EVENTS}
    notifications = {**DEFAULT_NOTIFICATIONS, **(get_setting(db, NOTIFICATIONS_KEY) or {})}
    notifications["events"] = email_events
    set_setting(db, NOTIFICATIONS_KEY, notifications, updated_by_user_id=user.id)
    teams = {**DEFAULT_TEAMS, **(get_setting(db, TEAMS_KEY) or {})}
    teams["events"] = teams_events
    set_setting(db, TEAMS_KEY, teams, updated_by_user_id=user.id)
    # Onay kutusu isaretsizken hic gonderilmez: formda isaret alani (`kev_rule_present`) yoksa (eski istemci)
    # mevcut KEV kurali korunur.
    keep_kev = notification_rules(db)["kev_always"]
    rules = {"scope": scope, "email_format": email_format, "critical_min_cvss": critical_cvss,
             "digest_min_cvss": digest_cvss, "kev_always": bool(kev_always) if kev_rule_present else keep_kev}
    set_setting(db, NOTIFICATION_RULES_KEY, rules, updated_by_user_id=user.id)
    record_audit(db, user, "settings_notification_rules_updated", "settings", NOTIFICATION_RULES_KEY,
                 {**rules, "email_events": email_events, "teams_events": teams_events})
    return _page(request, db, user, flash_ok=_("Bildirim kuralları kaydedildi."))


@router.post("/settings/panel-url")
def update_panel_url(
    request: Request,
    panel_url: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Bildirimlerdeki (gunluk ozet, kritik bulgu, secret) panel linki. Bos = sunucu ayari (PANEL_BASE_URL)."""
    url = panel_url.strip().rstrip("/")
    if url:
        problem = _validate_panel_url(url)
        if problem:
            return _page(request, db, user, status_code=400, error=_(problem))
    set_setting(db, PANEL_URL_KEY, {"url": url or None}, updated_by_user_id=user.id)
    record_audit(db, user, "settings_panel_url_updated", "settings", PANEL_URL_KEY, {"url": url or None})
    return _page(request, db, user, flash_ok=_("Panel adresi kaydedildi.") if url else
                 _("Panel adresi temizlendi; sunucu ayarı kullanılacak."))


@router.get("/notifications/digest-list.xlsx")
def digest_list_download(db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    """E-postaya eklenen ayrinti listesinin SIMDIKI verilerle hali (orchestrator ile ayni kod). Tum kaynaklari
    kapsadigi icin yalniz yonetici; indirme denetim kaydina yazilir."""
    digest_hours, _source = effective_digest_interval_hours(db, _settings)
    counts = _preview_counts(db, digest_hours)
    tz_name = _settings.display_timezone
    data = digest_list_xlsx(db, counts, tz_name=tz_name, panel_url=_panel_url(db))
    filename = digest_list_filename(counts["now"], tz_name)
    record_audit(db, user, "digest_list_exported", "settings", "daily_digest", {"filename": filename})
    return Response(data, media_type=XLSX_MEDIA_TYPE,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _html_preview_filename(now: dt.datetime, tz_name: str, who: Optional[str]) -> str:
    try:
        from zoneinfo import ZoneInfo
        date = now.astimezone(ZoneInfo(tz_name)).date().isoformat()
    except Exception:
        date = now.date().isoformat()
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", (who or "yonetici")).strip("-").lower() or "yonetici"
    return f"gunluk-ozet-{slug}-{date}.html"


@router.get("/notifications/digest-preview.html")
def digest_preview_download(user_id: str = "", db: DbSession = Depends(get_db),
                            user: User = Depends(require_admin)):
    """Gunluk ozet e-postasinin SIMDI gonderilseydi uretecegi HTML'i indirir (orchestrator ile ayni kod:
    core/daily_digest.py + core/digest.py, ayni kurallar, kapsam, panel adresi ve ek-dosya notu).

    `user_id` verilirse ozet o kullanicinin KAPSAMIYLA (ona gidecek hali) uretilir; bos birakilirsa yonetici
    ozeti (tum kaynaklar) uretilir. Tum kaynaklari gorebildigi icin yalniz yonetici; indirme denetime yazilir."""
    now = dt.datetime.now(dt.timezone.utc)
    target: Optional[User] = None
    uid = (user_id or "").strip()
    if uid:
        try:
            target = db.get(User, int(uid))
        except (TypeError, ValueError):
            target = None
    scope = scope_for_user(db, target) if target is not None else FULL_ACCESS
    options = make_digest_options(db, _settings, now)
    counts = options.counts(db, access=scope)
    digest = options.render(counts)
    who = (target.full_name or target.username) if target is not None else None
    filename = _html_preview_filename(now, _settings.display_timezone, who)
    record_audit(db, user, "digest_preview_exported", "settings", "daily_digest",
                 {"filename": filename, "for_user_id": target.id if target is not None else None})
    return Response(digest["html"], media_type="text/html; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})
