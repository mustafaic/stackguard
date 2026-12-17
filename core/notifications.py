"""A6 Iletisim modeli (master_prompt.md 6): bildirim karar kurallari +
idempotent kayit + ic SMTP gonderimi. "Varsayilan sessizlik" ve "Baseline
bulgulari hicbir zaman bildirim uretmez" kurallari BURADA (karar
fonksiyonlarinda) uygulanir; caglıran taraf (orchestrator) sadece bu
fonksiyonlarin sonucuna gore hareket eder.

GUVENLIK: SMTP sifresi core/config.py'den (env/Docker secret) ya da panelden girildiyse DB'den SIFRELI
(Fernet) okunur, duz metin ASLA saklanmaz; register_secret ile loglama maskeleme listesine
eklenir (core/auth.py ile ayni desen)."""

from __future__ import annotations

import datetime as dt
import logging
import re
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

import httpx
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.backup_crypto import InvalidToken, decrypt_bytes, load_fernet_key
from core.branding import APP_NAME
from core.logging_setup import register_secret
from core.models import NotificationLog

LOG = logging.getLogger(__name__)

CHANNEL_EMAIL = "email"
CHANNEL_TEAMS = "teams"
# Teams'in tek bir hedefi var (kanal webhook'u, kullanici listesi degil) --
# NotificationLog'un (dedup_key, channel, recipient) UNIQUE kisitini
# degistirmeden idempotent dedup icin sabit bir "recipient" degeri kullanilir.
TEAMS_RECIPIENT = "teams-webhook"

EVENT_CRITICAL_SCA_FINDING = "critical_sca_finding"
EVENT_NEW_SECRET_FINDING = "new_secret_finding"
EVENT_SCAN_FAILED = "scan_failed"
EVENT_DAILY_DIGEST = "daily_digest"
PATCH_AVAILABLE = "PATCH_AVAILABLE"
# (dosya adi, icerik: str = Markdown | bytes = zip) -- yalniz e-posta; Teams webhook ek tasiyamaz.
Attachment = Tuple[str, Union[str, bytes]]
_ATTACHMENT_TYPES = {
    ".xlsx": ("application", "vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ".zip": ("application", "zip"),
    ".md": ("text", "markdown"),
    ".txt": ("text", "plain"),
}


@dataclass
class SmtpSettings:
    host: str
    port: int
    use_tls: bool
    from_address: str
    username: Optional[str] = None
    password: Optional[str] = None
    implicit_tls: bool = False
    ca_file: Optional[str] = None
    # Panel "Bildirimler" sayfasindan e-posta kanali icin olay secimi (Teams'teki `events` ile ayni anahtarlar).
    # None = tum olaylar acik (2026-12-06 oncesi davranis); eksik anahtar da ACIK sayilir.
    events: Optional[Dict[str, bool]] = None
    # Bildirim kurallari (core/settings_store.py notification_rules): "all" | "patchable", "text" | "both" | "md".
    scope: str = "all"
    email_format: str = "text"

    def wants(self, event_type: str) -> bool:
        return self.events is None or bool(self.events.get(event_type, True))

    def wants_fix(self, fix_status: Optional[str], kev: bool = False) -> bool:
        return wants_fix(self.scope, fix_status, kev)


_ADDRESS_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*)$")


def parse_domains(value: str) -> List[str]:
    return [d.strip().lower() for d in (value or "").split(",") if d.strip()]


def split_recipients(recipients: Iterable[str], domains: Iterable[str]) -> Tuple[List[str], List[str]]:
    """(izinli, reddedilen). Yalniz yalin adres; alan adi TAM eslesir (alt alan adi ayrica yazilir)."""
    allowed_domains = set(domains)
    allowed: List[str] = []
    rejected: List[str] = []
    for address in recipients:
        match = _ADDRESS_RE.fullmatch(address)
        (allowed if match and match.group(1).lower() in allowed_domains else rejected).append(address)
    return allowed, rejected


def smtp_from_config(config: Any) -> Optional[SmtpSettings]:
    """Sunucu config'inden SMTP ayari. Eksik/okunamayan ayarda None (e-posta kapali) ve acik log."""
    if not config.smtp_host or not config.smtp_from_address:
        return None
    password = config.smtp_password
    if config.smtp_password_file:
        try:
            password = Path(config.smtp_password_file).read_text(encoding="utf-8").rstrip("\r\n")
        except (OSError, UnicodeDecodeError):
            LOG.error("SMTP_PASSWORD_FILE okunamadi: %s (e-posta devre disi)", config.smtp_password_file)
            return None
    if config.smtp_username and not password:
        LOG.error("SMTP_USERNAME var ama parola yok (e-posta devre disi)")
        return None
    return SmtpSettings(
        host=config.smtp_host, port=config.smtp_port, use_tls=config.smtp_use_tls,
        from_address=config.smtp_from_address, username=config.smtp_username or None, password=password or None,
        implicit_tls=config.smtp_implicit_tls, ca_file=config.smtp_ca_file or None,
    )


def smtp_stored_complete(stored: Optional[Dict[str, Any]]) -> bool:
    return bool(stored and stored.get("host") and stored.get("from_address"))


def smtp_configured(config: Any, stored: Optional[Dict[str, Any]]) -> bool:
    """Panelden girilen ya da env'deki SMTP ayari tam mi (parola okunabilirligine bakmaz)."""
    return smtp_stored_complete(stored) or bool(config.smtp_host and config.smtp_from_address)


def effective_smtp(config: Any, stored: Optional[Dict[str, Any]]) -> Optional[SmtpSettings]:
    """Panelden girilen e-posta sunucusu (DB, parola SIFRELI) doluysa o; degilse env (`smtp_from_config`).
    Sifreleme anahtari Teams webhook ile ayni dosya (TEAMS_ENCRYPTION_KEY_PATH). Okunamayan parola = e-posta
    kapali (sessizce env'e dusulmez: yanlis sunucuya kimlik gitmesin)."""
    if not smtp_stored_complete(stored):
        return smtp_from_config(config)
    password: Optional[str] = None
    if stored.get("password_encrypted"):
        if not config.teams_encryption_key_path:
            LOG.error("Panelden girilen SMTP parolasi var ama TEAMS_ENCRYPTION_KEY_PATH yok (e-posta devre disi)")
            return None
        try:
            key = load_fernet_key(config.teams_encryption_key_path)
            password = decrypt_bytes(stored["password_encrypted"].encode("ascii"), key).decode("utf-8")
        except (OSError, InvalidToken, ValueError):
            LOG.error("Panelden girilen SMTP parolasi cozulemedi (e-posta devre disi)")
            return None
    username = stored.get("username") or None
    if username and not password:
        LOG.error("SMTP kullanici adi var ama parola yok (e-posta devre disi)")
        return None
    security = stored.get("security") or "starttls"
    return SmtpSettings(
        host=stored["host"], port=int(stored.get("port") or 587), use_tls=security == "starttls",
        from_address=stored["from_address"], username=username, password=password if username else None,
        implicit_tls=security == "ssl", ca_file=config.smtp_ca_file or None,
    )


@dataclass
class TeamsSettings:
    """docs/THREAT_MODEL.md madde 9: webhook URL'si DB'de sifreli saklanir
    (core/backup_crypto.py ile ayni Fernet mekanizmasi, ayri bir anahtarla),
    sadece caginan tarafta (app/orchestrator) cozulup bellekte bu dataclass'a
    konur -- diske/loga asla duz metin yazilmaz (register_secret ile
    maskeleme listesine eklenir, core/auth.py ile ayni desen)."""

    webhook_url: str
    events: Dict[str, bool]
    scope: str = "all"

    def wants_fix(self, fix_status: Optional[str], kev: bool = False) -> bool:
        return wants_fix(self.scope, fix_status, kev)


def wants_fix(scope: str, fix_status: Optional[str], kev: bool = False) -> bool:
    """"Yalniz yamasi yayimlanmislar" kapsaminda yamasiz bulgu bildirilmez (yama cikinca FIX_AVAILABLE ile gelir).
    Aktif istismar edilen (KEV) bulgu yamasi olmasa da bildirilir."""
    return scope != "patchable" or kev or fix_status == PATCH_AVAILABLE


def should_notify_new_secret(is_baseline: bool) -> bool:
    """master_prompt.md 6: 'yeni secret ... (baseline degil)' -> ANINDA.
    Baseline (ilk tarama) bulgulari HICBIR ZAMAN bildirim uretmez (kural 5)."""
    return not is_baseline


def should_notify_critical_sca(
    *, kev: bool, cvss_score: Optional[float], is_baseline: bool, critical_cvss_threshold: float = 9.0,
    kev_always: bool = True,
) -> bool:
    """master_prompt.md 6: 'KEV'de olan veya CVSS >= 9 (config) SCA
    bulgusu (baseline degil)' -> ANINDA. Esik ve KEV kurali Bildirim ayarlari sayfasindan
    (core/settings_store.py notification_rules: critical_min_cvss, kev_always)."""
    if is_baseline:
        return False
    if kev and kev_always:
        return True
    return cvss_score is not None and cvss_score >= critical_cvss_threshold


def sender_header(from_address: str) -> Tuple[str, str]:
    """(From basligi, yalin adres). Ayardaki adreste ad yoksa uygulama adi yazilir; "Ad <adres>" ise o ad korunur."""
    name, address = parseaddr(from_address)
    address = address or from_address
    return (from_address if name else f"{APP_NAME} <{address}>"), address


def send_email(
    smtp_settings: SmtpSettings, to_address: str, subject: str, body: str,
    attachments: Optional[Sequence[Attachment]] = None, html: Optional[str] = None,
) -> None:
    """Gercek SMTP gonderimi -- testlerde smtplib.SMTP mock'lanir (gercek
    bir SMTP sunucusu olmadan dogrulama, kullanici karari: bkz. konusma
    gecmisi/ASSUMPTIONS.md)."""
    register_secret(smtp_settings.password)
    credentials = bool(smtp_settings.username and smtp_settings.password)
    encrypted = smtp_settings.use_tls or smtp_settings.implicit_tls
    if credentials and not encrypted:
        raise ValueError("smtp_password_without_tls: parola sifresiz baglantida gonderilmez")
    message = EmailMessage()
    message["Subject"] = subject
    # Zarf gondereni: send_message adresi From basligindan kendisi ayirir (gorunen ad zarfa girmez).
    message["From"], address = sender_header(smtp_settings.from_address)
    message["To"] = to_address
    message["Date"] = formatdate()
    # Alan adi gonderen adresinden: konteyner adi disari yazilmaz.
    message["Message-ID"] = make_msgid(domain=address.rpartition("@")[2] or "localhost")
    message.set_content(body)
    if html:
        # multipart/alternative: istemci HTML'i gosterir, gosteremeyen duz metni (ayni icerik) gosterir.
        message.add_alternative(html, subtype="html")
    for filename, content in attachments or ():
        # Dosya adi kodda uretilir (kullanici girdisi degil); tur uzantidan. str -> UTF-8 metin.
        maintype, subtype = _ATTACHMENT_TYPES.get(Path(filename).suffix.lower(), ("application", "octet-stream"))
        data = content if isinstance(content, bytes) else content.encode("utf-8")
        message.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)

    # smtplib'in varsayilani sertifika DOGRULAMAZ; baglam her zaman acikca verilir.
    context = ssl.create_default_context(cafile=smtp_settings.ca_file) if encrypted else None
    if smtp_settings.implicit_tls:
        connection = smtplib.SMTP_SSL(smtp_settings.host, smtp_settings.port, timeout=15, context=context)
    else:
        connection = smtplib.SMTP(smtp_settings.host, smtp_settings.port, timeout=15)
    with connection as client:
        if smtp_settings.use_tls and not smtp_settings.implicit_tls:
            client.starttls(context=context)
        if credentials:
            client.login(smtp_settings.username, smtp_settings.password)
        client.send_message(message)


def send_teams_message(webhook_url: str, title: str, text: str) -> None:
    """Office 365 Connector "MessageCard" semasi -- Teams Incoming Webhook /
    Power Automate workflow baglantilarinin kabul ettigi standart format.
    Testlerde httpx.Client mock'lanir (gercek bir Teams kanali bu oturumda
    kurulmadi, send_email ile ayni desen).

    GUVENLIK (ampirik olarak bulundu, bkz. tests): register_secret'teki
    metin-eslemeli redaksiyona GUVENILMEZ -- httpx, URL'yi loglarken
    yeniden serilestirir (ör. varsayilan :443 portunu DUSURUR), bu yuzden
    orijinal ham dizeyle TAM eslesmeyebilir ve webhook imzasi (sig=...)
    log'a DUZ METIN sizabilir. Asil kontrol -- core/logging_setup.py'nin
    kendi felsefesiyle ayni ("secret'i hic log cagrisina yazma") -- bu
    cagri SIRASINDA httpx/httpcore'un kendi istek logunu komple
    SUSTURMAKTIR."""
    register_secret(webhook_url)
    if APP_NAME.casefold() not in title.casefold():  # kanalda baska uygulamalar da yazar: kimden geldigi belli olsun
        title = f"{APP_NAME}: {title}"
    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "summary": title,
        "title": title,
        "text": text,
    }
    httpx_logger = logging.getLogger("httpx")
    httpcore_logger = logging.getLogger("httpcore")
    prev_levels = (httpx_logger.level, httpcore_logger.level)
    httpx_logger.setLevel(logging.WARNING)
    httpcore_logger.setLevel(logging.WARNING)
    try:
        with httpx.Client(timeout=15) as client:
            response = client.post(webhook_url, json=payload)
            response.raise_for_status()
    finally:
        httpx_logger.setLevel(prev_levels[0])
        httpcore_logger.setLevel(prev_levels[1])


def build_minimal_teams_text(event_type: str, *, panel_base_url: Optional[str] = None) -> Dict[str, str]:
    """docs/THREAT_MODEL.md madde 9: Teams icerigi SADECE minimal (sayilar +
    panel linki) -- repo/paket/CVE/secret detayi ASLA buraya girmez (email
    gövdesinin aksine, bkz. core/notifications.py send_email cagrilari).
    Bu yuzden `finding`/`secret` nesnesi PARAMETRE OLARAK BILE ALINMAZ --
    cagiran tarafin yanlislikla detay sizdirmasi yapisal olarak engellenir."""
    titles = {
        EVENT_CRITICAL_SCA_FINDING: "Kritik SCA bulgusu",
        EVENT_NEW_SECRET_FINDING: "Yeni secret bulgusu",
    }
    link_targets = {
        EVENT_CRITICAL_SCA_FINDING: "/findings",
        EVENT_NEW_SECRET_FINDING: "/secrets",
    }
    title = titles.get(event_type, f"{APP_NAME} bildirimi")
    text = "Detaylar icin panele bakin."
    if panel_base_url:
        text = f"Detaylar icin panele bakin: {panel_base_url.rstrip('/')}{link_targets.get(event_type, '')}"
    return {"title": title, "text": text}


def record_and_maybe_send_teams(
    session: Session,
    *,
    event_type: str,
    dedup_key: str,
    title: str,
    text: str,
    teams_settings: Optional[TeamsSettings],
) -> int:
    """`record_and_maybe_send`in Teams karsiligi -- ayni idempotent
    (dedup_key, channel, recipient) UNIQUE deseni, tek farki Teams'in tek
    bir "alicisi" (kanal webhook'u) olmasi (bkz. TEAMS_RECIPIENT).
    `teams_settings` None, webhook_url bos VEYA event_type bu Teams
    konfigurasyonunda kapaliysa (events[event_type] is False) NO-OP doner."""
    if teams_settings is None or not teams_settings.webhook_url:
        return 0
    if not teams_settings.events.get(event_type, False):
        return 0

    result = session.execute(
        pg_insert(NotificationLog)
        .values(event_type=event_type, dedup_key=dedup_key, channel=CHANNEL_TEAMS, recipient=TEAMS_RECIPIENT, subject=title)
        .on_conflict_do_nothing(index_elements=["dedup_key", "channel", "recipient"])
        .returning(NotificationLog.id)
    )
    if result.first() is None:
        return 0  # zaten gonderilmis (idempotent atlama)
    try:
        send_teams_message(teams_settings.webhook_url, title, text)
    except Exception:  # noqa: BLE001 - Teams hatasi diger kanallari/islemi durdurmamali
        LOG.exception("Teams bildirimi gonderilemedi: event=%s", event_type)
        return 0
    return 1


def record_and_maybe_send(
    session: Session,
    *,
    event_type: str,
    dedup_key: str,
    channel: str,
    recipients: List[str],
    subject: str,
    body: str,
    smtp_settings: Optional[SmtpSettings],
    attachments: Optional[Sequence[Attachment]] = None,
    html: Optional[str] = None,
) -> int:
    """master_prompt.md 6 'Gurultu kontrolleri': ayni olay/alici/kanal
    uclusu BIR KEZ gonderilir -- bu DB UNIQUE kisitiyla (ON CONFLICT DO
    NOTHING) garanti edilir; sadece GERCEKTEN yeni eklenen satirlar icin
    gonderim yapilir (idempotent -- is kuyrugundaki idempotency_key deseniyle
    ayni, bkz. orchestrator/jobs.py).

    `smtp_settings` None ise (kanal kapali/konfigure edilmemis) kayit
    YAPILMAZ -- cagiran taraf once bunu cagirmamali, ama savunmaci olarak
    burada da 0 doner (hicbir seffaf olmayan yan etki yok)."""
    if smtp_settings is None or not recipients:
        return 0
    if not smtp_settings.wants(event_type):
        return 0  # bu olay e-posta kanalinda kapali (Bildirimler sayfasi)

    sent_count = 0
    for recipient in recipients:
        result = session.execute(
            pg_insert(NotificationLog)
            .values(event_type=event_type, dedup_key=dedup_key, channel=channel, recipient=recipient, subject=subject)
            .on_conflict_do_nothing(index_elements=["dedup_key", "channel", "recipient"])
            .returning(NotificationLog.id)
        )
        if result.first() is None:
            continue  # zaten gonderilmis (idempotent atlama)
        try:
            extra: Dict[str, Any] = {}
            if attachments:
                extra["attachments"] = attachments
            if html:
                extra["html"] = html
            send_email(smtp_settings, recipient, subject, body, **extra)
            sent_count += 1
        except Exception:  # noqa: BLE001 - bir alicinin SMTP hatasi digerlerini durdurmamali
            LOG.exception("Bildirim gonderilemedi: event=%s recipient=%s", event_type, recipient)
    return sent_count
