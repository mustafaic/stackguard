"""FastAPI dependency'leri: DB oturumu, oturum-cerezi tabanli kimlik
dogrulama, RBAC, Jinja2 template ortami (master_prompt.md 5 "Uygulama
guvenligi"). `app` servisi GitHub key'ini gormez, hicbir orchestrator
modulune import BAGIMLILIGI yoktur (sadece core.* ve kendi modelleri)."""

from __future__ import annotations

import contextvars
import hashlib
import datetime as dt
import logging
import re
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import urlencode
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import Depends, HTTPException, Request, Response
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.auth_service import get_session_user
from app.csrf import ensure_csrf_token, set_csrf_cookie
from core.branding import APP_NAME
from core.config import load_settings
from core.finding_actions import REASON_REQUIRED_STATUSES
from core.db import session_scope
from core.lockfile_parser import display_vulnerability_id
from core.models import Repository, ResourceOwner, User
from app import i18n, list_filters
from app.i18n import N_, gettext as _

SESSION_COOKIE_NAME = "session_id"

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
i18n.install(templates.env)
templates.env.filters["cve_id"] = display_vulnerability_id

# Render edilen istegin kendisi: `url_with` (asagida) mevcut query string'i buradan okur.
# Starlette TemplateResponse sablonu kurucusunda (render_page icinde, senkron) cizer, bu
# yuzden contextvar render boyunca gecerlidir -- ithal edilen makrolar da (baglamsiz
# import) ayni degeri gorur.
_current_request: contextvars.ContextVar[Optional[Request]] = contextvars.ContextVar("current_request", default=None)


# Tek seferlik bildirim parametreleri: sayfadaki linklere ve donus adresine tasinmaz, yoksa bildirim tekrar cikar.
_ONE_SHOT_PARAMS = ("bulk_count", "bulk_error", "checked")


def url_with(**changes: Any) -> str:
    """Mevcut sayfanin URL'si, query parametreleri `changes` ile degistirilmis olarak.
    Degeri None/"" olan parametre kaldirilir; `page` acikca verilmedikce sifirlanir
    (filtre/siralama degisince 1. sayfaya donulur). Liste filtreleri, siralama basliklari
    ve sayfalama hep bunu kullanir -- elle "a=1&b=2" string'i kurulmaz."""
    request = _current_request.get()
    if request is None:
        return "?" + urlencode({k: v for k, v in changes.items() if v not in (None, "")})
    params = {k: v for k, v in request.query_params.items() if k not in _ONE_SHOT_PARAMS}
    if "page" not in changes:
        params.pop("page", None)
    for key, value in changes.items():
        if value is None or value == "" or value is False:
            params.pop(key, None)
        else:
            params[key] = "1" if value is True else str(value)
    query = urlencode(params)
    path = getattr(request.state, "page_path", None) or request.url.path
    return path + ("?" + query if query else "")


def filter_local_date(query, column, value: str):
    """Filter by the same calendar day users see in the panel, including DST transitions."""
    if not value:
        return query
    try:
        start = dt.datetime.combine(dt.date.fromisoformat(value), dt.time.min, _display_tz())
        return query.where(column >= start, column < start + dt.timedelta(days=1))
    except (ValueError, OverflowError) as exc:
        raise HTTPException(status_code=400, detail="invalid date") from exc


def section_href(key, number):
    params = _current_request.get().query_params
    return url_with(**{"page": params.get("page"), key: number})


templates.env.globals["section_href"] = section_href


def clamp_page(page: int, page_size: int, total: int) -> int:
    return min(max(1, page), max(1, (total + page_size - 1) // page_size))


def request_target(request: Request) -> str:
    query = request.url.query
    return request.url.path + ("?" + query if query else "")


def download_href(extension: str, everything: bool = False) -> str:
    """Export URL of the current list. `everything` drops every filter, so the whole list is downloaded."""
    request = _current_request.get()
    if everything:
        return f"{request.url.path}/export.{extension}"
    params = dict(request.query_params)
    params.pop("page", None)
    params["filtered"] = "1"
    return f"{request.url.path}/export.{extension}?" + urlencode(params)


def detail_href(path: str) -> str:
    request = _current_request.get()
    query = urlencode([(k, v) for k, v in request.query_params.multi_items() if k not in _ONE_SHOT_PARAMS])
    return path + "?" + urlencode({"return_to": request.url.path + ("?" + query if query else "")})


def return_target(value: str, fallback: str, *, asset: str = "") -> str:
    target = i18n.safe_next(value)
    path = target.partition("?")[0]
    if fallback in {"/findings", "/secrets", "/infra/findings", "/infra/host-findings"}:
        if path in {"/blast-radius", "/analytics/repos", "/analytics/images", "/analytics/servers"} or re.fullmatch(r"/scan-history/[0-9]+", path):
            return target
    # Repo detay sayfasi: buradan acilan bulgu, secret ve tarama kaydi ayni sayfaya doner.
    if fallback in {"/findings", "/secrets", "/scan-history"} and re.fullmatch(r"/repositories/[0-9]+", path):
        return target
    if path == fallback or (asset and re.fullmatch(asset, path)):
        return target
    return fallback


def detail_return(fallback: str, asset: str = "") -> str:
    request = _current_request.get()
    return return_target(getattr(request.state, "return_to", request.query_params.get("return_to", "")), fallback, asset=asset)


def return_label(target: str) -> str:
    path = target.partition("?")[0]
    if path == "/blast-radius":
        return _("Etki alanına dön")
    if path.startswith("/analytics/"):
        return _("Analize dön")
    if path.startswith("/scan-history/"):
        return _("Tarama detayına dön")
    if path.startswith("/repositories/"):
        return _("Repoya dön")
    if path.startswith("/infra/servers/"):
        return _("Sunucuya dön")
    if path.startswith("/infra/images/"):
        return _("İmaja dön")
    return _("Listeye dön")


templates.env.globals["return_label"] = return_label


def status_redirect(path: str, value: str) -> str:
    if i18n.safe_next(value) != "/":
        return path + "?" + urlencode({"return_to": value})
    return path


templates.env.globals.update(url_with=url_with, download_href=download_href, detail_href=detail_href,
                             detail_return=detail_return)


def _static_version() -> str:
    """app/static icerigindan kisa bir ozet: sablonlar CSS/JS'i `?v=<ozet>` ile ister. Yeni surum kurulunca
    adres degisir ve tarayici ESKI dosyayi onbellekten kullanamaz (2026-12-11: sirket bilgisayarinda Chrome
    onceki surumun menus.js/CSS'ini onbellekten kullaniyordu; "..." menusu acilmiyordu)."""
    digest = hashlib.sha256()
    static_dir = Path(__file__).resolve().parent / "static"
    for path in sorted(static_dir.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(static_dir).as_posix().encode("utf-8"))
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


STATIC_VERSION = _static_version()


def asset_url(path: str) -> str:
    return f"/static/{path}?v={STATIC_VERSION}"


templates.env.globals["reason_statuses"] = REASON_REQUIRED_STATUSES
templates.env.globals["asset_url"] = asset_url
templates.env.globals["app_name"] = APP_NAME
templates.env.globals["VIEW_LABELS"] = list_filters.VIEW_LABELS
templates.env.globals["VIEW_HINTS"] = list_filters.VIEW_HINTS
templates.env.filters["sev_bucket"] = list_filters.sev_bucket


def severity_badge(score: object) -> Markup:
    """CVSS skorunu renkli bir rozete cevirir (Kritik/Yuksek/Orta/Dusuk) --
    UI'da duz metin yerine tek bakista siddeti gosterir. Skor yoksa (None)
    notr bir "-" doner."""
    if score is None or score == "":
        return Markup('<span class="muted">-</span>')
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return Markup(f'<span class="muted">{escape(score)}</span>')
    if numeric >= 9.0:
        css_class, label = "sev-critical", N_("Kritik")
    elif numeric >= 7.0:
        css_class, label = "sev-high", N_("Yüksek")
    elif numeric >= 4.0:
        css_class, label = "sev-medium", N_("Orta")
    else:
        css_class, label = "sev-low", N_("Düşük")
    formatted = f"{numeric:g}"
    title = _("CVSS {score}: {label} önem").format(score=formatted, label=_(label))
    return Markup(f'<span class="badge cvss {css_class}" title="{escape(title)}">{formatted}</span>')


templates.env.filters["severity_badge"] = severity_badge

# Durum rozetleri: ham enum (OPEN, RESOLVED ...) yerine okunur etiket (arayuz dilinde).
# Ham kod `title`'da kalir (uzman kullanici / dokumantasyon eslemesi icin).
# Renk ailesi tokens.css "RENK ANLAM SOZLUGU"nu izler: "Acik" bir alarm
# DEGIL, bekleyen istir (info); kirmizi yalniz gercek problem icin.
_LIFECYCLE_LABELS: dict[str, str] = {
    "OPEN": N_("Açık"),
    "IN_PROGRESS": N_("Üzerinde çalışılıyor"),
    "RESOLVED": N_("Çözüldü"),
    "REOPENED": N_("Yeniden açıldı"),
    "FALSE_POSITIVE": N_("Yanlış alarm"),
    "NOT_AFFECTED": N_("Etkilenmiyor"),
    "ACCEPTED_RISK": N_("Risk kabul edildi"),
    "ROTATED": N_("Anahtar yenilendi"),
    "NEEDS_REVIEW": N_("İnceleme gerekli"),
    "VERIFIED": N_("Doğrulandı"),
}


def status_label(status: object) -> str:
    """Bulgu yasam dongusu durumunun okunur etiketi (select option'lari icin)."""
    key = str(status)
    return _(_LIFECYCLE_LABELS[key]) if key in _LIFECYCLE_LABELS else key


def status_badge(status: object) -> Markup:
    """Bulgu durum rozeti: `badge-<KOD>` sinifi (renk) + okunur etiket + title'da ham kod."""
    if not status:
        return Markup('<span class="muted">-</span>')
    key = str(status)
    return Markup(
        f'<span class="badge badge-{escape(key)}" title="{escape(key)}">{escape(status_label(key))}</span>'
    )


templates.env.filters["status_label"] = status_label
templates.env.filters["status_options"] = lambda statuses: [(s, status_label(s)) for s in statuses]
templates.env.filters["status_badge"] = status_badge

# Bulgu olay gecmisi (finding_events.event_type): ham kod yerine okunur etiket.
_EVENT_LABELS: dict[str, str] = {
    "CREATED": N_("Bulundu"),
    "RESOLVED": N_("Çözüldü"),
    "REOPENED": N_("Yeniden açıldı"),
    "KEV_ADDED": N_("KEV listesine eklendi"),
    "FIX_AVAILABLE": N_("Yama yayımlandı"),
    "SUPPRESSED": N_("Bastırıldı"),
    "ROTATED": N_("Anahtar yenilendi"),
    "REMOVED_FROM_CODE": N_("Koddan silindi"),
    "REAPPEARED_IN_CODE": N_("Kodda yeniden görüldü"),
    "HOST_REMOVED": N_("Sunucu silindi"),
}


def event_label(code: object) -> Markup:
    if not code:
        return Markup('<span class="muted">-</span>')
    key = str(code)
    label = _EVENT_LABELS.get(key) or _LIFECYCLE_LABELS.get(key)
    return Markup(f'<span title="{escape(key)}">{escape(_(label) if label else key)}</span>')


templates.env.filters["event_label"] = event_label

# Tarama kosusu / toplama durumlari (scan_runs, host_scans, jobs).
_RUN_STATUS: dict[str, tuple[str, str]] = {
    "success": ("badge-success", N_("Başarılı")),
    "partial": ("badge-warning", N_("Kısmi")),
    "failed": ("badge-danger", N_("Başarısız")),
    "needs_review": ("badge-warning", N_("İnceleme gerekli")),
    "collected": ("badge-success", N_("Toplandı")),
    "collect_failed": ("badge-danger", N_("Toplanamadı")),
    "inventory": ("badge-neutral", N_("Yalnız envanter")),
    "pending": ("badge-neutral", N_("Bekliyor")),
    "running": ("badge-info", N_("Sürüyor")),
    "done": ("badge-success", N_("Tamamlandı")),
    "cancelled": ("badge-neutral", N_("İptal edildi")),
    "ok": ("badge-success", N_("Başarılı")),
}


def run_status_badge(status: object) -> Markup:
    if not status:
        return Markup('<span class="muted">-</span>')
    key = str(status)
    css_class, label = _RUN_STATUS.get(key, ("badge-neutral", ""))
    text = _(label) if label else key
    return Markup(f'<span class="badge {css_class}" title="{escape(key)}">{escape(text)}</span>')


templates.env.filters["run_status_badge"] = run_status_badge

_ICON_ALERT = (
    '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M12 9v4m0 4h.01M10.3 3.9 2.7 17a2 2 0 0 0 1.7 3h15.2a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>'
)


def kev_badge(count: object = None) -> Markup:
    """CISA KEV (aktif olarak somurulen) rozeti -- uygulamadaki tek "alarm"
    rozeti: dolu kritik renk + uyari ikonu (renk tek basina anlam tasimaz)."""
    suffix = f" {escape(count)}" if count not in (None, "") else ""
    title = escape(_("CISA KEV: aktif olarak sömürülüyor"))
    return Markup(f'<span class="badge badge-kev" title="{title}">{_ICON_ALERT}KEV{suffix}</span>')


templates.env.globals["kev_badge"] = kev_badge

# Gelistirici-dostu yama durumu etiketleri (core.models.Finding.fix_status
# CheckConstraint ile birebir ayni altı deger). Amac: ham enum string'i
# yerine "patch var mi / henuz yayinlanmadi mi / bilinmiyor mu" sorusuna
# tek bakista cevap vermek. Kisa etiket hucrede, aciklama title'da.
# Yalniz eyleme donuk durum (yama var) renk tasir; "yama yok" bir uyari
# degil bir bilgidir (her satirda turuncu rozet alarm yorgunlugu yaratiyordu).
_FIX_STATUS_STYLE: dict[str, tuple[str, str]] = {
    "PATCH_AVAILABLE": ("badge-success", N_("Yama var")),
    "NO_FIX_YET": ("badge-neutral", N_("Henüz yama yok")),
    "FIX_UNKNOWN": ("badge-neutral", N_("Bilinmiyor")),
    "WONT_FIX": ("badge-neutral", N_("Düzeltilmeyecek")),
    "CONSTRAINT_BLOCKED": ("badge-warning", N_("Sürüm kısıtı")),
    "WORKAROUND": ("badge-info", N_("Geçici çözüm var")),
}
_FIX_STATUS_TOOLTIP: dict[str, str] = {
    "PATCH_AVAILABLE": N_("Bu bileşen için düzeltilmiş bir sürüm yayınlanmış."),
    "NO_FIX_YET": N_("Yayıncı/topluluk henüz bir düzeltme yayınlamadı -- şu an güncellenecek bir sürüm yok. İzlemeye devam edin, varsa geçici bir önlem uygulayın."),
    "FIX_UNKNOWN": N_("Düzeltme bilgisi güvenilir şekilde belirlenemedi (ekosistem veya sürüm formatı desteklenmiyor olabilir)."),
    "WONT_FIX": N_("Yayıncı bu zafiyeti düzeltmeyeceğini belirtmiş."),
    "CONSTRAINT_BLOCKED": N_("Düzeltilmiş sürüm var ama mevcut sürüm kısıtlamaları (ör. major sürüm atlaması) nedeniyle otomatik önerilemiyor."),
    "WORKAROUND": N_("Resmi bir yama yok ama bilinen bir geçici çözüm (workaround) var."),
}


def fix_status_label(status: object, fix_version: object = None) -> Markup:
    """fix_status enum'unu (core.models.Finding.fix_status) gelistirici icin
    anlamli, tooltip'li bir rozete cevirir. "NO_FIX_YET" ile "FIX_UNKNOWN"
    bilerek farkli renk/metinle gosterilir -- biri "henuz yayinlanmadi",
    digeri "biz bilmiyoruz" demek, ikisi ayni sey degil."""
    if not status:
        return Markup('<span class="muted">-</span>')
    key = str(status)
    css_class, label = _FIX_STATUS_STYLE.get(key, ("badge-neutral", ""))
    label = _(label) if label else key
    tooltip = _(_FIX_STATUS_TOOLTIP[key]) if key in _FIX_STATUS_TOOLTIP else ""
    text = escape(label)
    if key == "PATCH_AVAILABLE" and fix_version:
        text = Markup(f"{escape(label)}: {escape(fix_version)}")
        tooltip = f"{tooltip} " + _("{version} sürümüne güncelleyin.").format(version=fix_version)
    return Markup(f'<span class="badge {css_class}" title="{escape(tooltip)}">{text}</span>')


templates.env.filters["fix_status_label"] = fix_status_label
templates.env.filters["fix_hint"] = lambda status: _(_FIX_STATUS_TOOLTIP[str(status)]) if str(status) in _FIX_STATUS_TOOLTIP else ""

# EPSS (Exploit Prediction Scoring System): bir CVE'nin onumuzdeki 30 gunde
# gercekten istismar edilme olasiligi tahmini. KEV (zaten somuruluyor) ile EPSS
# (somurulme olasiligi) birlikte, CVSS'in (teorik siddet) yanina "gercekten onemli mi"
# sorusuna somut bir sinyal daha ekliyor.
def epss_badge(score: object, short: bool = False) -> Markup:
    """`short`: listelerde yalniz "EPSS %61,7" (etiket title'da)."""
    if score is None or score == "":
        return Markup("")
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return Markup("")
    if numeric >= 0.10:
        css_class, label = "badge-danger", _("Yüksek")
    elif numeric >= 0.01:
        css_class, label = "badge-warning", _("Orta")
    else:
        css_class, label = "badge-neutral", _("Düşük")
    if i18n.current_lang() == "en":
        pct = f"{numeric * 100:.1f}%"
    else:
        pct = "%" + f"{numeric * 100:.1f}".replace(".", ",")
    tooltip = _("EPSS {pct}: önümüzdeki 30 gün içinde gerçekten istismar edilme olasılığı tahmini (first.org). {label} olasılık.").format(
        pct=pct, label=label)
    text = f"EPSS {pct}" if short else f"EPSS {escape(label)} {pct}"
    return Markup(f'<span class="badge {css_class}" title="{escape(tooltip)}">{text}</span>')


templates.env.filters["epss_badge"] = epss_badge


def _display_tz() -> dt.tzinfo:
    """Gosterim saat dilimi; gecersiz/eksik ad UTC'ye duser (sayfa bozulmaz, log'a yazilir)."""
    global _DISPLAY_TZ
    if _DISPLAY_TZ is None:
        try:
            _DISPLAY_TZ = ZoneInfo(_settings.display_timezone)
        except (ZoneInfoNotFoundError, ValueError):
            logging.getLogger(__name__).error("Gecersiz DISPLAY_TIMEZONE: %r -- UTC kullaniliyor", _settings.display_timezone)
            _DISPLAY_TZ = dt.timezone.utc
    return _DISPLAY_TZ


_DISPLAY_TZ: Optional[dt.tzinfo] = None


def tz_label() -> str:
    """Saat girislerinin yanindaki dilim etiketi: 'Türkiye saati' / 'Turkey time', diger dilimlerde IANA adi."""
    name = getattr(_display_tz(), "key", None) or "UTC"
    return _("Türkiye saati") if name == "Europe/Istanbul" else name


templates.env.globals["tz_label"] = tz_label
templates.env.globals["display_zone"] = lambda: getattr(_display_tz(), "key", "UTC")


def local_window(value: object) -> str:
    """Kayitli UTC bakim penceresi -> gosterim dilimi ('22:00-04:00' UTC -> '01:00-07:00')."""
    from app.time_display import utc_window_to_local

    return utc_window_to_local(value if isinstance(value, str) else None)


templates.env.filters["local_window"] = local_window


def timestamp(value: object) -> Markup:
    """Tarih/saat gosterimi: `2026-11-11 18:08:58`.

    Kullanici karari (2026-11-11): mikrosaniye ve saat dilimi eki
    GOSTERILMEZ -- `2026-11-11 18:08:58.390890+00:00` gibi bir deger
    tablolarda gereksiz yer kapliyor ve okumayi zorlastiriyordu. Degerler
    DB'de saat dilimi bilgili (UTC) tutulmaya DEVAM eder; kayip yasanmasin
    diye tam ISO deger `title` attribute'unda korunur (uzerine gelince
    gorunur) -- audit/denetim icin hassasiyet kaybolmaz.
    """
    if value is None or value == "":
        return Markup('<span class="muted">-</span>')
    if isinstance(value, dt.datetime):
        # DB UTC (timestamptz) saklar; arayuz DISPLAY_TIMEZONE'da (varsayilan Europe/Istanbul) gosterir.
        # Saat dilimsiz deger gelirse UTC kabul edilir. Tam deger (ofsetiyle) title'da.
        aware = value if value.tzinfo is not None else value.replace(tzinfo=dt.timezone.utc)
        local = aware.astimezone(_display_tz())
        short, full = local.strftime("%Y-%m-%d %H:%M:%S"), local.isoformat()
    elif isinstance(value, dt.date):
        short, full = value.strftime("%Y-%m-%d"), value.isoformat()
    else:
        # Beklenmeyen bir tip (ör. zaten string'e cevrilmis bir deger) --
        # sessizce bozmak yerine oldugu gibi, escape edilerek gosterilir.
        return Markup(f'<span class="ts">{escape(str(value))}</span>')
    return Markup(f'<span class="ts" title="{escape(full)}">{escape(short)}</span>')


templates.env.filters["ts"] = timestamp


def age_label(seconds: object) -> str:
    """Saniyeyi okunur sureye cevirir: 45 sn, 3 dk, 5 sa, 2 gün. None -> '-'."""
    if seconds is None:
        return "-"
    value = max(int(float(seconds)), 0)  # type: ignore[arg-type]
    if value < 90:
        return _("{n} sn").format(n=value)
    if value < 90 * 60:
        return _("{n} dk").format(n=round(value / 60))
    if value < 48 * 3600:
        return _("{n} sa").format(n=round(value / 3600))
    return _("{n} gün").format(n=round(value / 86400))


templates.env.filters["age"] = age_label


def every_label(hours: object) -> str:
    """Periyot -> sade siklik: '6 saatte bir', 'dakikada bir', 'günde bir'."""
    try:
        h = float(hours)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "-"
    if h < 1:
        m = max(round(h * 60), 1)
        return _("dakikada bir kez") if m == 1 else _("{n} dakikada bir").format(n=m)
    if h % 24 == 0:
        d = int(h // 24)
        return _("günde bir") if d == 1 else _("{n} günde bir").format(n=d)
    if h == 1:
        return _("saatte bir kez")
    return _("{n} saatte bir").format(n=f"{h:g}")


templates.env.filters["every"] = every_label


def relative_label(value: object) -> str:
    """Zaman -> simdiye gore: '3 sa sonra' / '5 dk önce' / 'şimdi'."""
    if not isinstance(value, dt.datetime):
        return "-"
    aware = value if value.tzinfo is not None else value.replace(tzinfo=dt.timezone.utc)
    delta = (aware - dt.datetime.now(dt.timezone.utc)).total_seconds()
    if abs(delta) < 60:
        return _("şimdi")
    return _("{t} sonra").format(t=age_label(delta)) if delta > 0 else _("{t} önce").format(t=age_label(-delta))


templates.env.filters["relative"] = relative_label


def when_label(value: object) -> Markup:
    """Plan sayfalari icin kisa yerel zaman: 'bugün 14:30', 'yarın 02:00', '2026-12-09 10:00'. Tam deger title'da."""
    if not isinstance(value, dt.datetime):
        return Markup('<span class="muted">-</span>')
    aware = value if value.tzinfo is not None else value.replace(tzinfo=dt.timezone.utc)
    tz = _display_tz()
    local = aware.astimezone(tz)
    today = dt.datetime.now(tz).date()
    days = (local.date() - today).days
    hm = local.strftime("%H:%M")
    if days == 0:
        text = _("bugün {hm}").format(hm=hm)
    elif days == 1:
        text = _("yarın {hm}").format(hm=hm)
    elif days == -1:
        text = _("dün {hm}").format(hm=hm)
    else:
        text = local.strftime("%Y-%m-%d %H:%M")
    return Markup(f'<span class="ts" title="{escape(local.isoformat())}">{escape(text)}</span>')


templates.env.filters["when"] = when_label


def format_number(value: object) -> str:
    """Buyuk tam sayilari arayuz dilinin okunurluguyla gosterir: TR 3886 -> "3.886",
    EN -> "3,886". Sayi degilse (ör. zaten "-" veya bos) oldugu gibi doner."""
    try:
        formatted = f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)
    return formatted if i18n.current_lang() == "en" else formatted.replace(",", ".")


templates.env.filters["num"] = format_number


def percent(value: object) -> str:
    """Yuzde gosterimi arayuz diline gore: TR "%12.5", EN "12.5%"."""
    return f"{value}%" if i18n.current_lang() == "en" else f"%{value}"


templates.env.filters["pct"] = percent

_RUNTIME_REASONS = {
    "kubernetes_or_cri": N_("Kubernetes / CRI-O kurulu: bu container'lar listelenmez ve taranmaz"),
    "podman_rootless_invisible": N_("Podman: rootless container'lar görünmez"),
    "containerd_without_docker": N_("Docker olmadan containerd: container'lar listelenmez"),
}
templates.env.filters["runtime_reason"] = lambda code: _(_RUNTIME_REASONS[str(code)]) if str(code) in _RUNTIME_REASONS else str(code)

_settings = load_settings()


def get_db() -> Iterator[DbSession]:
    with session_scope() as session:
        yield session


def get_current_user(request: Request, db: DbSession = Depends(get_db)) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = get_session_user(db, token)
    if user and user.role == "viewer" and request.method == "GET" and request.url.path.startswith((
        "/repositories", "/findings", "/secrets", "/infra", "/analytics", "/blast-radius",
        "/scan-history", "/schedule", "/coverage", "/notifications",
    )):
        request.state.no_assignments = not db.scalar(select(select(ResourceOwner.user_id)
                                                            .where(ResourceOwner.user_id == user.id).exists()))
    return user


def require_user(user: Optional[User] = Depends(get_current_user)) -> User:
    """Girisi zorunlu kilar. 401 -- app/main.py'deki exception handler
    HTML isteklerinde /login'e yonlendirir, API/JSON isteklerinde duz 401
    doner."""
    if user is None:
        raise HTTPException(status_code=401, detail="login_required")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    """master_prompt.md 5 RBAC: durum degisikligi/token/secret rotasyonu
    gibi islemler SADECE admin'e acik."""
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="admin_required")
    return user


def get_repo_names(db: DbSession, repo_ids: list[int]) -> dict[int, str]:
    if not repo_ids:
        return {}
    rows = db.execute(
        select(Repository.github_repo_id, Repository.full_name).where(Repository.github_repo_id.in_(repo_ids))
    ).all()
    return {row[0]: row[1] for row in rows}


def render_page(
    request: Request, name: str, context: dict, *, user: Optional[User] = None, status_code: int = 200
) -> Response:
    """Her HTML sayfasi icin ortak render yolu: csrf cookie/token'i
    garanti eder (base.html'deki logout formu dahil HER form bunu
    kullanir) ve `user`'i context'e ekler (nav/RBAC gorunurlugu icin)."""
    csrf_token, is_new = ensure_csrf_token(request)
    # POST handlers may render another section under /settings/* (including validation errors).
    page_path = {"schedule.html": "/schedule", "notifications.html": "/notifications",
                 "profile.html": "/profile" if request.url.path.startswith("/profile") else None,
                 "users.html": "/users", "resource_owners.html": "/owners",
                 "repositories.html": "/repositories", "settings.html": "/settings"}.get(name)
    request.state.page_path = page_path
    full_context = {"page_path": page_path, "user": user, "csrf_token": csrf_token, **context}
    token = _current_request.set(request)
    try:
        response = templates.TemplateResponse(request, name, full_context, status_code=status_code)
    finally:
        _current_request.reset(token)
    if is_new:
        set_csrf_cookie(response, csrf_token, cookie_secure=_settings.session_cookie_secure)
    return response
