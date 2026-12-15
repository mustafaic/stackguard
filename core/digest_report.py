"""Gunluk ozetin AYRINTI LISTESI: tek Excel (.xlsx) calisma kitabi (2026-12-08 kullanici istegi; eski .md eki yerine).

Neden Excel: sirkette Windows ve Mac birlikte kullaniliyor; .xlsx her ikisinde (Excel, Numbers, Outlook / Mail onizleme,
telefon) acilir, satirlar filtrelenip siralanabilir, aciliyet renkle gosterilebilir. Sayfalar:

  * Ozet          -- rapor zamani / donem / kapsam, "Dikkat gerektirenler" (gecikme, kritik, KEV), kategori tablosu,
                     dosyanin nasil okunacagi.
  * Acik bulgular -- kapanmamis her acik BIR satir, en acil olan en ustte (gecikmis > suresi dolmak uzere > suresi
                     icinde; ayni grupta KEV > kritik > yuksek). Kirmizi satir = hedef kapanma suresi gecmis,
                     turuncu = sure 2 gun icinde doluyor.
  * Kapananlar    -- donem icinde kapandigi dogrulanan acikler (acik kalma suresiyle).
  * Kapsam        -- hangi kaynak ne zaman tarandi, taranamayanlar (temiz sayilmaz), taramadan cikarilmis kaynaklar.

Kurallar (eski .md ile ayni):
  * Satirlar ozet sayilariyla AYNI listeden gelir (`digest_counts(...)["items"]`, core/digest.py): "Acik bulgular"
    satir sayisi = ozetteki "Hala acik" toplami; ayni zafiyetin GHSA / PYSEC / CVE kayitlari tek satir.
  * Yonetici / genel ozette ("Acik bulgular" ve "Kapananlar") her satirin SORUMLUSU ve e-postasi yazilir (admin kimi
    uyaracagini bilsin; sorumlusuz kaynak "atanmamis"). Kaynak sahibine giden kapsamli ozette bu sutunlar yoktur.
  * IP adresi / SSH bilgisi YAZILMAZ. Hucre metni taranan sistemlerden gelir (GUVENILMEZ): kontrol karakterleri
    temizlenir, "=", "+", "-", "@" ile baslayan metin formul degil METIN olarak yazilir (formul enjeksiyonu)."""

from __future__ import annotations

import datetime as dt
import re
from io import BytesIO
from typing import Any, Dict, List, Optional, Sequence

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.digest import (
    CATEGORY_LABELS, DUE_SOON_DAYS, PATCH_AVAILABLE, UNASSIGNED, DigestItem, _aware, _scope_line, _tz,
    failed_host_scans, failed_repo_scans, fmt_time, owner_list, owner_text, owner_tracking, scanned_sources,
    source_names, totals, tz_label, urgency_key,
)
from core.access import AccessScope, FULL_ACCESS
from core.branding import APP_NAME, FILE_PREFIX
from core.models import Host, HostScan, ImageInstance, Repository, ScanRun
from core.sla import merged_sla_days

MAX_ROWS = 20000  # sayfa basina; fazlasi "panelde" notuyla kesilir
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_FORMULA_START = ("=", "+", "-", "@")
FIX_TEXT = {
    "NO_FIX_YET": "henüz yok", "FIX_UNKNOWN": "bilinmiyor", "WONT_FIX": "düzeltilmeyecek",
    "CONSTRAINT_BLOCKED": "sürüm kısıtı engelliyor", "WORKAROUND": "geçici önlem var",
}
STATUS_NEW = "Yeni"
STATUS_FIX = "Yaması yeni yayımlandı"
XLSX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

# ---- gorunum ------------------------------------------------------------------------------------------------

_HEADER_FILL = PatternFill("solid", fgColor="1F2937")
_HEADER_FONT = Font(bold=True, color="FFFFFF")
_SECTION_FONT = Font(bold=True, size=12, color="1F2937")
_TITLE_FONT = Font(bold=True, size=16, color="1F2937")
_MUTED_FONT = Font(color="6B7280")
_RED_FILL = PatternFill("solid", fgColor="FDE2E1")
_RED_FONT = Font(bold=True, color="9B1C1C")
_ORANGE_FILL = PatternFill("solid", fgColor="FFF1D6")
_ORANGE_FONT = Font(bold=True, color="8A4B00")
_YELLOW_FILL = PatternFill("solid", fgColor="FFF7CC")
_THIN = Side(style="thin", color="D1D5DB")
_BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)
_WRAP = Alignment(wrap_text=True, vertical="top")
_DATE_FMT = "dd.mm.yyyy"
_TIME_FMT = "dd.mm.yyyy hh:mm"


def text(value: Any, limit: int = 300) -> str:
    """GUVENILMEYEN kaynak metni: kontrol karakteri (Excel'in reddettigi dahil) temizlenir, uzunluk sinirlanir."""
    return _CTRL_RE.sub(" ", str(value if value is not None else "")).strip()[:limit] or "-"


def _local(value: Optional[dt.datetime], tz_name: str) -> Optional[dt.datetime]:
    """Excel saat dilimi tasimaz: gosterim saat dilimine cevrilmis naive deger."""
    if value is None:
        return None
    return _aware(value).astimezone(_tz(tz_name)).replace(tzinfo=None)


def _put(ws: Worksheet, row: int, col: int, value: Any, *, font: Optional[Font] = None,
         fill: Optional[PatternFill] = None, fmt: Optional[str] = None, border: bool = False, wrap: bool = False) -> Any:
    if isinstance(value, str):
        value = text(value)
    c = ws.cell(row=row, column=col, value=value)
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        c.data_type = "s"  # formul DEGIL: metin olarak saklanir ve oyle gosterilir
        c.quotePrefix = True
    if font is not None:
        c.font = font
    if fill is not None:
        c.fill = fill
    if fmt is not None:
        c.number_format = fmt
    if border:
        c.border = _BORDER
    if wrap:
        c.alignment = _WRAP
    return c


def _header(ws: Worksheet, row: int, headers: Sequence[str]) -> None:
    for col, title in enumerate(headers, start=1):
        c = _put(ws, row, col, title, font=_HEADER_FONT, fill=_HEADER_FILL, border=True)
        c.alignment = Alignment(wrap_text=True, vertical="center")
    ws.row_dimensions[row].height = 30


def _widths(ws: Worksheet, widths: Sequence[float]) -> None:
    for col, width in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(col)].width = width


def _print_setup(ws: Worksheet) -> None:
    ws.page_setup.orientation = "landscape"
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True


# ---- alan metinleri ---------------------------------------------------------------------------------------

def _ids(item: DigestItem) -> tuple[str, str]:
    """(gosterilecek CVE'ler ya da asil kimlik, diger kimlikler)."""
    cves = [i for i in item.ids if i.upper().startswith("CVE-")]
    main = cves or item.ids[:1]
    rest = [i for i in item.ids if i not in main]
    return ", ".join(main[:3]), ", ".join(rest[:4])


def _fix(item: Any) -> str:
    if item.fix_status == PATCH_AVAILABLE:
        return item.fix_version or "var (sürüm belirtilmemiş)"
    return FIX_TEXT.get(item.fix_status, item.fix_status or "-")


def _level(item: DigestItem) -> str:
    if item.kev:
        return "Kritik · aktif istismar (KEV)"
    return "Kritik" if item.critical else "Yüksek"


def _urgency(item: DigestItem) -> str:
    if item.days_left is None:
        return "-"
    if item.overdue:
        return f"GECİKTİ · {item.overdue_days} gün"
    if item.due_soon:
        return "Süre bugün doluyor" if item.days_left == 0 else f"Süre doluyor · {item.days_left} gün kaldı"
    return f"Süresi içinde · {item.days_left} gün kaldı"


def _note(item: DigestItem) -> str:
    return ", ".join(m for m, on in ((STATUS_NEW, item.new), (STATUS_FIX, item.fix_published)) if on)


_LABEL_KEY = {label: key for key, label in CATEGORY_LABELS.items()}


def _owner_cells(counts: Dict[str, Any], category: str, item: DigestItem) -> tuple[str, str]:
    """(sorumlu adlari | "atanmamış", sorumlu e-postalari) -- Excel hucreleri."""
    key = _LABEL_KEY[category]
    names = owner_text(counts, key, item.source) or UNASSIGNED
    emails = ", ".join(dict.fromkeys(o.email for o in owner_list(counts, key, item.source) if o.email))
    return names, emails or "-"


# ---- kaynak adlari ------------------------------------------------------------------------------------------

def _source_names(session: Session, key: str, items: Sequence[DigestItem]) -> Dict[Any, str]:
    return source_names(session, key, {i.source for i in items})


# ---- kapsam verisi ------------------------------------------------------------------------------------------

def _scanned_sources(session: Session, counts: Dict[str, Any], *, images: bool, servers: bool) -> List[List[Any]]:
    """Ozetteki "Taranan kaynaklar" sayilarinin ayrintisi: [tur, kaynak, son kontrol (aware|None), donemde mi].
    `digest_counts` listeyi zaten hesapladiysa (counts['sources']) ayni liste kullanilir."""
    sources = counts.get("sources")
    if sources is None:
        sources = scanned_sources(session, counts["since"], images=images, servers=servers)
    rows: List[List[Any]] = []
    for key in ("repos", "images", "servers"):
        rows += [[CATEGORY_LABELS[key], src["name"], src["last"], src["checked"]] for src in sources.get(key) or []]
    return rows


def _not_scanned(session: Session, since: dt.datetime, *, images: bool, servers: bool,
                 access: AccessScope = FULL_ACCESS) -> List[List[Any]]:
    """Ozetteki "Taranamadi" satirinin ayrintisi: [ne, kaynak, zaman, durum]. IP yazilmaz. Sahip ozetinde yalniz
    kendi kaynaklari."""
    rows: List[List[Any]] = []
    # Ozetle AYNI kural (core/digest.py): donemdeki SON denemesi basarisiz olan kaynaklar; sonradan duzelen yok.
    failed_repos = {r: st for r, st in failed_repo_scans(session, since).items() if access.can_repo(r)}
    if failed_repos:
        for repo_id, name in session.execute(select(Repository.github_repo_id, Repository.full_name)
                                             .where(Repository.github_repo_id.in_(failed_repos))).all():
            last = session.execute(select(func.max(ScanRun.started_at)).where(ScanRun.repo_id == repo_id)).scalar_one()
            rows.append(["Repo taraması", name, last, "başarısız" if failed_repos[repo_id] == "failed" else "kısmi"])
    if servers:
        failed_hosts = {h: st for h, st in failed_host_scans(session, since).items() if access.can_host(h)}
        if failed_hosts:
            for host_id, hostname in session.execute(select(Host.id, Host.hostname)
                                                     .where(Host.id.in_(failed_hosts))).all():
                last = session.execute(select(func.max(HostScan.started_at))
                                       .where(HostScan.host_id == host_id)).scalar_one()
                what = "Sunucu toplaması" if failed_hosts[host_id] == "collect_failed" else "Sunucu açık eşleştirmesi"
                rows.append([what, hostname, last, "başarısız"])
    if images:
        for hostname, container, ref in session.execute(
            select(Host.hostname, ImageInstance.container_name, ImageInstance.image_ref)
            .join(Host, Host.id == ImageInstance.host_id)
            .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None), access.clause(ImageInstance))
            .order_by(Host.hostname, ImageInstance.container_name)
        ).all():
            rows.append(["Çalışan container", f"{hostname} / {container}", None, f"imaj değerlendirilemedi: {ref}"])
    return rows


# ---- sayfalar -----------------------------------------------------------------------------------------------

_ATTENTION_ROWS = (
    ("overdue", "Hedef kapanma süresini aşan açık", _RED_FILL),
    ("overdue_critical", "   bunlardan kritik olan", _RED_FILL),
    ("max_overdue_days", "   en uzun gecikme (gün)", _RED_FILL),
    ("due_soon", f"Süresi {DUE_SOON_DAYS} gün içinde dolacak açık", _ORANGE_FILL),
    ("critical", "Kritik açık (CVSS 9+ ya da aktif istismar edilen)", None),
    ("kev", "Aktif istismar edildiği bilinen (CISA KEV)", None),
)


def _summary_sheet(ws: Worksheet, counts: Dict[str, Any], tz_name: str, panel_url: Optional[str]) -> None:
    since, now = counts["since"], counts["now"]
    ws.title = "Özet"
    ws.sheet_properties.tabColor = "1F2937"
    _put(ws, 1, 1, f"{APP_NAME} · Günlük Güvenlik Özeti", font=_TITLE_FONT)
    _put(ws, 2, 1, f"Rapor zamanı: {fmt_time(now, tz_name)} ({tz_label(tz_name)})", font=_MUTED_FONT)
    _put(ws, 3, 1, f"Kapsanan dönem: {fmt_time(since, tz_name)} – {fmt_time(now, tz_name)}", font=_MUTED_FONT)
    _put(ws, 4, 1, _scope_line(counts.get("scope", "all"), bool(counts.get("owner_scope")), counts.get("min_cvss", 7.0)), font=_MUTED_FONT)
    row = 5
    if panel_url:
        link = f"{panel_url.rstrip('/')}/"
        c = _put(ws, row, 1, f"Panel: {link}", font=Font(color="1D4ED8", underline="single"))
        c.hyperlink = link
        row += 1

    t = totals(counts)
    row += 1
    _put(ws, row, 1, "DİKKAT GEREKTİRENLER", font=_SECTION_FONT)
    row += 1
    for key, label, alarm_fill in _ATTENTION_ROWS:
        value = t[key]
        hot = alarm_fill is not None and value > 0
        _put(ws, row, 1, label, border=True, fill=alarm_fill if hot else None, font=Font(bold=hot))
        _put(ws, row, 2, value, border=True, fill=alarm_fill if hot else None,
             font=(_RED_FONT if alarm_fill is _RED_FILL else _ORANGE_FONT) if hot else None)
        row += 1
    sla = merged_sla_days(counts.get("sla_days"))
    _put(ws, row, 1, "Hedef kapanma süreleri (ilk görülmeden itibaren)", border=True)
    _put(ws, row, 2, f"KEV {sla['kev']} gün · CVSS 9+ {sla['cvss_9']} gün · CVSS 7+ {sla['cvss_7']} gün", border=True)
    row += 1
    if not t["overdue"]:
        _put(ws, row, 1, "Hedef kapanma süresini aşan açık yok.")  # notr: e-postadaki "Süresi geçmiş" 0 ile ayni
        row += 1

    row += 1
    _put(ws, row, 1, f"KATEGORİLER (CVSS {counts.get('min_cvss', 7.0):g} ve üzeri)", font=_SECTION_FONT)
    row += 1
    _header(ws, row, ["Kategori", "Hâlâ açık", "Hedef süresi geçmiş", "Kritik", "Yeni (dönemde)", "Kapanan (dönemde)",
                      "Yaması yeni yayımlanan", "Kontrol edilen / toplam kaynak"])
    scanned = counts.get("scanned") or {}
    for key, label in CATEGORY_LABELS.items():
        part = counts.get(key)
        if part is None:
            continue
        row += 1
        s = scanned.get(key) or {}
        values = [label, part["open"], part.get("overdue", 0), part.get("critical", 0), part.get("new", 0),
                  part["closed"], part.get("fix_published", 0), f"{s.get('scanned', '-')} / {s.get('total', '-')}"]
        for col, value in enumerate(values, start=1):
            hot = col == 3 and value > 0
            _put(ws, row, col, value, border=True, fill=_RED_FILL if hot else None, font=_RED_FONT if hot else None)
    gaps = counts.get("not_scanned") or {}
    gap_total = sum(gaps.values())
    if gap_total or t["stale"]:
        row += 2
        _put(ws, row, 1, "UYARILAR", font=_SECTION_FONT)
        if gap_total:
            row += 1
            _put(ws, row, 1, f"Taranamayan {gap_total} kaynak var; bu kaynaklar temiz sayılmaz (Kapsam sayfası).",
                 fill=_YELLOW_FILL)
        if t["stale"]:
            row += 1
            _put(ws, row, 1, f"Taramadan çıkarılmış kaynaklarda kalan {t['stale']} açık sayılara dahil değil "
                             "(Kapsam sayfası).", fill=_YELLOW_FILL)

    row += 2
    _put(ws, row, 1, "BU DOSYA NASIL OKUNUR", font=_SECTION_FONT)
    for line in (
        "• Açık bulgular: kapanmamış her açık bir satırdır; en acil olan en üsttedir.",
        "   Kırmızı satır = hedef kapanma süresi geçmiş, turuncu = süre "
        f"{DUE_SOON_DAYS} gün içinde doluyor.",
        *(("• Sorumlu / Sorumlu e-posta (sağdaki sütunlar): kaynağın sorumlusu; sarı \"atanmamış\" = uyarılacak kişi yok.",)
          if owner_tracking(counts) else ()),
        "• Kapananlar: dönem içinde, son başarılı taramada artık görünmediği için kapanan açıklar.",
        "• Kapsam: hangi kaynak ne zaman kontrol edildi, taranamayanlar ve taramadan çıkarılanlar.",
        "   Son kontrolden beri değişmeyen repo yeniden taranmaz; kayıtlı bağımlılıkları yeni açıklarla karşılaştırılır.",
        "• Sütun başlıklarındaki filtre oklarıyla kaynağa, seviyeye ya da aciliyete göre süzebilirsiniz.",
        "• CVSS, KEV ve düzeltilmiş sürüm tarayıcı verisidir; yamadan önce kaynağından (NVD, GitHub Advisory,",
        "   dağıtımın güvenlik sayfası) doğrulayın. Dosya IP adresi ve erişim bilgisi içermez.",
    ):
        row += 1
        _put(ws, row, 1, line)
    _widths(ws, [52, 18, 14, 10, 12, 12, 14, 16])
    _print_setup(ws)


_OPEN_HEADERS = ["Aciliyet", "Seviye", "Kategori", "Kaynak", "CVE / Açık", "Paket", "Kurulu sürüm",
                 "Düzeltilmiş sürüm (yama)", "CVSS", "Açık kalma (gün)", "Hedef kapanma tarihi", "İlk görülme", "Not",
                 "Konum (dosya / paket türü / kurulu paketler)", "Diğer kimlikler"]
_OWNER_HEADERS = ["Sorumlu", "Sorumlu e-posta"]
_OPEN_WIDTHS = [24, 18, 15, 34, 22, 22, 16, 20, 7, 9, 12, 16, 14, 36, 28]


def _with_owners(seq: Sequence[Any], owners: Optional[Sequence[Any]]) -> List[Any]:
    """Sorumlu sutunlari SONA eklenir: mevcut sutun konumlari (E = CVE, J = acik kalma ...) degismez."""
    return [*seq, *(owners or ())]


def _open_sheet(ws: Worksheet, rows: List[tuple], tz_name: str, counts: Optional[Dict[str, Any]] = None) -> None:
    ws.sheet_properties.tabColor = "B91C1C"
    track = counts is not None and owner_tracking(counts)
    headers = _with_owners(_OPEN_HEADERS, _OWNER_HEADERS if track else None)
    owner_col = len(_OPEN_HEADERS) + 1  # ilk sorumlu sutunu (1 tabanli)
    _header(ws, 1, headers)
    if not rows:
        _put(ws, 2, 1, "Açık bulgu yok.")
    for n, (category, source, item) in enumerate(rows[:MAX_ROWS], start=2):
        fill = _RED_FILL if item.overdue else _ORANGE_FILL if item.due_soon else None
        main_ids, other_ids = _ids(item)
        values = [
            (_urgency(item), None), (_level(item), None), (category, None), (source, None), (main_ids, None),
            (item.package, None), (item.version, None), (_fix(item), None),
            (item.cvss, "0.0"), (item.days_open, "0"), (item.due, _DATE_FMT),
            (_local(item.first_seen, tz_name), _TIME_FMT), (_note(item), None), (item.where, None), (other_ids, None),
        ]
        unowned = False
        if track:
            names, emails = _owner_cells(counts, category, item)
            unowned = names == UNASSIGNED
            values = _with_owners(values, [(names, None), (emails, None)])
        wrap_cols = {4, 14, 15} | ({owner_col, owner_col + 1} if track else set())
        for col, (value, fmt) in enumerate(values, start=1):
            font = None
            if col == 1 and fill is not None:
                font = _RED_FONT if item.overdue else _ORANGE_FONT
            elif col == 2 and item.critical:
                font = Font(bold=True)
            cell_fill = fill
            if track and col == owner_col and unowned:
                cell_fill, font = _YELLOW_FILL, Font(bold=True)  # uyarilacak kisi yok: dikkat cek
            _put(ws, n, col, value if value != "" else None, fill=cell_fill, fmt=fmt, border=True, font=font,
                 wrap=col in wrap_cols)
    if len(rows) > MAX_ROWS:
        _put(ws, MAX_ROWS + 2, 1, f"… ve {len(rows) - MAX_ROWS} satır daha (panelde).", font=_MUTED_FONT)
    last = max(len(rows[:MAX_ROWS]) + 1, 2)
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{last}"
    ws.freeze_panes = "B2"
    _widths(ws, _with_owners(_OPEN_WIDTHS, (24, 28) if track else None))
    _print_setup(ws)


_CLOSED_HEADERS = ["Kategori", "Kaynak", "CVE / Açık", "Paket", "Sürüm", "CVSS", "Seviye", "İlk görülme", "Kapanma",
                   "Açık kaldığı süre (gün)"]


def _closed_sheet(ws: Worksheet, rows: List[tuple], tz_name: str, counts: Optional[Dict[str, Any]] = None) -> None:
    ws.sheet_properties.tabColor = "15803D"
    track = counts is not None and owner_tracking(counts)
    headers = _with_owners(_CLOSED_HEADERS, _OWNER_HEADERS if track else None)
    owner_col = len(_CLOSED_HEADERS) + 1
    _header(ws, 1, headers)
    if not rows:
        _put(ws, 2, 1, "Dönem içinde kapanan açık yok.")
    for n, (category, source, item) in enumerate(rows[:MAX_ROWS], start=2):
        first, resolved = _aware(item.first_seen), _aware(item.resolved_at)
        days = (resolved.date() - first.date()).days if first and resolved else None
        values = [(category, None), (source, None), (_ids(item)[0], None), (item.package, None), (item.version, None),
                  (item.cvss, "0.0"), (_level(item), None), (_local(first, tz_name), _TIME_FMT),
                  (_local(resolved, tz_name), _TIME_FMT), (days, "0")]
        wrap_cols = {2}
        if track:
            names, emails = _owner_cells(counts, category, item)
            values = _with_owners(values, [(names, None), (emails, None)])
            wrap_cols |= {owner_col, owner_col + 1}
        for col, (value, fmt) in enumerate(values, start=1):
            _put(ws, n, col, value, fmt=fmt, border=True, wrap=col in wrap_cols)
    if len(rows) > MAX_ROWS:
        _put(ws, MAX_ROWS + 2, 1, f"… ve {len(rows) - MAX_ROWS} satır daha (panelde).", font=_MUTED_FONT)
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(len(rows[:MAX_ROWS]) + 1, 2)}"
    ws.freeze_panes = "A2"
    widths = [15, 34, 22, 22, 16, 7, 18, 16, 16, 12]
    _widths(ws, _with_owners(widths, (24, 28) if track else None))
    _print_setup(ws)


def _coverage_sheet(ws: Worksheet, scanned: List[List[Any]], gaps: List[List[Any]], stale: List[List[Any]],
                    tz_name: str) -> None:
    ws.sheet_properties.tabColor = "6B7280"
    row = 1
    _put(ws, row, 1, "KONTROL EDİLEN KAYNAKLAR", font=_SECTION_FONT)
    row += 1
    _header(ws, row, ["Tür", "Kaynak", "Son kontrol / tarama", "Dönem içinde kontrol edildi"])
    if not scanned:
        row += 1
        _put(ws, row, 1, "Kayıtlı kaynak yok.")
    for kind, name, last, done in scanned:
        row += 1
        fill = None if done else _YELLOW_FILL
        _put(ws, row, 1, kind, border=True, fill=fill)
        _put(ws, row, 2, name, border=True, fill=fill, wrap=True)
        _put(ws, row, 3, _local(last, tz_name) if last else "hiç", border=True, fill=fill, fmt=_TIME_FMT)
        _put(ws, row, 4, "evet" if done else "hayır", border=True, fill=fill, font=None if done else Font(bold=True))

    row += 2
    _put(ws, row, 1, "TARANAMAYANLAR (temiz sayılmaz)", font=_SECTION_FONT)
    row += 1
    if gaps:
        _header(ws, row, ["Ne", "Kaynak", "Zaman", "Durum"])
        for what, name, when, status in gaps:
            row += 1
            _put(ws, row, 1, what, border=True, fill=_YELLOW_FILL)
            _put(ws, row, 2, name, border=True, fill=_YELLOW_FILL, wrap=True)
            _put(ws, row, 3, _local(when, tz_name) if when else "-", border=True, fill=_YELLOW_FILL, fmt=_TIME_FMT)
            _put(ws, row, 4, status, border=True, fill=_YELLOW_FILL, wrap=True)
    else:
        _put(ws, row, 1, "Dönem içinde taranamayan kaynak yok.")

    row += 2
    _put(ws, row, 1, "TARAMADAN ÇIKARILMIŞ KAYNAKLARDA KALAN AÇIKLAR (sayılara dahil değil)", font=_SECTION_FONT)
    row += 1
    if stale:
        _header(ws, row, ["Tür", "Kaynak", "Kalan açık", "Not"])
        for kind, name, count in stale:
            row += 1
            _put(ws, row, 1, kind, border=True)
            _put(ws, row, 2, name, border=True, wrap=True)
            _put(ws, row, 3, count, border=True)
            _put(ws, row, 4, "Kaynak artık taranmıyor; bu açıkların kapanıp kapanmadığı bilinemez.", border=True,
                 wrap=True)
    else:
        _put(ws, row, 1, "Yok.")
    _widths(ws, [22, 44, 20, 44])
    _print_setup(ws)


# ---- dosya --------------------------------------------------------------------------------------------------

def digest_list_rows(session: Session, counts: Dict[str, Any]) -> Dict[str, List[tuple]]:
    """{'open': [(kategori, kaynak adi, item)], 'closed': [...], 'stale': [(tur, kaynak, sayi)]} -- sirali."""
    data: Dict[str, Dict[str, List[DigestItem]]] = counts.get("items") or {}
    opened: List[tuple] = []
    closed: List[tuple] = []
    stale: List[tuple] = []
    for key, label in CATEGORY_LABELS.items():
        if key not in data:
            continue
        rows = data[key]
        names = _source_names(session, key, [*rows["open"], *rows["closed"], *(rows.get("stale") or [])])
        name = lambda item: str(names.get(item.source) or item.source)  # noqa: E731
        opened += [(label, name(i), i) for i in rows["open"]]
        closed += [(label, name(i), i) for i in rows["closed"]]
        per_source: Dict[str, int] = {}
        for i in rows.get("stale") or []:
            per_source[name(i)] = per_source.get(name(i), 0) + 1
        stale += [(label, src, n) for src, n in sorted(per_source.items())]
    opened.sort(key=lambda r: (urgency_key(r[2]), r[0], r[1]))
    closed.sort(key=lambda r: (-(_aware(r[2].resolved_at) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)).timestamp(),
                               r[0], r[1]))
    return {"open": opened, "closed": closed, "stale": stale}


def digest_list_xlsx(session: Session, counts: Dict[str, Any], *, tz_name: str = "UTC",
                     panel_url: Optional[str] = None) -> bytes:
    """`counts` = core.digest.digest_counts(...) ciktisi (ayni donem / kapsam / kategoriler)."""
    since = counts["since"]
    images, servers = counts.get("images") is not None, counts.get("servers") is not None
    rows = digest_list_rows(session, counts)
    wb = Workbook()
    wb.properties.creator = APP_NAME
    wb.properties.title = "Günlük güvenlik özeti"
    _summary_sheet(wb.active, counts, tz_name, panel_url)
    _open_sheet(wb.create_sheet(f"Açık bulgular ({len(rows['open'])})"), rows["open"], tz_name, counts)
    _closed_sheet(wb.create_sheet(f"Kapananlar ({len(rows['closed'])})"), rows["closed"], tz_name, counts)
    _coverage_sheet(wb.create_sheet("Kapsam"), _scanned_sources(session, counts, images=images, servers=servers),
                    _not_scanned(session, since, images=images, servers=servers,
                                 access=counts.get("access") or FULL_ACCESS), rows["stale"], tz_name)
    out = BytesIO()
    wb.save(out)
    return out.getvalue()


def digest_list_filename(now: dt.datetime, tz_name: str) -> str:
    return f"{FILE_PREFIX}-guvenlik-ozeti-{now.astimezone(_tz(tz_name)).date().isoformat()}.xlsx"
