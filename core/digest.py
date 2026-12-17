"""Gunluk ozet bildirimi (e-posta + Teams).

Iki parca (2026-12-06 kullanici istegi: "tarama tarihi ve neler tarandigi onemli"):
  * `build_digest` -> metinler: 'body' (e-posta, isimli; asagidaki 2026-12-09 notu) ve 'teams' (rapor zamani,
    kapsanan donem, taranan kaynak SAYILARI, kategori basina CVSS >= 7 acik/yeni/kapanan sayilari; SADECE sayi:
    repo/paket/CVE/host adi ASLA girmez -- docs/THREAT_MODEL.md madde 9).
  * Ayrinti listesi: core/digest_report.py (bu sayilarin arkasindaki bulgular, tek .md dosyasi, yalniz e-posta
    eki). Bildirimler sayfasindaki "E-posta bicimi" ayari eki acar/kapatir.

Kural panel sayfalariyla ayni: ACIK = OPEN/IN_PROGRESS/REOPENED (baseline dahil), KAPANAN = RESOLVED ve
`resolved_at` pencere icinde, YENI = `first_seen_at` pencere icinde ve hala acik. CVSS skoru olmayan bulgu 7+
sayilmaz. Ayni zafiyetin takma adli kayitlari (GHSA / PYSEC / CVE) bir kez sayilir (core/finding_dedupe.py, panelle
ortak kural). Kapsam "patchable" ise (Bildirimler -> "Yalniz yamasi yayimlanmislar") yalniz fix_status =
PATCH_AVAILABLE bulgular ve aktif istismar edilenler (KEV, yamasi olmasa da) sayilir; kac acigin bu ayar yuzunden
disarida kaldigi yazilir ("hidden"). "Yamasi yeni cikan" = pencere icinde FIX_AVAILABLE olayi alan acik bulgu.

2026-12-08 kullanici istegi ("kritik acigin uzun sure kapanmamasi buyuk problem, bildirim dogru his vermeli"):
  * Hedef kapanma suresi (SLA, core/sla.py; panelle AYNI ayar ve kural: ilk gorulme gunu + tier gunu): her acik
    bulgunun hedef tarihi / kalan ya da gecikme gunu hesaplanir. Ozetin en ustunde "Dikkat gerektirenler" bolumu ve
    gecikme varsa konu satirinda [ACIL] / [DIKKAT] isareti.
  * Taramadan cikarilmis kaynaklarin (haric repo / imaj, devre disi ya da pasif kaynak) acik bulgulari artik
    taranmadigi icin hic KAPANAMAZ: "Hala acik" sayisina girmez, ayri satirda ("stale") gosterilir.

2026-12-09 kullanici istegi (e-posta metni yeniden duzenlendi): ust bilgi (rapor / son tarama zamani, kapsam) ->
KRITIK bolumu (gecikmis, suresi dolmak uzere ya da kritik her acik bir satir: CVE - kaynak - CVSS - gecikme) ->
kapsamdaki diger aciklar (2026-12-16: okuyan ekteki Excel'e degil metne bakiyor; HTML_MAX_BYTES'a sigdigi kadar) ->
Repolar / Sunucular / Docker imajlari basliklari altinda taranan HER kaynak bir satir (hala acik / yeni / kapanan)
-> uyarilar -> panel linki. Bu metin ISIM icerir: yalniz kurum ici e-postaya gider. Teams'e (dis hizmet) giden
metin ayridir ve yalniz sayi icerir (`build_digest(...)["teams"]`, docs/THREAT_MODEL.md madde 9).

2026-12-14 kullanici istegi (yonetici ozeti): yoneticiye / genel alicilara giden ozet TUM kaynaklari kapsar; admin
gecikmis ya da kritik bir acik icin dogru kisiyi uyarabilsin diye her kaynagin SORUMLUSU (core/access.py
`source_owners`) kritik listede, kaynak satirlarinda ve Excel ekinde yazilir; sorumlusu olmayan kaynak "atanmamis"
diye isaretlenir. Kaynak sahibine giden (kapsamli) ozette sorumlu bilgisi YOKTUR: zaten kendi kaynaklari.
Sorumlu adlari Teams metnine ASLA girmez."""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.access import AccessScope, FULL_ACCESS, KIND_HOST, KIND_IMAGE, KIND_REPO, SourceOwner, source_owners
from core.branding import APP_NAME
from core.finding_dedupe import GROUP_FIELDS, clusters
from core.models import (
    Finding, FindingEvent, Host, HostFinding, HostFindingEvent, HostScan, Image, ImageFinding, ImageFindingEvent,
    ImageInstance, Job, RepoImageRef, Repository, ScanRun,
)
from core import email_html as eh
from core.settings_store import SLA_DAYS_KEY, get_setting, notification_rules
from core.sla import compute_due_date, days_remaining, local_date, merged_sla_days, zone as _tz

HIGH_CVSS_MIN = 7.0
CRITICAL_CVSS_MIN = 9.0
DUE_SOON_DAYS = 2  # hedef tarihe bu kadar gun (ve daha az) kalan acik "suresi doluyor" sayilir
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
PATCH_AVAILABLE = "PATCH_AVAILABLE"
# Surum kisitina takilanin da yamasi yayimlanmistir: ne satir "Yok" ne ozet cumlesi "bilinen yama yok" demeli.
PATCHED_STATES = (PATCH_AVAILABLE, "CONSTRAINT_BLOCKED")
CATEGORY_LABELS = {"repos": "Repolar", "images": "Docker imajları", "servers": "Sunucular"}
EMAIL_CATEGORY_ORDER = ("repos", "servers", "images")  # e-posta metnindeki sira (kullanici istegi)
# Gmail ~102 KB'tan uzun HTML'i kirpar: govde bu siniri gecmez, sigmayan satir "N acik daha" notuna doner.
HTML_MAX_BYTES = 88_000
SOURCE_ROWS_RESERVE = 24_000  # acik listesi uzunken bile kaynak satirlarina ayrilan pay
SOURCE_LIST_MAX = 100  # kategori basina kaynak satiri; fazlasi tek satirda ozetlenir
CATEGORY_TITLES = {"repos": "REPOLAR", "images": "DOCKER İMAJLARI", "servers": "SUNUCULAR"}  # str.upper() "İ" bilmez
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MODELS = {"repos": (Finding, FindingEvent), "images": (ImageFinding, ImageFindingEvent),
           "servers": (HostFinding, HostFindingEvent)}
_OK_HOST_SCANS = ("collected", "success", "partial", "inventory")


# ---- zaman yardimcilari -------------------------------------------------------------------------------------

def tz_label(tz_name: str) -> str:
    return "Türkiye saati" if tz_name == "Europe/Istanbul" else (tz_name or "UTC")


def fmt_time(value: Optional[dt.datetime], tz_name: str) -> str:
    if value is None:
        return "-"
    aware = value if value.tzinfo is not None else value.replace(tzinfo=dt.timezone.utc)
    return aware.astimezone(_tz(tz_name)).strftime("%d.%m.%Y %H:%M")


# ---- sayilar ------------------------------------------------------------------------------------------------

@dataclass
class DigestItem:
    """Ozetteki bir sayinin arkasindaki TEK zafiyet (ayni zafiyetin takma adli kayitlari birlestirilmis)."""
    source: Any  # repo_id | image_digest | host_id
    ids: List[str]  # asil kimlik once, sonra takma adlar
    package: str
    version: str
    where: str  # repo: dosya (ekosistem) | imaj: paket turu | sunucu: kurulu ikili paketler
    fix_status: Optional[str]
    fix_version: Optional[str]
    cvss: Optional[float]
    kev: bool
    first_seen: Optional[dt.datetime]
    resolved_at: Optional[dt.datetime] = None
    new: bool = False
    fix_published: bool = False
    due: Optional[dt.date] = None  # hedef kapanma tarihi (SLA)
    days_left: Optional[int] = None  # hedefe kalan gun; NEGATIF = o kadar gun gecikmis
    days_open: Optional[int] = None  # ilk gorulmeden bugune (acik) gun

    @property
    def critical(self) -> bool:
        """Kritik = aktif istismar edilen (KEV) ya da CVSS >= 9."""
        return self.kev or (self.cvss is not None and self.cvss >= CRITICAL_CVSS_MIN)

    @property
    def overdue(self) -> bool:
        return self.days_left is not None and self.days_left < 0

    @property
    def due_soon(self) -> bool:
        return self.days_left is not None and 0 <= self.days_left <= DUE_SOON_DAYS

    @property
    def overdue_days(self) -> int:
        return -self.days_left if self.overdue else 0


def _aware(value: Optional[dt.datetime]) -> Optional[dt.datetime]:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=dt.timezone.utc)


def earliest_finding_due(members: Sequence[Any], *, sla_days: Dict[str, int], tz_name: str) -> Optional[dt.date]:
    """Earliest SLA target computed from a real finding's own severity and first-seen time."""
    return min((compute_due_date(kev=f.kev, cvss_score=f.severity_cvss_score, first_seen_at=_aware(f.first_seen_at),
                                 sla_days=sla_days, tz_name=tz_name)
                for f in members if f.first_seen_at is not None), default=None)


def _item(key: str, members: List[Any], since: dt.datetime, fix_ids: set,
          sla_days: Optional[Dict[str, int]] = None, today: Optional[dt.date] = None, tz_name: str = "UTC") -> DigestItem:
    rep = members[0]
    ids = [rep.canonical_vulnerability_id]
    for f in members:
        for i in [f.canonical_vulnerability_id, *(f.aliases or [])]:
            if i not in ids:
                ids.append(i)
    patched = [f for f in members if f.fix_status == PATCH_AVAILABLE]
    firsts = [_aware(f.first_seen_at) for f in members if f.first_seen_at is not None]
    resolved = [_aware(f.resolved_at) for f in members if getattr(f, "resolved_at", None) is not None]
    if key == "repos":
        where = f"{rep.lockfile_path} ({rep.ecosystem})"
    elif key == "images":
        where = rep.pkg_type or "-"
    else:
        names = [b.get("name") for f in members for b in (f.binary_packages or []) if isinstance(b, dict) and b.get("name")]
        where = ", ".join(dict.fromkeys(names)) or "-"
    first = min(firsts) if firsts else None
    item = DigestItem(
        source=getattr(rep, GROUP_FIELDS[_MODELS[key][0]][0]), ids=ids, package=getattr(rep, "source_package", None) or rep.package_name,
        version=rep.version, where=where, fix_status=(patched[0] if patched else rep).fix_status,
        fix_version=(patched[0] if patched else rep).fix_version,
        cvss=max((float(f.severity_cvss_score) for f in members if f.severity_cvss_score is not None), default=None),
        kev=any(f.kev for f in members), first_seen=first, resolved_at=max(resolved) if resolved else None,
        new=first is not None and first >= since,
        fix_published=any(f.id in fix_ids for f in patched),
    )
    if sla_days is not None and first is not None:
        today = today or local_date(tz_name=tz_name)
        # Her kaydin kendi ilk gorulme zamani ve siddeti ile hesaplanan en erken hedef.
        item.due = earliest_finding_due(members, sla_days=sla_days, tz_name=tz_name)
        if item.due is not None:
            item.days_left = days_remaining(item.due, today)
        item.days_open = max((today - local_date(first, tz_name)).days, 0)
    return item


def dedupe_items(key: str, findings: Sequence[Any], since: dt.datetime, fix_ids: set,
                 sla_days: Optional[Dict[str, int]] = None, today: Optional[dt.date] = None,
                 tz_name: str = "UTC") -> List[DigestItem]:
    """Her zafiyet bir oge; kural core/finding_dedupe.py (panel sayilariyla ortak)."""
    return [_item(key, members, since, fix_ids, sla_days, today, tz_name)
            for members in clusters(findings, GROUP_FIELDS[_MODELS[key][0]])]


def _scanned_source(key: str, model: Any) -> Any:
    """Kaynagi HALA taranan bulgular (haric tutulmamis / devre disi olmayan repo, imaj, sunucu). Digerleri artik
    taranmadigi icin hic kapanamaz; "Hala acik" sayisina girerse rapor gercekte olmayan bir acik gosterir."""
    if key == "repos":
        return model.repo_id.in_(select(Repository.github_repo_id).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False)))
    if key == "images":
        return model.image_digest.in_(select(Image.digest).where(Image.scan_excluded.is_(False)))
    return model.host_id.in_(select(Host.id).where(Host.enabled.is_(True)))


def category_items(
    session: Session, key: str, since: dt.datetime, patchable: bool, *,
    sla_days: Optional[Dict[str, int]] = None, today: Optional[dt.date] = None, access: AccessScope = FULL_ACCESS,
    min_cvss: float = HIGH_CVSS_MIN, tz_name: str = "UTC",
) -> Dict[str, List[DigestItem]]:
    """{'open': [...], 'closed': [...], 'stale': [...], 'hidden': [...]}: ozet sayilari bu listelerden sayilir,
    ayrinti listesi de bunlari yazar. 'stale' = taramadan cikarilmis kaynaklarda kalan acik bulgular, 'hidden' =
    "yalniz yamali" kapsam ayarinin disarida biraktigi acik bulgular (ikisi de sayilara girmez)."""
    model, event_model = _MODELS[key]
    sla_days = merged_sla_days(sla_days) if sla_days is not None else merged_sla_days(get_setting(session, SLA_DAYS_KEY))
    conds = [model.severity_cvss_score >= min_cvss, access.clause(model)]
    in_scope = _scanned_source(key, model)
    is_open = model.lifecycle_status.in_(OPEN_STATUSES)
    open_rows = session.execute(select(model).where(*conds, is_open, in_scope)).scalars().all()
    stale_rows = session.execute(select(model).where(*conds, is_open, ~in_scope)).scalars().all()
    closed_rows = session.execute(select(model).where(
        *conds, model.lifecycle_status == "RESOLVED", model.resolved_at >= since)).scalars().all()
    fix_ids = set(session.execute(select(event_model.finding_id).where(
        event_model.event_type == "FIX_AVAILABLE", event_model.created_at >= since)).scalars())
    def visible(item: DigestItem) -> bool:
        return not patchable or item.kev or item.fix_status == PATCH_AVAILABLE

    opened = dedupe_items(key, open_rows, since, fix_ids, sla_days, today, tz_name)
    closed = [item for item in dedupe_items(key, closed_rows, since, set()) if visible(item)]
    for item in closed:
        item.new = item.fix_published = False
    return {"open": [item for item in opened if visible(item)], "closed": closed,
            "stale": [item for item in dedupe_items(key, stale_rows, since, set(), sla_days, today, tz_name) if visible(item)],
            "hidden": [item for item in opened if not visible(item)]}


def _high_counts(items: Dict[str, List[DigestItem]]) -> Dict[str, int]:
    opened = items["open"]
    overdue = [i for i in opened if i.overdue]
    return {
        "open": len(opened),
        "patched": sum(1 for i in opened if i.fix_status in PATCHED_STATES),
        "new": sum(1 for i in opened if i.new),
        "closed": len(items["closed"]),
        "fix_published": sum(1 for i in opened if i.fix_published),
        "critical": sum(1 for i in opened if i.critical),
        "kev": sum(1 for i in opened if i.kev),
        "overdue": len(overdue),
        "overdue_critical": sum(1 for i in overdue if i.critical),
        "due_soon": sum(1 for i in opened if i.due_soon),
        "max_overdue_days": max((i.overdue_days for i in overdue), default=0),
        "stale": len(items.get("stale") or ()),
        "hidden": len(items.get("hidden") or ()),
    }


def primary_id(item: DigestItem) -> str:
    """Gosterilecek tek kimlik: ilk CVE, yoksa asil kimlik (GHSA / PYSEC / dagitim duyurusu)."""
    cves = [i for i in item.ids if i.upper().startswith("CVE-")]
    # An advisory covering several CVEs keeps its own ID, else it would render under one of them.
    return item.ids[0] if len(set(cves)) > 1 else (cves or item.ids or ["-"])[0]


def urgency_key(item: DigestItem) -> tuple:
    """En acil once: gecikmis > suresi dolmak uzere > suresi icinde; ayni grupta KEV > kritik > yuksek, sonra
    kalan gun (en cok geciken once) ve CVSS."""
    bucket = 0 if item.overdue else 1 if item.due_soon else 2
    tier = 0 if item.kev else 1 if item.critical else 2
    left = item.days_left if item.days_left is not None else 10 ** 6
    return (bucket, tier, left, -(item.cvss or 0), item.package, item.ids[0] if item.ids else "")


def plain(value: Any, limit: int = 120) -> str:
    """GUVENILMEYEN kaynak metni (repo / imaj / sunucu adi, kimlik) duz metne: kontrol karakteri (satir sonu dahil)
    temizlenir -- e-posta metninde sahte satir / bolum uretemez; uzunluk sinirlanir."""
    text = _CTRL_RE.sub(" ", str(value if value is not None else "")).strip()
    if len(text) > limit:
        text = text[:limit - 1].rstrip() + "…"  # a visible cut, never a name that merely looks complete
    return text or "-"


def repos_checked(session: Session, since: dt.datetime) -> set:
    """Donem icinde durumu GitHub'dan dogrulanan repolar. Degismeyen repo yeniden taranmaz (ScanRun yok) ama
    kontrol edilmistir: tamamlanan repo_check isi ya da commit'i degismedigi dogrulanan toplu HEAD sorgusu.
    Yalniz ScanRun'a bakmak "0 / N tarandi" gibi yanlis bir his verirdi."""
    ids = set(session.execute(select(ScanRun.repo_id).where(
        ScanRun.repo_id.is_not(None), ScanRun.started_at >= since, ScanRun.status != "failed")).scalars())
    ids |= set(session.execute(select(Job.repo_id).where(
        Job.job_type == "repo_check", Job.status == "done", Job.repo_id.is_not(None), Job.updated_at >= since)).scalars())
    return ids | set(_unchanged_polls(session, since))


def _unchanged_polls(session: Session, since: dt.datetime) -> Dict[int, dt.datetime]:
    """{repo_id: an}: donemdeki planli kontrollerde commit'i OKUNAN ve degismemis olan repolar. Sorgusu basarisiz
    olan repo burada yoktur (2026-12-15: kontrol basarisizken de "45/45" yaziliyordu)."""
    out: Dict[int, dt.datetime] = {}
    for started, details in session.execute(
        select(ScanRun.started_at, ScanRun.details).where(
            ScanRun.run_type == "daily_match", ScanRun.repo_id.is_(None), ScanRun.started_at >= since,
            ScanRun.details.has_key("queued")).order_by(ScanRun.started_at)
    ).all():
        ids = details.get("unchanged_repo_ids")
        if ids is None:  # eski kayit repo listesi tasimaz: yalniz hatasiz kontrol edilen kaynak turleri sayilir
            kinds = {"github_app", "connection"} - set(details.get("check_errors") or ())
            ids = session.execute(select(Repository.github_repo_id).where(Repository.discovered_via.in_(kinds))).scalars()
        out.update(dict.fromkeys(ids, _aware(started)))
    return out


def _repo_last_check(session: Session, since: dt.datetime) -> Optional[dt.datetime]:
    candidates = [
        session.execute(select(func.max(ScanRun.started_at)).where(ScanRun.repo_id.is_not(None))).scalar_one(),
        session.execute(select(func.max(Job.updated_at)).where(
            Job.job_type == "repo_check", Job.status == "done")).scalar_one(),
        *_unchanged_polls(session, since).values(),
    ]
    values = [_aware(v) for v in candidates if v is not None]
    return max(values) if values else None


def _scanned(session: Session, since: dt.datetime, *, images: bool, servers: bool) -> Dict[str, Dict[str, Any]]:
    """Kaynak basina {'scanned': donemde taranan, 'total': taramaya dahil, 'last': son tarama ani}."""
    out: Dict[str, Dict[str, Any]] = {}
    active_repos = set(session.execute(select(Repository.github_repo_id).where(
        Repository.is_active.is_(True), Repository.scan_excluded.is_(False))).scalars())
    out["repos"] = {
        "total": len(active_repos),
        "scanned": len(active_repos & repos_checked(session, since)),
        "last": _repo_last_check(session, since),
    }
    if images:
        out["images"] = {
            "total": session.execute(select(func.count()).select_from(Image).where(Image.scan_excluded.is_(False))).scalar_one(),
            "scanned": session.execute(select(func.count()).select_from(Image).where(
                Image.scan_excluded.is_(False), Image.last_matched_at >= since)).scalar_one(),
            "last": session.execute(select(func.max(Image.last_matched_at))).scalar_one(),
        }
    if servers:
        out["servers"] = {
            "total": session.execute(select(func.count()).select_from(Host).where(Host.enabled.is_(True))).scalar_one(),
            "scanned": session.execute(select(func.count(func.distinct(HostScan.host_id))).where(
                HostScan.started_at >= since, HostScan.status.in_(_OK_HOST_SCANS))).scalar_one(),
            "last": session.execute(select(func.max(HostScan.started_at)).where(HostScan.status.in_(_OK_HOST_SCANS))).scalar_one(),
        }
    return out


def _scanned_keys(*, images: bool, servers: bool) -> Dict[str, Dict[str, Any]]:
    keys: Dict[str, Dict[str, Any]] = {"repos": {}}
    if images:
        keys["images"] = {}
    if servers:
        keys["servers"] = {}
    return keys


def source_names(session: Session, key: str, sources: Any) -> Dict[Any, str]:
    """Kaynak kimligi -> okunur ad (repo: org/ad, imaj: referans + kisa digest, sunucu: host adi). IP yazilmaz."""
    sources = {s for s in sources if s is not None}
    if not sources:
        return {}
    if key == "repos":
        return dict(session.execute(select(Repository.github_repo_id, Repository.full_name)
                                    .where(Repository.github_repo_id.in_(sources))).all())
    if key == "images":
        labels = image_labels(session, sorted(sources))
        return {d: f"{labels[d]} ({d[7:19]})" if d in labels else d[:19] for d in sources}
    return dict(session.execute(select(Host.id, Host.hostname).where(Host.id.in_(sources))).all())


def scanned_sources(session: Session, since: dt.datetime, *, images: bool, servers: bool) -> Dict[str, List[Dict[str, Any]]]:
    """Taramaya dahil HER kaynak (ozetteki "x / y" sayilarinin ayrintisi): {kategori: [{'id', 'name', 'last'
    (son kontrol / tarama, aware | None), 'checked' (donem icinde kontrol edildi mi)}]}."""
    out: Dict[str, List[Dict[str, Any]]] = {"repos": []}
    last_scan = dict(session.execute(select(ScanRun.repo_id, func.max(ScanRun.started_at))
                                     .where(ScanRun.repo_id.is_not(None)).group_by(ScanRun.repo_id)).all())
    last_check = dict(session.execute(select(Job.repo_id, func.max(Job.updated_at)).where(
        Job.job_type == "repo_check", Job.status == "done", Job.repo_id.is_not(None)).group_by(Job.repo_id)).all())
    checked = repos_checked(session, since)
    polled = _unchanged_polls(session, since)
    for repo_id, name in session.execute(select(Repository.github_repo_id, Repository.full_name).where(
            Repository.is_active.is_(True), Repository.scan_excluded.is_(False)).order_by(Repository.full_name)).all():
        times = [_aware(t) for t in (last_scan.get(repo_id), last_check.get(repo_id), polled.get(repo_id)) if t is not None]
        out["repos"].append({"id": repo_id, "name": name, "last": max(times) if times else None,
                             "checked": repo_id in checked})
    if images:
        out["images"] = []
        imgs = session.execute(select(Image).where(Image.scan_excluded.is_(False)).order_by(Image.created_at)).scalars().all()
        labels = image_labels(session, [i.digest for i in imgs])
        for img in imgs:
            last = _aware(img.last_matched_at)
            name = f"{labels[img.digest]} ({img.digest[7:19]})" if img.digest in labels else img.digest[:19]
            out["images"].append({"id": img.digest, "name": name, "last": last,
                                  "checked": last is not None and last >= since})
    if servers:
        out["servers"] = []
        last_host = dict(session.execute(select(HostScan.host_id, func.max(HostScan.started_at)).where(
            HostScan.status.in_(_OK_HOST_SCANS)).group_by(HostScan.host_id)).all())
        for host_id, hostname in session.execute(select(Host.id, Host.hostname).where(Host.enabled.is_(True))
                                                 .order_by(Host.hostname)).all():
            last = _aware(last_host.get(host_id))
            out["servers"].append({"id": host_id, "name": hostname, "last": last,
                                   "checked": last is not None and last >= since})
    return out


def failed_repo_scans(session: Session, since: dt.datetime) -> Dict[int, str]:
    """{repo_id: durum}: donemde taramasi basarisiz / kismi olan VE sonrasinda basarili taranmamis repolar.
    Yalniz repo taramalari (repo_id dolu): sunucu / imaj eslestirme kayitlari "repo" sayilmaz; sonradan duzelen
    hata (ör. yeniden baslatma sirasinda yarida kalan tur) uyari olarak kalmaz (2026-12-09 lab bulgusu)."""
    latest: Dict[int, tuple] = {}
    for repo_id, status, started in session.execute(
        select(ScanRun.repo_id, ScanRun.status, ScanRun.started_at)
        .where(ScanRun.repo_id.is_not(None), ScanRun.started_at >= since).order_by(ScanRun.started_at)
    ).all():
        latest[repo_id] = (status, started)
    return {repo_id: status for repo_id, (status, _s) in latest.items() if status in ("failed", "partial")}


def failed_host_scans(session: Session, since: dt.datetime) -> Dict[int, str]:
    """{host_id: 'collect_failed' | 'failed'}: donemdeki SON taramasi basarisiz olan sunucular (toplama ya da
    eslestirme). Sonradan basariyla tekrarlanan tarama uyari olarak kalmaz."""
    latest: Dict[int, str] = {}
    for host_id, status in session.execute(
        select(HostScan.host_id, HostScan.status).where(HostScan.started_at >= since).order_by(HostScan.started_at)
    ).all():
        latest[host_id] = status
    return {host_id: status for host_id, status in latest.items() if status in ("collect_failed", "failed")}


_SOURCE_KIND = {"repos": "repo", "images": "image", "servers": "host"}


def _scoped_scanned(sources: Dict[str, List[Dict[str, Any]]], full: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Sahip ozeti: "x / y tarandi" sayilari yalniz kendi kaynaklarindan (kaynak satirlariyla ayni kural)."""
    out: Dict[str, Dict[str, Any]] = {}
    for key in full:
        rows = sources.get(key, [])
        lasts = [r["last"] for r in rows if r["last"] is not None]
        out[key] = {"total": len(rows), "scanned": sum(1 for r in rows if r["checked"]),
                    "last": max(lasts) if lasts else None}
    return out


def digest_counts(
    session: Session, since: dt.datetime, *, images: bool, servers: bool, scope: str = "all",
    now: Optional[dt.datetime] = None, access: AccessScope = FULL_ACCESS, min_cvss: Optional[float] = None,
    tz_name: str = "UTC",
) -> Dict[str, Any]:
    """{'repos': {...}, 'images': {...}|None, 'servers': {...}|None, 'scanned': {...}, 'not_scanned': {...},
    'since', 'now', 'scope'}. Kapali kategori None: taranmayan alan "0 acik" gibi gosterilmez ('taranamayan != temiz').
    `access`: kaynak sahibine giden ozet yalniz onun kaynaklarini kapsar (core/access.py); varsayilan = her sey.
    `tz_name`: kalan gun bu dilimin gunuyle sayilir."""
    patchable = scope == "patchable"
    now = now or dt.datetime.now(dt.timezone.utc)
    # CVSS alt siniri: Bildirim ayarlarindaki "gunluk ozet esigi" (varsayilan 7; 2026-12-11).
    if min_cvss is None:
        min_cvss = notification_rules(session)["digest_min_cvss"]
    sla_days = merged_sla_days(get_setting(session, SLA_DAYS_KEY))
    wanted = {"repos": True, "images": images, "servers": servers}
    items = {key: category_items(session, key, since, patchable, sla_days=sla_days, today=local_date(now, tz_name),
                                 access=access, min_cvss=min_cvss, tz_name=tz_name)
             for key, on in wanted.items() if on}
    counts: Dict[str, Any] = {key: _high_counts(items[key]) if key in items else None for key in wanted}
    counts["items"] = items  # ayrinti listesi (core/digest_report.py) ayni kayitlari yazar: sayilar birebir tutar
    failed_repos = failed_repo_scans(session, since)
    not_scanned: Dict[str, int] = {"repo_scans": sum(1 for r in failed_repos if access.can_repo(r))}
    if servers:
        failed_hosts = {h: st for h, st in failed_host_scans(session, since).items() if access.can_host(h)}
        not_scanned["host_collections"] = sum(1 for status in failed_hosts.values() if status == "collect_failed")
        not_scanned["host_matches"] = sum(1 for status in failed_hosts.values() if status == "failed")
    if images:
        not_scanned["containers"] = session.execute(
            select(func.count()).select_from(ImageInstance)
            .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None), access.clause(ImageInstance))
        ).scalar_one()
    counts["not_scanned"] = not_scanned
    counts["since"] = since
    counts["now"] = now
    counts["scope"] = scope
    counts["min_cvss"] = min_cvss
    counts["sla_days"] = sla_days
    counts["owner_scope"] = not access.unrestricted
    counts["access"] = access  # ayrinti listesi (core/digest_report.py) ayni kapsami uygular
    # E-posta metni kaynak basina satir yazar: taranan her kaynak + bulgusu olup artik taranmayan kaynaklarin adlari.
    sources = scanned_sources(session, since, images=images, servers=servers)
    if access.unrestricted:
        counts["scanned"] = _scanned(session, since, images=images, servers=servers)
    else:
        sources = {key: [r for r in rows if access.allows(_SOURCE_KIND[key], r["id"])] for key, rows in sources.items()}
        counts["scanned"] = _scoped_scanned(sources, _scanned_keys(images=images, servers=servers))
    counts["sources"] = sources
    names: Dict[str, Dict[Any, str]] = {}
    for key, parts in items.items():
        known = {src["id"]: src["name"] for src in counts["sources"].get(key, [])}
        missing = {i.source for rows in parts.values() for i in rows} - set(known)
        known.update(source_names(session, key, missing))
        names[key] = known
    counts["names"] = names
    if access.unrestricted:
        counts["owners"] = _source_owner_map(session, items, counts["sources"])
    return counts


_OWNER_KIND = {"repos": KIND_REPO, "images": KIND_IMAGE, "servers": KIND_HOST}


def _source_owner_map(session: Session, items: Dict[str, Dict[str, List[DigestItem]]],
                      sources: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Dict[Any, List[SourceOwner]]]:
    """{kategori: {kaynak: [sorumlu]}} -- yalniz ozette gecen kaynaklar (taranan her kaynak + bulgusu olan). Yonetici
    ozeti icin; sorumlusu olmayan kaynak sozlukte yoktur."""
    out: Dict[str, Dict[Any, List[SourceOwner]]] = {}
    for key, kind in _OWNER_KIND.items():
        if key not in items:
            continue
        ids = {src["id"] for src in sources.get(key, [])}
        ids |= {i.source for rows in items[key].values() for i in rows}
        out[key] = source_owners(session, kind, ids)
    return out


# ---- metinler: e-posta govdesi (isimli) + Teams (yalniz sayi) -------------------------------------------------

_SCANNED_VERB = {"repos": "kontrol edildi", "images": "eşleştirildi", "servers": "toplandı"}


OWNER_NOTE = "yalnız sorumlu olduğunuz kaynaklar"


_PATCHABLE_TEXT = "yaması yayımlanmış ya da KEV açıklar"


def _hidden_text(counts: Dict[str, Any]) -> Optional[str]:
    hidden = totals(counts)["hidden"]
    if not hidden:
        return None
    return f"{hidden} açık kapsam ayarı nedeniyle listede yok."


def _scope_line(scope: str, owner: bool = False, min_cvss: float = HIGH_CVSS_MIN) -> str:
    note = f" ({OWNER_NOTE.capitalize()}.)" if owner else ""
    if scope == "patchable":
        return f"Kapsam: CVSS {min_cvss:g} ve üzeri, {_PATCHABLE_TEXT}.{note}"
    return f"Kapsam: CVSS {min_cvss:g} ve üzeri açıklar.{note}"


def _header_lines(counts: Dict[str, Any], tz_name: str) -> List[str]:
    since, now = counts.get("since"), counts.get("now")
    lines = []
    if now is not None:
        lines.append(f"Rapor zamanı: {fmt_time(now, tz_name)} ({tz_label(tz_name)})")
    if since is not None and now is not None:
        lines.append(f"Kapsanan dönem: {fmt_time(since, tz_name)} – {fmt_time(now, tz_name)}")
    lines.append(_scope_line(counts.get("scope", "all"), bool(counts.get("owner_scope")),
                             counts.get("min_cvss", HIGH_CVSS_MIN)))
    return lines


def totals(counts: Dict[str, Any]) -> Dict[str, int]:
    """Acik kategorilerin toplamlari (ozetin "Dikkat gerektirenler" bolumu ve konu satiri)."""
    parts = [counts[key] for key in CATEGORY_LABELS if counts.get(key) is not None]
    out = {k: sum(p.get(k, 0) for p in parts) for k in (
        "open", "patched", "new", "closed", "critical", "kev", "overdue", "overdue_critical", "due_soon", "stale",
        "fix_published", "hidden")}
    out["max_overdue_days"] = max((p.get("max_overdue_days", 0) for p in parts), default=0)
    return out


def digest_subject(counts: Dict[str, Any], as_of: dt.date) -> str:
    """Konu satiri gelen kutusunda aciliyeti tasir: kritik acik hedef sureyi astiysa [ACİL], baska bir acik
    astiysa [DİKKAT]. Gecikme yoksa sade baslik (her gun "acil" yazan rapor dikkat cekmez)."""
    t = totals(counts)
    base = f"Günlük güvenlik özeti ({as_of.isoformat()})"
    if t["overdue_critical"]:
        return f"[ACİL] {t['overdue_critical']} kritik açık hedef kapanma süresini aştı – {base}"
    if t["overdue"]:
        return f"[DİKKAT] {t['overdue']} açık hedef kapanma süresini aştı – {base}"
    return base


def _sla_text(sla_days: Optional[Dict[str, int]]) -> str:
    sla = merged_sla_days(sla_days)
    return (f"Hedef kapanma süreleri: KEV {sla['kev']} gün · CVSS 9+ {sla['cvss_9']} gün · "
            f"CVSS 7+ {sla['cvss_7']} gün (ilk görülmeden itibaren)")


def _sla_line(sla_days: Optional[Dict[str, int]]) -> str:
    return "  " + _sla_text(sla_days)


def _attention_lines(counts: Dict[str, Any]) -> List[str]:
    """En ustteki bolum: okuyan once neyin acil oldugunu gorur. Sifirlar da yazilir: "gecikme yok" bilgisi de
    sistem durumu hakkinda dogru his verir."""
    t = totals(counts)
    lines = ["", "DİKKAT GEREKTİRENLER"]
    if t["overdue"]:
        crit = f", {t['overdue_critical']} tanesi kritik" if t["overdue_critical"] else ""
        lines.append(f"  !! Hedef kapanma süresini aşan açık: {t['overdue']}{crit} · en uzun gecikme: "
                     f"{t['max_overdue_days']} gün")
    else:
        lines.append("  Hedef kapanma süresini aşan açık yok.")
    if t["due_soon"]:
        lines.append(f"  Süresi {DUE_SOON_DAYS} gün içinde dolacak açık: {t['due_soon']}")
    lines.append(f"  Kritik açık (CVSS 9+ ya da aktif istismar edilen): {t['critical']}")
    lines.append(f"  Aktif istismar edildiği bilinen (CISA KEV): {t['kev']}")
    lines.append(_sla_line(counts.get("sla_days")))
    return lines


def _gap_text(counts: Dict[str, Any]) -> Optional[str]:
    ns = counts.get("not_scanned") or {}
    gaps = []
    if ns.get("repo_scans"):
        gaps.append(f"{ns['repo_scans']} repo taraması başarısız")
    if ns.get("host_collections"):
        gaps.append(f"{ns['host_collections']} sunucu toplaması başarısız")
    if ns.get("host_matches"):
        gaps.append(f"{ns['host_matches']} sunucu açık eşleştirmesi başarısız")
    if ns.get("containers"):
        gaps.append(f"{ns['containers']} çalışan container değerlendirilemedi")
    return ("Taranamadı (temiz sayılmaz): " + ", ".join(gaps)) if gaps else None


def _stale_text(counts: Dict[str, Any]) -> Optional[str]:
    stale = totals(counts)["stale"]
    if not stale:
        return None
    return (f"Taramadan çıkarılmış kaynaklarda kalan açık: {stale} (bu kaynaklar artık taranmadığı için "
            "yukarıdaki sayılara dahil değil)")


def _panel_link(panel_url: Optional[str]) -> Optional[str]:
    return f"{panel_url.rstrip('/')}/" if panel_url else None


def _teams_text(counts: Dict[str, Any], panel_url: Optional[str], tz_name: str) -> str:
    """Teams (dis hizmet) metni: YALNIZ sayi -- repo / paket / CVE / sunucu adi ASLA girmez (THREAT_MODEL 9)."""
    lines = _header_lines(counts, tz_name)
    lines += _attention_lines(counts)
    scanned = counts.get("scanned") or {}
    if scanned:
        lines += ["", "Taranan kaynaklar (dönem içinde)"]
        for key, label in CATEGORY_LABELS.items():
            part = scanned.get(key)
            if part is None:
                continue
            last = f" · son: {fmt_time(part['last'], tz_name)}" if part.get("last") else ""
            lines.append(f"  {label}: {part['scanned']} / {part['total']} {_SCANNED_VERB[key]}{last}")
    for key, label in CATEGORY_LABELS.items():
        part = counts.get(key)
        if part is None:
            continue
        lines += ["", label, f"  Hâlâ açık: {part['open']}"]
        if part.get("overdue"):
            lines.append(f"  Hedef süresi geçmiş: {part['overdue']}")
        if "new" in part:
            lines.append(f"  Yeni: {part['new']}")
        lines.append(f"  Kapanan: {part['closed']}")
        if part.get("fix_published"):
            lines.append(f"  Yaması yeni yayımlanan: {part['fix_published']}")
    for extra in (_hidden_text(counts), _gap_text(counts), _stale_text(counts)):
        if extra:
            lines += ["", extra]
    link = _panel_link(panel_url)
    if link:
        lines += ["", f"Panel: {link}"]
    return "\n".join(lines)


# -- e-posta govdesi (2026-12-09: sade duz metin + HTML; kullanici "cok karmasik, okunmuyor" dedi) --
#
# Iki bicim AYNI veriden uretilir: `open_rows` (acik listesi) ve `_source_rows` (kaynak basina sayilar).
# HTML yalniz kurum ici e-postaya gider; tum degiskenler html.escape'ten gecer (kaynak adlari GUVENILMEZ).

_IMAGE_NAME_RE = re.compile(r"^(.*) \(([0-9a-f]{12})\)$")
_SCANNED_EMAIL_VERB = {"repos": "kontrol edildi", "images": "tarandı", "servers": "tarandı"}


@dataclass
class OpenRow:
    """Acik listesinin bir satiri. Ayni kaynakta ayni kimligin birden cok paketi, satirda gorunen her sey (CVSS, yama,
    kalan gun) ayniysa tek satirdir; biri farkliysa ayri satir."""
    key: str
    vuln: str
    source: str
    item: DigestItem
    owners: Optional[str] = None  # sorumlu(lar) | "atanmamış" | None (sahip ozeti: bilgi yok)
    members: tuple = ()  # satirin kapsadigi bulgular


def _raw_source_name(counts: Dict[str, Any], key: str, source: Any) -> str:
    return str((counts.get("names") or {}).get(key, {}).get(source) or source)


def _source_name(counts: Dict[str, Any], key: str, source: Any) -> str:
    return plain(_raw_source_name(counts, key, source))


def attachment_open_rows(counts: Dict[str, Any]) -> List[tuple[str, str, DigestItem]]:
    """Open findings in workbook order, before the per-sheet row limit."""
    items = counts.get("items") or {}
    rows = [(label, _raw_source_name(counts, key, item.source), item)
            for key, label in CATEGORY_LABELS.items() for item in items.get(key, {}).get("open", ())]
    return sorted(rows, key=lambda row: (urgency_key(row[2]), row[0], row[1]))


UNASSIGNED = "atanmamış"


def owner_tracking(counts: Dict[str, Any]) -> bool:
    """Sorumlu bilgisi yalniz yonetici / genel ozette vardir (kapsamli sahip ozetinde yok)."""
    return counts.get("owners") is not None


def owner_list(counts: Dict[str, Any], key: str, source: Any) -> List[SourceOwner]:
    return ((counts.get("owners") or {}).get(key) or {}).get(source) or []


def owner_text(counts: Dict[str, Any], key: str, source: Any) -> Optional[str]:
    """"Ali Yılmaz, Veli" | "atanmamış" | None (sorumlu bilgisi bu ozette yok). Pasif hesap "(pasif)" ile."""
    if not owner_tracking(counts):
        return None
    owners = owner_list(counts, key, source)
    if not owners:
        return UNASSIGNED
    return ", ".join(plain(o.label, 60) + ("" if o.active else " (pasif)") for o in owners)


def _unowned_text(counts: Dict[str, Any]) -> Optional[str]:
    """Acigi olup sorumlusu olmayan kaynaklar: admin kimi uyaracagini bilemez -> uyari. Yalniz e-posta (ad icerir)."""
    if not owner_tracking(counts):
        return None
    names: List[str] = []
    for key in EMAIL_CATEGORY_ORDER:
        parts = (counts.get("items") or {}).get(key)
        if counts.get(key) is None or not parts:
            continue
        for source in dict.fromkeys(i.source for i in parts["open"]):
            if not owner_list(counts, key, source):
                names.append(_source_name(counts, key, source))
    if not names:
        return None
    shown = ", ".join(names[:5]) + (f" ve {len(names) - 5} kaynak daha" if len(names) > 5 else "")
    return (f"Sorumlusu atanmamış {len(names)} kaynakta açık var: {shown}. Uyarılacak kişi belli değil; "
            "panelden sorumlu atayın.")


def open_rows(counts: Dict[str, Any]) -> tuple[List[OpenRow], List[OpenRow]]:
    """(acil, diger): kapsamdaki her acik bulgu tam bir satirda (bkz. OpenRow). Acil = hedef suresi gecmis, 2 gun icinde dolacak ya
    da kritik (KEV / CVSS 9+), en acil once. Digerleri KEV > CVSS > kalan gun sirasinda."""
    found = []
    for key in EMAIL_CATEGORY_ORDER:
        parts = (counts.get("items") or {}).get(key)
        if counts.get(key) is None or not parts:
            continue
        found += [(key, i) for i in parts["open"]]
    found.sort(key=lambda r: urgency_key(r[1]))
    urgent, others = [], []
    merged: Dict[tuple, OpenRow] = {}
    for key, item in found:
        same = (key, item.source, primary_id(item), item.kev, item.cvss, patch_word(item.fix_status), item.days_left)
        if same in merged:
            merged[same].members += (item,)
            continue
        row = merged[same] = OpenRow(key, plain(primary_id(item), 60), _source_name(counts, key, item.source), item,
                      owners=owner_text(counts, key, item.source), members=(item,))
        if item.overdue or item.due_soon or item.critical:
            urgent.append(row)
        else:
            others.append(row)
    others.sort(key=lambda r: (not r.item.kev, -(r.item.cvss or 0),
                               r.item.days_left if r.item.days_left is not None else 10 ** 6, r.source, r.vuln))
    return urgent, others


_NO_PATCH_STATES = ("NO_FIX_YET", "WONT_FIX", "WORKAROUND")
PATCH_COLORS = {"Var": eh.C["green"], "Yok": eh.C["red"], "Belirsiz": eh.C["muted"]}


def patch_word(fix_status: Optional[str]) -> str:
    """Yama durumu tek kelime: Var | Yok | Belirsiz (bilinmiyor, "yok" demek degildir)."""
    if fix_status in PATCHED_STATES:
        return "Var"
    return "Yok" if fix_status in _NO_PATCH_STATES else "Belirsiz"


def _packages_note(row: OpenRow) -> str:
    return f"{len(row.members)} paket" if len(row.members) > 1 else ""


def _status_text(item: DigestItem) -> str:
    if item.days_left is None:
        return "hedef tarih yok"
    if item.overdue:
        return f"{item.overdue_days} gün gecikti"
    if item.days_left == 0:
        return "süre bugün doluyor"
    return f"{item.days_left} gün kaldı"


def _source_rows(counts: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    """Kaynak basina sayilar: taranan her kaynak (bulgusuz olanlar dahil) + donemde bulgusu kapanan ama artik
    taranmayan kaynak. Sira: hala acigi cok olan once, sonra hareketi olan, sonra ad."""
    rows: Dict[Any, Dict[str, Any]] = {}
    for src in (counts.get("sources") or {}).get(key, []):
        rows[src["id"]] = {"name": plain(src["name"]), "checked": src["checked"], "scanned": True,
                           "open": 0, "overdue": 0, "new": 0, "closed": 0, "id": src["id"]}
    parts = (counts.get("items") or {}).get(key) or {}

    def row(source: Any) -> Dict[str, Any]:
        if source not in rows:
            rows[source] = {"name": _source_name(counts, key, source), "checked": True, "scanned": False,
                            "open": 0, "overdue": 0, "new": 0, "closed": 0, "id": source}
        return rows[source]

    for item in parts.get("open", []):
        r = row(item.source)
        r["open"] += 1
        r["overdue"] += int(item.overdue)
        r["new"] += int(item.new)
    for item in parts.get("closed", []):
        row(item.source)["closed"] += 1
    for r in rows.values():
        r["owners"] = owner_text(counts, key, r["id"])
    return sorted(rows.values(), key=lambda r: (-r["open"], -r["overdue"], -(r["new"] + r["closed"]), r["name"]))


def _source_note(r: Dict[str, Any]) -> Optional[str]:
    if not r["scanned"]:
        return "artık taranmıyor"
    if not r["checked"]:
        return "bu dönem taranmadı, temiz sayılmaz"
    return None


def _category_meta(counts: Dict[str, Any], key: str, tz_name: str) -> str:
    scanned = (counts.get("scanned") or {}).get(key) or {}
    if not scanned:
        return ""
    meta = f"{scanned['scanned']}/{scanned['total']} {_SCANNED_EMAIL_VERB[key]}"
    if scanned.get("last"):
        meta += f" · son tarama {fmt_time(scanned['last'], tz_name)}"
    return meta


def _period_text(counts: Dict[str, Any]) -> str:
    since, now = counts.get("since"), counts.get("now")
    if since is None or now is None:
        return ""
    hours = round((now - since).total_seconds() / 3600)
    return f"son {hours} saat"


def _scope_short(scope: str, owner: bool = False, min_cvss: float = HIGH_CVSS_MIN) -> str:
    note = f" · {OWNER_NOTE}" if owner else ""
    if scope == "patchable":
        return f"CVSS {min_cvss:g} ve üzeri, {_PATCHABLE_TEXT}{note}"
    return f"CVSS {min_cvss:g} ve üzeri tüm açıklar{note}"


def _status_lines(counts: Dict[str, Any]) -> List[str]:
    t = totals(counts)
    lines = []
    if t["overdue"]:
        crit = f" ({t['overdue_critical']} kritik)" if t["overdue_critical"] else ""
        lines.append(f"{t['overdue']} açık{crit} hedef kapanma süresini geçti; en uzun gecikme {t['max_overdue_days']} gün.")
    else:
        lines.append("Hedef kapanma süresini geçen açık yok.")
    if t["due_soon"]:
        lines.append(f"{t['due_soon']} açığın süresi {DUE_SOON_DAYS} gün içinde doluyor.")
    if t["open"] and all("patched" in counts[key] for key in CATEGORY_LABELS if counts.get(key) is not None):
        unpatched = t["open"] - t["patched"]
        if not unpatched:
            lines.append("Açıkların hepsinin yaması var.")
        elif not t["patched"]:
            lines.append("Açıkların hiçbiri için bilinen yama yok.")
        else:
            lines.append(f"{t['patched']} açığın yaması var, {unpatched} açık için bilinen yama yok.")
    if t["fix_published"]:
        lines.append(f"{t['fix_published']} açığın yaması bu dönem yayımlandı.")
    hidden = _hidden_text(counts)
    if hidden:
        lines.append(hidden)
    return lines


def _warnings(counts: Dict[str, Any]) -> List[str]:
    return [w for w in (_unowned_text(counts), _gap_text(counts), _stale_text(counts)) if w]


def _more_sources_text(rest: List[Dict[str, Any]]) -> str:
    return f"… ve {len(rest)} kaynak daha (açık: {sum(r['open'] for r in rest)}) panelde."


def _more_text(rest: List[OpenRow], attached: set[int]) -> str:
    members = [item for row in rest for item in row.members]
    in_excel = sum(id(item) in attached for item in members)
    in_panel = len(members) - in_excel
    notes = []
    if in_excel:
        notes.append(f"{in_excel} açık daha ekteki Excel dosyasında.")
    if in_panel:
        notes.append(f"{in_panel} açık daha panelde.")
    return "… ve " + " ".join(notes)


def _attachment_label(items: tuple[List[OpenRow], List[OpenRow]], attached: set[int]) -> str:
    if len(attached) == sum(len(row.members) for rows in items for row in rows):
        return "Tüm açıklar ekteki Excel dosyasında"
    return "Açık bulgu listesi (Excel)"


@dataclass
class BodyPlan:
    """Govdeye kac satir sigiyor (HTML boyut siniri); duz metin ayni satirlari yazar."""
    urgent: int
    others: int
    sources: Dict[str, int]


def _email_text(counts: Dict[str, Any], panel_url: Optional[str], tz_name: str,
                attachment_name: Optional[str], plan: BodyPlan, items: tuple[List[OpenRow], List[OpenRow]],
                attached: set[int]) -> str:
    t = totals(counts)
    now = counts.get("now")
    when = f"{fmt_time(now, tz_name)} ({tz_label(tz_name)})" if now is not None else ""
    period = _period_text(counts)
    lines = [f"{APP_NAME} · Günlük güvenlik özeti", " · ".join(p for p in (when, period) if p),
             f"Kapsam: {_scope_short(counts.get('scope', 'all'), bool(counts.get('owner_scope')), counts.get('min_cvss', HIGH_CVSS_MIN))}",
             "", "DURUM"]
    lines += _status_lines(counts)
    lines.append(f"Açık: {t['open']} · Yeni: {t['new']} · Kapanan: {t['closed']}")

    urgent, others = items

    def listed(rows: List[OpenRow], limit: int) -> None:
        for r in rows[:limit]:
            cvss = f"CVSS {r.item.cvss:.1f}" if r.item.cvss is not None else "CVSS -"
            if r.item.kev:
                cvss += ", aktif istismar"
            note = _packages_note(r)
            source = r.source + (f" ({note})" if note else "")
            who = f" · sorumlu: {r.owners}" if r.owners else ""
            lines.append(f"{r.vuln} · {source} · {cvss} · yama: {patch_word(r.item.fix_status)} · {_status_text(r.item)}{who}")
        if len(rows) > limit:
            lines.append(_more_text(rows[limit:], attached))

    lines += ["", "ACİL KAPATILMASI GEREKENLER"]
    if not urgent:
        lines.append("Acil kapatılması gereken açık yok.")
    listed(urgent, plan.urgent)
    if others:
        lines += ["", "DİĞER AÇIKLAR"]
        listed(others, plan.others)

    for key in EMAIL_CATEGORY_ORDER:
        if counts.get(key) is None:
            continue
        meta = _category_meta(counts, key, tz_name)
        lines += ["", CATEGORY_TITLES[key] + (f" · {meta}" if meta else "")]
        srows = _source_rows(counts, key)
        if not srows:
            lines.append("Taramaya dahil kaynak yok.")
        for r in srows[:plan.sources[key]]:
            late = f" ({r['overdue']} gecikmiş)" if r["overdue"] else ""
            note = _source_note(r)
            # Temiz kaynakta sorumlu yoksa "atanmamis" yazilmaz: uyarilacak bir sey yok.
            who = f" · sorumlu: {r['owners']}" if r["owners"] and (r["open"] or r["owners"] != UNASSIGNED) else ""
            lines.append(f"{r['name']}: açık {r['open']}{late}, yeni {r['new']}, kapanan {r['closed']}"
                         + (f" – {note}" if note else "") + who)
        if len(srows) > plan.sources[key]:
            lines.append(_more_sources_text(srows[plan.sources[key]:]))

    warnings = _warnings(counts)
    if warnings:
        lines += ["", "DİKKAT"] + warnings
    lines.append("")
    if attachment_name:
        lines.append(f"{_attachment_label(items, attached)}: {attachment_name}")
    link = _panel_link(panel_url)
    lines.append(f"Panel: {link}" if link else "Panel linki ayarlanmadı (panel → Bildirim ayarları → Panel adresi).")
    lines.append(_sla_text(counts.get("sla_days")) + ".")
    return "\n".join(lines)


# -- HTML --

def _name_html(name: str) -> str:
    """Imaj adi "nginx:1.24 (2e26275ed7a4)" -> ad + gri kisa digest (iki ayni etiketli imaj karismasin).
    Repo "org/ad" -> ustte gri org, altta ad: tek parca yazilinca bolunemeyip yandaki sutuna tasiyordu."""
    m = _IMAGE_NAME_RE.match(name)
    if not m:
        owner, slash, repo = name.partition("/")
        if slash and owner and repo and "/" not in repo:
            return f"{eh.muted(eh.esc(owner) + '/')}<br>{eh.esc(repo)}"
        return eh.esc(name)
    return f'{eh.esc(m.group(1))} {eh.muted(eh.esc(m.group(2)))}'


def _owner_cell(owners: Optional[str], alarm: bool = True) -> str:
    """Sorumlu sutunu: duz metin; acigi olan sorumlusuz kaynak sari kalin "atanmamış" (uyarilacak kisi yok)."""
    if owners == UNASSIGNED:
        return f'<b style="color:{eh.C["amber"]};">{UNASSIGNED}</b>' if alarm else eh.muted(UNASSIGNED, 13)
    return eh.esc(owners)


def _item_cols(track: bool) -> tuple:
    if track:
        return (("CVE", 21, "left"), ("Kaynak", 22, "left"), ("Sorumlu", 16, "left"), ("CVSS", 9, "left"),
                ("Yama", 12, "left"), ("Durum", 20, "left"))
    return (("CVE", 24, "left"), ("Kaynak", 34, "left"), ("CVSS", 10, "left"), ("Yama", 12, "left"),
            ("Durum", 20, "left"))


def _item_cells(r: OpenRow, track: bool) -> List[str]:
    item = r.item
    # Kimlik (CVE/GHSA...) tek parca: tire iceren CVE dar sutunda alt satira bolunmesin (white-space:nowrap).
    vuln = f'<b style="white-space:nowrap;">{eh.esc(r.vuln)}</b>'
    if item.kev:
        vuln += "<br>" + eh.pill("aktif istismar", eh.C["red"], eh.C["red_bg"])
    note = _packages_note(r)
    source = _name_html(r.source) + (f"<br>{eh.muted(note)}" if note else "")
    cvss = f'<span class="v">{item.cvss:.1f}</span>' if item.cvss is not None else "-"
    word = patch_word(item.fix_status)
    patch = f'<b class="y" style="color:{PATCH_COLORS[word]};">{word}</b>'
    if item.overdue:
        status = eh.pill(_status_text(item), eh.C["red"], eh.C["red_bg"])
    elif item.due_soon:
        status = eh.pill(_status_text(item), eh.C["amber"], eh.C["amber_bg"])
    else:
        status = eh.muted(eh.esc(_status_text(item)), 13)
    cells = [vuln, source, cvss, patch, status]
    if track:
        cells.insert(2, _owner_cell(r.owners))
    return cells


def _item_html(rows: List[OpenRow], track: bool) -> List[str]:
    return eh.table_rows(_item_cols(track), (_item_cells(r, track) for r in rows))


def _items_table(rows: List[OpenRow], html_rows: List[str], limit: int, track: bool,
                 attached: set[int]) -> List[str]:
    out = [eh.table(_item_cols(track), html_rows[:limit], stack=True)] if limit else []
    if len(rows) > limit:
        out.append(eh.row(eh.muted(eh.esc(_more_text(rows[limit:], attached)), 13), pad="6px 0 0 0"))
    return out


def _source_cols(track: bool) -> tuple:
    if track:
        return (("Kaynak", 34, "left"), ("Sorumlu", 24, "left"), ("Açık", 20, "right"), ("Yeni", 11, "right"),
                ("Kapanan", 11, "right"))
    return (("Kaynak", 52, "left"), ("Açık", 16, "right"), ("Yeni", 16, "right"), ("Kapanan", 16, "right"))


def _source_cells(r: Dict[str, Any], track: bool) -> List[str]:
    def num(value: int, strong: bool = False, color: Optional[str] = None) -> str:
        if color:  # renkli sutun (Kapanan = yesil): sifirken de ayni renk, yalniz kalin degil
            return f'<b style="color:{color};">{value}</b>' if value else f'<span style="color:{color};">{value}</span>'
        if not value:
            return f'<span style="color:{eh.C["muted"]};">{value}</span>'
        return f"<b>{value}</b>" if strong else str(value)

    note = _source_note(r)
    name = _name_html(r["name"]) + (f"<br>{eh.muted(eh.esc(note), 12)}" if note else "")
    opened = num(r["open"], strong=True)
    if r["overdue"]:
        opened += f' <span style="color:{eh.C["red"]};font-size:12px;white-space:nowrap;">({r["overdue"]} gecikmiş)</span>'
    cells = [name, opened, num(r["new"]), num(r["closed"], color=eh.C["green"])]
    if track:
        cells.insert(1, _owner_cell(r["owners"], alarm=bool(r["open"])))
    return cells


def _sources_table(rows: List[Dict[str, Any]], html_rows: List[str], limit: int, track: bool) -> List[str]:
    if not rows:
        return [eh.row(eh.muted("Taramaya dahil kaynak yok.", 14))]
    out = [eh.table(_source_cols(track), html_rows[:limit])] if limit else []
    if len(rows) > limit:
        out.append(eh.row(eh.muted(_more_sources_text(rows[limit:]), 13), pad="6px 0 0 0"))
    return out


def _size(parts: Sequence[str]) -> int:
    return sum(len(p.encode("utf-8")) for p in parts)


def _fit(parts: Sequence[str], budget: int) -> int:
    """`budget` bayta sigan satir sayisi (bastan)."""
    for n, part in enumerate(parts):
        budget -= len(part.encode("utf-8"))
        if budget < 0:
            return n
    return len(parts)


def _email_html(counts: Dict[str, Any], panel_url: Optional[str], tz_name: str,
                attachment_name: Optional[str], items: tuple[List[OpenRow], List[OpenRow]],
                attached: set[int]) -> tuple[str, BodyPlan]:
    """Masaustu Outlook dahil her istemcide ayni gorunen (tablo tabanli) gunluk ozet; bkz. core/email_html.py.
    Once satirsiz govde olculur, kalan pay sirayla acil aciklara, diger aciklara ve kaynaklara dagitilir."""
    track = owner_tracking(counts)
    item_html = [_item_html(rows, track) for rows in items]
    keys = [key for key in EMAIL_CATEGORY_ORDER if counts.get(key) is not None]
    sources = {key: _source_rows(counts, key) for key in keys}
    source_html = {key: eh.table_rows(_source_cols(track), (_source_cells(r, track) for r in sources[key][:SOURCE_LIST_MAX]))
                   for key in keys}

    def page(plan: BodyPlan) -> str:
        return _email_page(counts, panel_url, tz_name, attachment_name, plan, items, item_html, sources, source_html, attached)

    # Satirsiz sayfa en uzun "... daha" notlarini icerir. Tablo basliklarini ayrica hesaba kat.
    empty = BodyPlan(0, 0, dict.fromkeys(keys, 0))
    headers = [eh.table(_item_cols(track), [], stack=True) for rows in items if rows]
    headers += [eh.table(_source_cols(track), []) for rows in source_html.values() if rows]
    budget = HTML_MAX_BYTES - _size([page(empty), *headers])
    reserve = min(SOURCE_ROWS_RESERVE, sum(_size(html) for html in source_html.values()))
    urgent = _fit(item_html[0], budget - reserve)
    budget -= _size(item_html[0][:urgent])
    others = _fit(item_html[1], budget - reserve) if urgent == len(items[0]) else 0
    budget -= _size(item_html[1][:others])
    shown = {}
    for n, key in enumerate(keys):
        # Uzun repo listesi sunucu ve imaj satirlarini disarida birakmasin.
        later = sum(min(_size(source_html[k]), SOURCE_ROWS_RESERVE // len(keys)) for k in keys[n + 1:])
        shown[key] = _fit(source_html[key], budget - later)
        budget -= _size(source_html[key][:shown[key]])
    plan = BodyPlan(urgent, others, shown)
    return page(plan), plan


def _email_page(counts: Dict[str, Any], panel_url: Optional[str], tz_name: str, attachment_name: Optional[str],
                plan: BodyPlan, items: tuple[List[OpenRow], List[OpenRow]], item_html: List[List[str]],
                sources: Dict[str, List[Dict[str, Any]]], source_html: Dict[str, List[str]], attached: set[int]) -> str:
    track = owner_tracking(counts)
    urgent, others = items
    t = totals(counts)
    now = counts.get("now")
    when = f"{fmt_time(now, tz_name)} ({tz_label(tz_name)})" if now is not None else ""
    sub = " · ".join(p for p in (when, _period_text(counts),
                                 _scope_short(counts.get("scope", "all"), bool(counts.get("owner_scope")),
                                              counts.get("min_cvss", HIGH_CVSS_MIN))) if p)
    c = eh.C
    # Sifirken notr (2026-12-15): yesil 0, yanindaki hep yesil "Kapanan" gibi basari sayisi sanildi.
    late_color, late_bg = (c["red"], c["red_bg"]) if t["overdue"] else (c["text"], c["head"])
    rows: List[str] = [
        eh.row(eh.muted(eh.esc(sub), 13), pad="0 0 14px 0"),
        eh.stat_cards([
            ("Süresi geçmiş", t["overdue"], late_color, late_bg),
            ("Açık", t["open"], c["text"], c["head"]),
            ("Yeni", t["new"], c["amber"] if t["new"] else c["text"], c["amber_bg"] if t["new"] else c["head"]),
            ("Kapanan", t["closed"], c["green"], c["green_bg"]),  # iyi haber: sifirken de yesil
        ]),
        eh.row("<br>".join(eh.esc(s) for s in _status_lines(counts)), pad="12px 0 0 0"),
        eh.heading("Acil kapatılması gerekenler"),
        *(_items_table(urgent, item_html[0], plan.urgent, track, attached) if urgent else
          [eh.callout("Acil kapatılması gereken açık yok.", c["green"], c["green_bg"])]),
    ]
    if others:
        rows += [eh.heading("Diğer açıklar"),
                 *_items_table(others, item_html[1], plan.others, track, attached)]
    for key, srows in sources.items():
        rows += [eh.heading(CATEGORY_LABELS[key], _category_meta(counts, key, tz_name)),
                 *_sources_table(srows, source_html[key], plan.sources[key], track)]
    warnings = _warnings(counts)
    if warnings:
        rows += [eh.spacer(20), eh.callout("<b>Dikkat</b><br>" + "<br>".join(eh.esc(w) for w in warnings),
                                           c["amber"], c["amber_bg"])]
    link = _panel_link(panel_url)
    notes = []
    if not (link and link.startswith(("http://", "https://"))):
        notes.append(eh.esc("Panel linki ayarlanmadı (panel → Bildirim ayarları → Panel adresi)."))
    if attachment_name:
        notes.append(f"{_attachment_label(items, attached)}: <b>{eh.esc(attachment_name)}</b>")
    notes.append(eh.esc(_sla_text(counts.get("sla_days"))) + ".")
    rows += eh.footer_rows(link=link, link_label="Panelde aç", notes=notes)
    preheader = f"{t['overdue']} süresi geçmiş · {t['open']} açık · {t['new']} yeni · {t['closed']} kapanan"
    return eh.document(rows, title="Günlük güvenlik özeti", preheader=preheader, header_title="Günlük güvenlik özeti")


def build_digest(
    counts: Dict[str, Any], as_of: Optional[dt.date] = None, panel_url: Optional[str] = None, *, tz_name: str = "UTC",
    attachment_name: Optional[str] = None,
) -> Dict[str, str]:
    """{'subject', 'body' (e-posta duz metin), 'html' (e-posta HTML), 'teams' (yalniz sayi)}."""
    now = counts.get("now")
    if as_of is None:
        as_of = (now.astimezone(_tz(tz_name)) if now is not None else dt.datetime.now(dt.timezone.utc)).date()
    items = open_rows(counts)
    attached: set[int] = set()
    if attachment_name:
        from core.digest_report import MAX_ROWS

        attached = {id(item) for _, _, item in attachment_open_rows(counts)[:MAX_ROWS]}
    page, plan = _email_html(counts, panel_url, tz_name, attachment_name, items, attached)
    return {"subject": digest_subject(counts, as_of),
            "body": _email_text(counts, panel_url, tz_name, attachment_name, plan, items, attached),
            "html": page,
            "teams": _teams_text(counts, panel_url, tz_name)}


# ---- ortak yardimci ----------------------------------------------------------------------------------------

def image_labels(session: Session, digests: List[str]) -> Dict[str, str]:
    """Digest -> okunur ad: once sunucuda calisan container'in imaj referansi (kesin), yoksa repodaki
    Dockerfile/compose referansi (yaklasik)."""
    labels: Dict[str, str] = {}
    if not digests:
        return labels
    for digest, ref in session.execute(
        select(ImageInstance.platform_digest, ImageInstance.image_ref)
        .where(ImageInstance.platform_digest.in_(digests)).order_by(ImageInstance.running.desc(), ImageInstance.id)
    ).all():
        labels.setdefault(digest, ref)
    missing = [d for d in digests if d not in labels]
    if missing:
        for digest, name in session.execute(
            select(RepoImageRef.platform_digest, RepoImageRef.image_name)
            .where(RepoImageRef.platform_digest.in_(missing), RepoImageRef.image_name.is_not(None))
            .order_by(RepoImageRef.is_current.desc(), RepoImageRef.id)
        ).all():
            labels.setdefault(digest, name)
    return labels
