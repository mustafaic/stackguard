"""Varlik bulgusu modeli (imaj V3-2 D5 + host V3-3 S6): vendor `Status` -> fix_status esleme, upsert +
lifecycle (RESOLVED kurallari), KEV/EPSS zenginlestirme. Imaj (`ImageFinding`, anahtar `image_digest`) ve
host (`HostFinding`, anahtar `host_id`) AYNI genel fonksiyonlari kullanir. DB'ye yazan fonksiyonlar
SADECE `session` kullanir; ag/dosya yok.

Lifecycle kurallari (repo `ingest_lockfile_findings` ile AYNI ilke):
  * Bir varligin acik bulgusu yalnizca `scan_ok=True` (envanter okundu + eslestirme basarili + advisory DB
    taze + sanity gate gecti) ise ve son taramada GORUNMUYORSA RESOLVED olur.
  * Hata/bos/zehirlenmis/bayat durumda HICBIR bulgu kapanmaz.
  * A3: bir bulgu yalniz onu bildirmis MOTORLARIN HEPSI bu taramada basariliysa kapanir (kapatilan ya da
    bozulan ikinci motorun bulgulari acik kalir).
  * Imaj artik hicbir kaynak tarafindan kullanilmiyorsa (core/image_usage.py) bulgular RESOLVED:
    hostta calisirken gorulmus imaj `IMAGE_NOT_RUNNING`, yalniz repo kaynakli imaj `IMAGE_NOT_REFERENCED`,
    admin'in sildigi sunucunun imaji `HOST_REMOVED`.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple, Type

from sqlalchemy import select
from sqlalchemy.orm import Session

from adapters.trivy_image import ParsedVuln
from core.engine_union import same_vulnerability
from core.enrichment import _chunks, compute_enrichment, cve_ids_for
from core.settings_store import kev_alert_cutoff
from core.sbom_dialect import strip_epoch
from core.models import EpssScore, HostFinding, HostFindingEvent, ImageFinding, ImageFindingEvent, KevEntry

FIX_PATCH_AVAILABLE = "PATCH_AVAILABLE"
FIX_NO_FIX_YET = "NO_FIX_YET"
FIX_WONT_FIX = "WONT_FIX"
FIX_UNKNOWN = "FIX_UNKNOWN"
# Acik bulgu icin yama sonradan yayimlandi (fix_status -> PATCH_AVAILABLE gecisi).
EVENT_FIX_AVAILABLE = "FIX_AVAILABLE"

STATUS_OPEN = "OPEN"
STATUS_REOPENED = "REOPENED"
STATUS_RESOLVED = "RESOLVED"
OPEN_LIKE = ("OPEN", "REOPENED", "IN_PROGRESS")

REASON_NOT_PRESENT = "not_present_in_latest_successful_scan"
REASON_IMAGE_NOT_REFERENCED = "IMAGE_NOT_REFERENCED"
REASON_IMAGE_NOT_RUNNING = "IMAGE_NOT_RUNNING"
REASON_HOST_REMOVED = "HOST_REMOVED"
_UNUSED_REASONS = (REASON_IMAGE_NOT_REFERENCED, REASON_IMAGE_NOT_RUNNING, REASON_HOST_REMOVED)

NOTE_FIX_REQUIRES_ESM = "fix_requires_esm"

# Trivy `Status` -> bizim fix_status. Dogrulandi: Debian cikti sozlugu
# {affected, will_not_fix, fixed}; RHEL ek olarak {fix_deferred, under_investigation,
# end_of_life} (V3-0 spike, UBI 8.4).
_NO_FIX_STATUSES = {"affected", "fix_deferred", "under_investigation", "end_of_life"}
_ESM_RE = re.compile(r"(?:\+|~)esm\d+", re.IGNORECASE)

FixFn = Callable[[ParsedVuln], Tuple[str, Optional[str], Optional[str]]]


def fix_for(vendor_status: Optional[str], fixed_version: Optional[str]) -> Tuple[str, Optional[str]]:
    """Dönen: (fix_status, fix_version). `fixed` + surum -> PATCH_AVAILABLE. Vendor 'duzeltme
    yok/ertelendi/EOL' -> NO_FIX_YET; 'will_not_fix' -> WONT_FIX. Statu bilinmiyorsa YALNIZ
    FixedVersion varsa PATCH_AVAILABLE, yoksa FIX_UNKNOWN (tahmin yurutulmez)."""
    if vendor_status == "will_not_fix":
        return FIX_WONT_FIX, None
    if vendor_status in _NO_FIX_STATUSES:
        return FIX_NO_FIX_YET, None
    if fixed_version:
        return FIX_PATCH_AVAILABLE, fixed_version
    return FIX_UNKNOWN, None


def default_fix_fn(v: ParsedVuln) -> Tuple[str, Optional[str], Optional[str]]:
    status, version = fix_for(v.vendor_status, v.fixed_version)
    return status, version, v.note


def host_fix_fn(os_id: Optional[str]) -> FixFn:
    """S4: vendor duzeltmesi ERISILEMEYEN depoda ise (Ubuntu ESM/Pro: surum `+esmN`) PATCH_AVAILABLE
    GOSTERILMEZ -> NO_FIX_YET + `fix_requires_esm` notu (gercek yamaya abonelik gerekir)."""

    def fn(v: ParsedVuln) -> Tuple[str, Optional[str], Optional[str]]:
        status, version = fix_for(v.vendor_status, v.fixed_version)
        if os_id == "ubuntu" and status == FIX_PATCH_AVAILABLE and version and _ESM_RE.search(version):
            return FIX_NO_FIX_YET, None, NOTE_FIX_REQUIRES_ESM
        return status, version, v.note

    return fn


@dataclass
class IngestStats:
    created: int = 0
    updated: int = 0
    resolved: int = 0
    reopened: int = 0


def engine_conflict(v: ParsedVuln, fix_fn: FixFn) -> Optional[str]:
    """Iki motor ayni zafiyette YAMA VAR MI ya da hangi surum konusunda ayrisiyorsa kisa aciklama.
    "Henuz yok / duzeltilmeyecek / bilinmiyor" farki eyleme donusmez, celiski sayilmaz (gercek Debian 12'de
    isaretlenen 104 kaydin tamami buydu)."""
    if v.other_engine is None:
        return None
    mine = fix_fn(v)[:2]
    other = fix_fn(replace(v, vendor_status=v.other_status, fixed_version=v.other_fixed, note=None))[:2]
    patched = (mine[0] == FIX_PATCH_AVAILABLE, other[0] == FIX_PATCH_AVAILABLE)
    if patched == (False, False):
        return None
    if patched == (True, True) and (mine[1] or "").removeprefix("0:") == (other[1] or "").removeprefix("0:"):
        return None
    return f"{v.other_engine}: {other[0]} {other[1] or ''}".strip()[:300]


Group = Tuple[str, ...]
GroupFn = Callable[[Any], Group]


def _image_group(item: Any) -> Group:
    """`ParsedVuln` ve `ImageFinding` icin ortak: (paket anahtari, epoch'suz surum)."""
    return item.pkg_key, strip_epoch(item.version)


def ingest_asset_findings(
    session: Session, model: Type[Any], event_model: Type[Any], asset_col: str, asset_value: Any, scan_run_id: int,
    scan_ok: bool, vulns: List[ParsedVuln], is_baseline: bool, fix_fn: FixFn = default_fix_fn,
    engines_ok: Optional[Set[str]] = None, group_vuln: GroupFn = _image_group, group_row: GroupFn = _image_group,
    extra_fields: Optional[Callable[[ParsedVuln], Dict[str, Any]]] = None, protected: Iterable[str] = (),
) -> Tuple[IngestStats, List[Any]]:
    """Bulgu anahtari = (grup, zafiyet kimligi). `engines_ok`: bu taramada saglikli calisan motorlar.
    `protected`: bu taramada degerlendirilemeyen kaynak paketler (bulgulari KAPANMAZ)."""
    now = dt.datetime.now(dt.timezone.utc)
    ok_engines = {"trivy"} if engines_ok is None else set(engines_ok)
    stats = IngestStats()
    created: List[Any] = []
    existing_rows = session.execute(select(model).where(getattr(model, asset_col) == asset_value)).scalars().all()
    by_key: Dict[Tuple[Group, str], Any] = {}
    by_group: Dict[Group, List[Any]] = {}
    for f in existing_rows:
        by_key[(group_row(f), f.canonical_vulnerability_id)] = f
        by_group.setdefault(group_row(f), []).append(f)
    seen_rows: Set[int] = set()

    # Once birebir anahtarlar: es anlamli kimlikle eslesen kayit baska bir kaydin satirini kapmasin.
    for v in sorted(vulns, key=lambda item: (group_vuln(item), item.vuln_id) not in by_key):
        group = group_vuln(v)
        row = by_key.get((group, v.vuln_id))
        if row is None:  # motor degisiminde ayni zafiyet baska kimlikle gelebilir (CVE <-> GHSA)
            row = next((f for f in by_group.get(group, []) if f.id not in seen_rows and same_vulnerability(
                f.canonical_vulnerability_id, f.aliases, v.vuln_id, v.aliases)), None)
        fix_status, fix_version, fix_note = fix_fn(v)
        conflict = engine_conflict(v, fix_fn)
        extra = extra_fields(v) if extra_fields else {}
        if row is None:
            fields = dict(
                pkg_key=v.pkg_key, pkg_class=v.pkg_class, pkg_type=v.pkg_type, package_name=v.package_name, version=v.version,
                purl=v.purl,
            )
            fields.update(extra)
            row = model(
                **{asset_col: asset_value}, **fields, canonical_vulnerability_id=v.vuln_id, aliases=v.aliases,
                severity_label=v.severity_label, severity_cvss_score=v.cvss_score, severity_cvss_vector=v.cvss_vector,
                severity_source=v.cvss_source, data_source=v.data_source, vendor_status=v.vendor_status,
                fix_status=fix_status, fix_version=fix_version, fix_note=fix_note, engines=sorted(v.engines),
                engine_conflict=conflict, lifecycle_status=STATUS_OPEN, baseline=is_baseline, first_seen_at=now,
                last_seen_at=now, last_scan_run_id=scan_run_id,
            )
            session.add(row)
            session.flush()
            session.add(event_model(
                finding_id=row.id, event_type="CREATED", to_status=STATUS_OPEN,
                reason="baseline" if is_baseline else "new_finding", scan_run_id=scan_run_id,
            ))
            by_key[(group, v.vuln_id)] = row
            by_group.setdefault(group, []).append(row)
            seen_rows.add(row.id)
            stats.created += 1
            created.append(row)
            continue
        seen_rows.add(row.id)
        for name, value in extra.items():
            setattr(row, name, value)
        row.last_seen_at = now
        row.last_scan_run_id = scan_run_id
        row.severity_label, row.severity_cvss_score = v.severity_label, v.cvss_score
        row.severity_cvss_vector, row.severity_source = v.cvss_vector, v.cvss_source
        row.data_source, row.vendor_status = v.data_source, v.vendor_status
        row.aliases = [a for a in dict.fromkeys([v.vuln_id, *v.aliases]) if a != row.canonical_vulnerability_id]
        if fix_status == FIX_PATCH_AVAILABLE and row.fix_status != FIX_PATCH_AVAILABLE:
            # "Yama yayimlandi" (2026-12-06): bkz. core/finding_model.py EVENT_FIX_AVAILABLE.
            session.add(event_model(finding_id=row.id, event_type=EVENT_FIX_AVAILABLE, reason=row.fix_status))
        row.fix_status, row.fix_version, row.fix_note = fix_status, fix_version, fix_note
        # Bu taramada calisamayan motorun atfi korunur; calisip artik bildirmeyen motorunki dusurulur.
        row.engines = sorted(set(v.engines) | (set(row.engines or []) - ok_engines))
        row.engine_conflict = conflict
        if row.lifecycle_status == STATUS_RESOLVED:
            session.add(event_model(
                finding_id=row.id, event_type="REOPENED", from_status=STATUS_RESOLVED, to_status=STATUS_REOPENED,
                reason="seen_again", scan_run_id=scan_run_id,
            ))
            row.lifecycle_status, row.resolved_at, row.resolved_reason = STATUS_REOPENED, None, None
            stats.reopened += 1
        else:
            stats.updated += 1

    if scan_ok:
        keep = set(protected)
        for row in by_key.values():
            if row.id in seen_rows or row.lifecycle_status not in OPEN_LIKE:
                continue
            if not set(row.engines or ["trivy"]) <= ok_engines or getattr(row, "source_package", None) in keep:
                continue
            session.add(event_model(
                finding_id=row.id, event_type="RESOLVED", from_status=row.lifecycle_status, to_status=STATUS_RESOLVED,
                reason=REASON_NOT_PRESENT, scan_run_id=scan_run_id,
            ))
            row.lifecycle_status, row.resolved_at, row.resolved_reason = STATUS_RESOLVED, now, REASON_NOT_PRESENT
            row.last_scan_run_id = scan_run_id
            seen_rows.add(row.id)
            stats.resolved += 1
    return stats, created


def ingest_image_findings(
    session: Session, digest: str, scan_run_id: int, scan_ok: bool, vulns: List[ParsedVuln], is_baseline: bool,
    fix_fn: FixFn = default_fix_fn, engines_ok: Optional[Set[str]] = None,
) -> Tuple[IngestStats, List[ImageFinding]]:
    return ingest_asset_findings(
        session, ImageFinding, ImageFindingEvent, "image_digest", digest, scan_run_id, scan_ok, vulns, is_baseline,
        fix_fn=fix_fn, engines_ok=engines_ok,
    )


def _host_group(item: Any) -> Group:
    return (item.source_package or item.package_name,)


def ingest_host_findings(
    session: Session, host_id: int, scan_run_id: int, scan_ok: bool, vulns: List[ParsedVuln], is_baseline: bool,
    fix_fn: FixFn, engines_ok: Set[str], protected: Iterable[str] = (),
) -> Tuple[IngestStats, List[HostFinding]]:
    """S6: anahtar (host, zafiyet, KAYNAK paket). `vulns` kaynak pakete gore gruplanmis olmalidir."""

    def extra(v: ParsedVuln) -> Dict[str, Any]:
        source = v.source_package or v.package_name
        return {
            "source_package": source, "pkg_key": v.pkg_key, "package_name": v.package_name, "version": v.version,
            "binary_packages": [{"name": n[:300], "version": ver[:200]} for n, ver in v.binaries][:100],
        }

    return ingest_asset_findings(
        session, HostFinding, HostFindingEvent, "host_id", host_id, scan_run_id, scan_ok, vulns, is_baseline,
        fix_fn=fix_fn, engines_ok=engines_ok, group_vuln=_host_group, group_row=_host_group, extra_fields=extra,
        protected=protected,
    )


def _close(session: Session, row: ImageFinding, reason: str, now: dt.datetime) -> None:
    session.add(ImageFindingEvent(
        finding_id=row.id, event_type="RESOLVED", from_status=row.lifecycle_status, to_status=STATUS_RESOLVED, reason=reason,
    ))
    row.lifecycle_status, row.resolved_at, row.resolved_reason = STATUS_RESOLVED, now, reason


def resolve_unreferenced(
    session: Session, referenced_digests: Iterable[str], collection_ok: bool, ran_on_host: Iterable[str] = (),
) -> int:
    """Kullanimda olmayan digest'lerin ACIK bulgularini kapatir -- YALNIZ referans toplama basariliysa
    (`collection_ok`). `ran_on_host` icindeki digest `IMAGE_NOT_RUNNING` ile kapanir. Donen: kapatilan sayi."""
    if not collection_ok:
        return 0
    keep, ran = set(referenced_digests), set(ran_on_host)
    now = dt.datetime.now(dt.timezone.utc)
    rows = session.execute(select(ImageFinding).where(ImageFinding.lifecycle_status.in_(OPEN_LIKE))).scalars().all()
    closed = 0
    for row in rows:
        if row.image_digest in keep:
            continue
        _close(session, row, REASON_IMAGE_NOT_RUNNING if row.image_digest in ran else REASON_IMAGE_NOT_REFERENCED, now)
        closed += 1
    return closed


def resolve_for_removed_host(session: Session, orphaned_digests: Iterable[str]) -> int:
    """Sunucu admin tarafindan silindi: baska hicbir yerde kullanilmayan imajlarinin bulgulari kapanir."""
    digests = list(set(orphaned_digests))
    if not digests:
        return 0
    now = dt.datetime.now(dt.timezone.utc)
    rows = session.execute(select(ImageFinding).where(
        ImageFinding.lifecycle_status.in_(OPEN_LIKE), ImageFinding.image_digest.in_(digests))).scalars().all()
    for row in rows:
        _close(session, row, REASON_HOST_REMOVED, now)
    return len(rows)


def reopen_referenced(session: Session, referenced_digests: Iterable[str]) -> int:
    """Kullanilmadigi icin kapanmis bulgunun digest'i yeniden kullanilmaya baslarsa (or. tag eski digest'e
    doner, imaj tekrar deploy edilir) bulgu REOPENED olur."""
    keep = set(referenced_digests)
    if not keep:
        return 0
    rows = session.execute(
        select(ImageFinding).where(
            ImageFinding.lifecycle_status == STATUS_RESOLVED,
            ImageFinding.resolved_reason.in_(_UNUSED_REASONS),
            ImageFinding.image_digest.in_(list(keep)),
        )
    ).scalars().all()
    for row in rows:
        session.add(ImageFindingEvent(
            finding_id=row.id, event_type="REOPENED", from_status=STATUS_RESOLVED, to_status=STATUS_REOPENED,
            reason="image_referenced_again",
        ))
        row.lifecycle_status, row.resolved_at, row.resolved_reason = STATUS_REOPENED, None, None
    return len(rows)


def enrich_asset_findings(session: Session, model: Type[Any], event_model: Type[Any]) -> Dict[str, int]:
    """KEV/EPSS (core/enrichment ile AYNI mantik, canonical + aliases icindeki CVE'ler)."""
    findings = session.execute(select(model).where(model.lifecycle_status != STATUS_RESOLVED)).scalars().all()
    per: Dict[int, Set[str]] = {f.id: cve_ids_for(f.canonical_vulnerability_id, f.aliases) for f in findings}
    all_ids = sorted({c for s in per.values() for c in s})
    kev: Dict[str, Optional[dt.date]] = {}
    epss: Dict[str, Tuple[float, float]] = {}
    for chunk in _chunks(all_ids):
        for cve, added in session.execute(select(KevEntry.cve_id, KevEntry.date_added).where(KevEntry.cve_id.in_(chunk))).all():
            kev[cve.upper()] = added
        for cve, score, pct in session.execute(
            select(EpssScore.cve_id, EpssScore.score, EpssScore.percentile).where(EpssScore.cve_id.in_(chunk))
        ).all():
            epss[cve.upper()] = (float(score), float(pct))
    changed = flipped = 0
    for f in findings:
        is_kev, kev_date, score, pct = compute_enrichment(per[f.id], kev, epss)
        new_epss = None if score is None else round(score, 5)
        new_pct = None if pct is None else round(pct, 5)
        cur_epss = None if f.epss_score is None else round(float(f.epss_score), 5)
        cur_pct = None if f.epss_percentile is None else round(float(f.epss_percentile), 5)
        if (f.kev, f.kev_added_date, cur_epss, cur_pct) == (is_kev, kev_date, new_epss, new_pct):
            continue
        if is_kev and not f.kev:
            if flipped == 0:
                kev_alert_cutoff(session)  # stored before the first event, as in core/enrichment.py
            flipped += 1
            session.add(event_model(finding_id=f.id, event_type="KEV_ADDED", reason="cisa_kev_catalog"))
        f.kev, f.kev_added_date, f.epss_score, f.epss_percentile = is_kev, kev_date, new_epss, new_pct
        changed += 1
    return {"examined": len(findings), "changed": changed, "kev_flipped": flipped}


def enrich_image_findings(session: Session) -> Dict[str, int]:
    return enrich_asset_findings(session, ImageFinding, ImageFindingEvent)
