"""R4: lockfile'siz manifest kisiti  ∩  advisory affected araligi.

Onayli yontem (V3-0 sonrasi): `univers` + aralik kesisimi + BELIRSIZSE
Needs Review. univers'te kesisim operatoru yoktur; kisit ve advisory
araliklari ARALIK LISTESINE (alt/ust sinir, dahil/haric) cevrilip univers'in
surum KARSILASTIRMASIYLA kesisim denenir -- aralik/surum karsilastirma
mantigini kendimiz yazmiyoruz (kural 3), yalnizca "iki aralik cakisiyor mu"
aritmetigi.

Sonuclar:
  overlap      -- cakisma KANITLANDI        -> POSSIBLY_AFFECTED (Needs Review)
  none         -- ayrik KANITLANDI          -> bulgu yok
  undetermined -- kisit/surum ayristirilamadi -> Needs Review (belirsiz; sessiz gecilmez)
Hicbir durumda VERIFIED uretilmez: manifest cozulmus surum degildir.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session
from univers.version_range import NpmVersionRange, PypiVersionRange
from univers.versions import PypiVersion, SemverVersion

from adapters.osv_scanner import NormalizedVulnerability
from core.finding_model import (
    FIX_UNKNOWN, MANIFEST_REASON_PREFIX as REASON_PREFIX, NEEDS_REVIEW, BuiltFinding, FixRecommendation, SeverityResult, compute_severity,
    ingest_lockfile_findings, normalize_name_for_ecosystem,
)
from core.manifest_parser import _normalize_pep440_spec
from core.repo_cycle import in_daily_scope
from core.models import DEFAULT_REF, Finding, ManifestDependency, ScanRun

LOG = logging.getLogger(__name__)

OVERLAP, NONE, UNDETERMINED = "overlap", "none", "undetermined"

_ECOSYSTEM_CLASSES = {
    "npm": (NpmVersionRange, SemverVersion),
    "PyPI": (PypiVersionRange, PypiVersion),
}

Interval = Tuple[Any, bool, Any, bool]  # (lo, lo_inclusive, hi, hi_inclusive); None = sinirsiz


class _Undetermined(Exception):
    pass


def _constraint_intervals(ecosystem: str, constraint: str) -> List[Interval]:
    range_cls, _ = _ECOSYSTEM_CLASSES[ecosystem]
    constraint = constraint.strip()
    if constraint in ("", "*"):
        return [(None, True, None, True)]
    if ecosystem == "PyPI":
        norm = _normalize_pep440_spec(constraint)
        constraint = norm if norm is not None else constraint
    try:
        vr = range_cls.from_native(constraint)
    except Exception as exc:  # noqa: BLE001 - univers cesitli istisnalar firlatir
        raise _Undetermined(f"kisit ayristirilamadi: {constraint[:60]}") from exc
    if not vr.constraints or any(c.comparator == "*" for c in vr.constraints):
        return [(None, True, None, True)]
    intervals: List[Interval] = []
    lo: Optional[Tuple[Any, bool]] = None
    for c in sorted((c for c in vr.constraints if c.comparator not in ("!=",)), key=lambda c: c.version if c.version is not None else 0):
        comp = c.comparator
        if comp == "*":
            return [(None, True, None, True)]
        if comp == "=":
            intervals.append((c.version, True, c.version, True))
        elif comp in (">", ">="):
            lo = (c.version, comp == ">=")
        elif comp in ("<", "<="):
            if lo is None:
                intervals.append((None, True, c.version, comp == "<="))
            else:
                intervals.append((lo[0], lo[1], c.version, comp == "<="))
                lo = None
    if lo is not None:
        intervals.append((lo[0], lo[1], None, True))
    return intervals


def _advisory_intervals(ecosystem: str, affected: Dict[str, Any]) -> List[Interval]:
    _, version_cls = _ECOSYSTEM_CLASSES[ecosystem]
    intervals: List[Interval] = []
    try:
        for rng in affected.get("ranges", []) or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            lo: Any = None
            open_ = False
            for ev in rng.get("events", []) or []:
                if "introduced" in ev:
                    lo = None if ev["introduced"] in ("0", "0.0.0") else version_cls(ev["introduced"])
                    open_ = True
                elif "fixed" in ev and open_:
                    intervals.append((lo, True, version_cls(ev["fixed"]), False))
                    open_ = False
                elif "last_affected" in ev and open_:
                    intervals.append((lo, True, version_cls(ev["last_affected"]), True))
                    open_ = False
            if open_:
                intervals.append((lo, True, None, True))
        for v in affected.get("versions", []) or []:
            pv = version_cls(v)
            intervals.append((pv, True, pv, True))
    except Exception as exc:  # noqa: BLE001
        raise _Undetermined("advisory araligi ayristirilamadi") from exc
    return intervals


def _intersects(a: Interval, b: Interval) -> bool:
    a_lo, a_li, a_hi, a_hi_inc = a
    b_lo, b_li, b_hi, b_hi_inc = b

    def before(hi, hi_inc, lo, lo_inc) -> bool:  # [.., hi] tamamen [lo, ..]'den once mi?
        if hi is None or lo is None:
            return False
        if hi < lo:
            return True
        return hi == lo and not (hi_inc and lo_inc)

    return not (before(a_hi, a_hi_inc, b_lo, b_li) or before(b_hi, b_hi_inc, a_lo, a_li))


def constraint_overlap(ecosystem: str, constraint: str, affected: Dict[str, Any]) -> str:
    """Saf fonksiyon: OVERLAP | NONE | UNDETERMINED."""
    if ecosystem not in _ECOSYSTEM_CLASSES:
        return UNDETERMINED
    try:
        c_ints = _constraint_intervals(ecosystem, constraint)
        a_ints = _advisory_intervals(ecosystem, affected)
    except _Undetermined:
        return UNDETERMINED
    if not a_ints:
        return UNDETERMINED  # advisory'de kullanilabilir aralik yok (ör. yalnizca git araliklari)
    try:
        return OVERLAP if any(_intersects(c, a) for c in c_ints for a in a_ints) else NONE
    except TypeError:
        return UNDETERMINED


# --- DB / calistirma ----------------------------------------------------------

def _iter_osv_records(zip_path: Path, wanted_names: Set[str], ecosystem: str) -> Iterator[Dict[str, Any]]:
    """Offline DB zip'ini akis halinde okur; yalniz istenen paketleri etkileyen,
    geri cekilmemis (withdrawn degil) kayitlari verir."""
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            if not info.filename.endswith(".json") or info.file_size > 20 * 1024 * 1024:
                continue
            try:
                rec = json.loads(z.read(info))
            except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
                continue
            if rec.get("withdrawn"):
                continue
            for aff in rec.get("affected", []) or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") == ecosystem and normalize_name_for_ecosystem(ecosystem, pkg.get("name", "")) in wanted_names:
                    yield rec
                    break


def _purl(ecosystem: str, name: str) -> str:
    import urllib.parse
    t = {"npm": "npm", "PyPI": "pypi"}[ecosystem]
    n = normalize_name_for_ecosystem(ecosystem, name) if ecosystem == "PyPI" else name
    return f"pkg:{t}/{urllib.parse.quote(n, safe='/@')}"


@dataclass
class ManifestMatchStats:
    manifests: int = 0
    dependencies: int = 0
    overlap: int = 0
    undetermined: int = 0
    findings_created: int = 0
    resolved: int = 0
    reopened: int = 0


def run_manifest_match(session: Session, db_cache_dir: Path, db_is_fresh: bool, *,
                       parent_id: int | None = None) -> Tuple[ScanRun, ManifestMatchStats]:
    """Tum guncel manifest bagimliliklarini offline OSV DB'sine karsi aralik
    kesisimiyle eslestirir; (repo, ref, manifest) bazinda ingest eder.
    DB bayatsa 'needs_review' ile ingest edilir -> hicbir bulgu RESOLVED olmaz."""
    run = ScanRun(run_type="daily_match", scanner_name="manifest-range", status="success")
    # A combined cycle persists only its parent. The transient run carries the engine result.
    if parent_id is None:
        session.add(run)
        session.flush()
        parent_id = run.id
    stats = ManifestMatchStats()

    deps = session.execute(select(ManifestDependency).where(
        ManifestDependency.is_current.is_(True), in_daily_scope(ManifestDependency))).scalars().all()
    stats.dependencies = len(deps)
    by_eco: Dict[str, List[ManifestDependency]] = {}
    for d in deps:
        by_eco.setdefault(d.ecosystem, []).append(d)

    # (repo, ref, manifest) -> BuiltFinding listesi (bos liste = bilinen manifest, bulgu yok)
    per_manifest: Dict[Tuple[int, str, str], List[BuiltFinding]] = {(d.repo_id, d.ref, d.manifest_path): [] for d in deps}
    failed = False
    for ecosystem, eco_deps in by_eco.items():
        zip_path = db_cache_dir / "osv-scalibr" / ecosystem / "all.zip"
        if ecosystem not in _ECOSYSTEM_CLASSES or not zip_path.is_file():
            failed = True
            LOG.warning("Manifest eslestirme: %s DB'si yok/desteklenmiyor", ecosystem)
            continue
        wanted: Dict[str, List[ManifestDependency]] = {}
        for d in eco_deps:
            wanted.setdefault(normalize_name_for_ecosystem(ecosystem, d.name), []).append(d)
        try:
            for rec in _iter_osv_records(zip_path, set(wanted), ecosystem):
                for aff in rec.get("affected", []) or []:
                    pkg = aff.get("package") or {}
                    key = normalize_name_for_ecosystem(ecosystem, pkg.get("name", ""))
                    if pkg.get("ecosystem") != ecosystem or key not in wanted:
                        continue
                    for dep in wanted[key]:
                        verdict = constraint_overlap(ecosystem, dep.version_constraint, aff)
                        if verdict == NONE:
                            continue
                        if verdict == OVERLAP:
                            stats.overlap += 1
                        else:
                            stats.undetermined += 1
                        per_manifest[(dep.repo_id, dep.ref, dep.manifest_path)].append(
                            _build_finding(dep, rec, verdict)
                        )
        except (zipfile.BadZipFile, OSError) as exc:
            failed = True
            LOG.warning("Manifest eslestirme: %s DB'si okunamadi: %s", ecosystem, exc)

    # Onceden manifest bulgusu olup artik aday OLMAYAN manifest'ler (lockfile eklendi/silindi):
    # bos built ile ingest -> (guvenliyse) RESOLVED.
    known_paths = {(f.repo_id, f.ref, f.lockfile_path) for f in session.execute(
        select(Finding).where(in_daily_scope(Finding), Finding.needs_review_reason.like(f"{REASON_PREFIX}%"))).scalars().all()}
    for key in known_paths:
        per_manifest.setdefault(key, [])

    ingest_status = "success" if (db_is_fresh and not failed) else "needs_review"
    for (repo_id, ref, path), built in per_manifest.items():
        # ayni (paket, kisit, advisory) tekrarlarini ele
        unique = {(b.purl, b.version, b.canonical_vulnerability_id): b for b in built}
        for b in unique.values():
            b.lockfile_path = path
        s, created = ingest_lockfile_findings(
            session, repo_id, path, parent_id, ingest_status, list(unique.values()), False, ref=ref, manifest=True,
        )
        stats.findings_created += s["created"]
        stats.resolved += s["resolved"]
        stats.reopened += s["reopened"]
    stats.manifests = len(per_manifest)
    run.status = "success" if not failed else "needs_review"
    run.details = {"manifests": stats.manifests, "dependencies": stats.dependencies, "overlap": stats.overlap,
                   "undetermined": stats.undetermined, "created": stats.findings_created, "resolved": stats.resolved,
                   "reopened": stats.reopened, "db_fresh": db_is_fresh}
    run.finished_at = dt.datetime.now(dt.timezone.utc)
    return run, stats


def _build_finding(dep: ManifestDependency, rec: Dict[str, Any], verdict: str) -> BuiltFinding:
    sev_vector = next((s.get("score") for s in rec.get("severity", []) or [] if s.get("type") == "CVSS_V3"), None)
    vuln = NormalizedVulnerability(
        canonical_id=rec.get("id", ""), aliases=list(rec.get("aliases", []) or []), summary=rec.get("summary", ""),
        severity_cvss_vector=sev_vector,
        database_specific_severity=(rec.get("database_specific") or {}).get("severity"), raw=rec,
    )
    severity: SeverityResult = compute_severity(vuln)
    reason = f"{REASON_PREFIX}:{'overlap' if verdict == OVERLAP else 'undetermined'}"
    return BuiltFinding(
        repo_id=dep.repo_id, lockfile_path=dep.manifest_path, ecosystem=dep.ecosystem, purl=_purl(dep.ecosystem, dep.name),
        package_name=dep.name, version=dep.version_constraint[:200], scope=dep.scope, relation="direct",
        canonical_vulnerability_id=vuln.canonical_id, aliases=vuln.aliases, severity=severity,
        fix=FixRecommendation(FIX_UNKNOWN), verification_status=NEEDS_REVIEW, needs_review_reason=reason,
        raw_vulnerability=rec,
    )
