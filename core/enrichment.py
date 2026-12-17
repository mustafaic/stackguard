"""KEV / EPSS zenginlestirmesi (V3-0 B1).

v2'de `kev_entries` / `epss_scores` tablolari dolduruluyordu ama HICBIR kod
bunlari `findings.kev/epss_*` kolonlarina baglamiyordu; varsayilan gorunum,
anlik kritik bildirim ve SLA "KEV"e bakiyordu ama kolon hep False kaliyordu.

Eslestirme CVE ile yapilir ama bulgunun canonical ID'si GHSA/GO-/RUSTSEC
olabilir; bu yuzden `canonical_id` + `aliases` icindeki TUM CVE kimlikleri
aranir. GHSA-only/CVE'siz bulgularin KEV/EPSS'i yoktur (bunlar CVE'ye
anahtarli kataloglardir) -- bu bir hata degil, dogal sinirdir.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.models import EpssScore, Finding, FindingEvent, KevEntry
from core.settings_store import kev_alert_cutoff

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CHUNK = 1000


def cve_ids_for(canonical_id: str, aliases: Optional[Iterable[str]]) -> Set[str]:
    ids = {canonical_id, *(aliases or [])}
    return {i.upper() for i in ids if i and _CVE_RE.match(i)}


def _chunks(items: Sequence[str]):
    for i in range(0, len(items), _CHUNK):
        yield items[i : i + _CHUNK]


def compute_enrichment(
    cve_ids: Set[str], kev: Dict[str, Optional[dt.date]], epss: Dict[str, Tuple[float, float]]
) -> Tuple[bool, Optional[dt.date], Optional[float], Optional[float]]:
    """Saf fonksiyon: (kev_mi, kev_ilk_eklenme_tarihi, epss_max, o_epss'in_percentile'i)."""
    kev_hits = [c for c in cve_ids if c in kev]
    is_kev = bool(kev_hits)
    dates = [kev[c] for c in kev_hits if kev[c] is not None]
    kev_date = min(dates) if dates else None
    scored = [(epss[c][0], epss[c][1]) for c in cve_ids if c in epss]
    if scored:
        best = max(scored)
        return is_kev, kev_date, best[0], best[1]
    return is_kev, kev_date, None, None


def enrich_findings(session: Session, finding_ids: Optional[List[int]] = None) -> Dict[str, int]:
    """`finding_ids` verilirse yalnizca onlari, yoksa RESOLVED olmayan HEPSINI
    zenginlestirir. KEV False->True donusumu `finding_events`'e 'KEV_ADDED'
    olarak yazilir (denetim izi). Donen: {'examined','changed','kev_flipped'}."""
    stmt = select(Finding)
    if finding_ids is not None:
        if not finding_ids:
            return {"examined": 0, "changed": 0, "kev_flipped": 0}
        stmt = stmt.where(Finding.id.in_(finding_ids))
    else:
        stmt = stmt.where(Finding.lifecycle_status != "RESOLVED")
    findings = session.execute(stmt).scalars().all()

    per_finding: Dict[int, Set[str]] = {f.id: cve_ids_for(f.canonical_vulnerability_id, f.aliases) for f in findings}
    all_ids = sorted({c for s in per_finding.values() for c in s})
    kev: Dict[str, Optional[dt.date]] = {}
    epss: Dict[str, Tuple[float, float]] = {}
    for chunk in _chunks(all_ids):
        for row in session.execute(select(KevEntry.cve_id, KevEntry.date_added).where(KevEntry.cve_id.in_(chunk))).all():
            kev[row[0].upper()] = row[1]
        for row in session.execute(
            select(EpssScore.cve_id, EpssScore.score, EpssScore.percentile).where(EpssScore.cve_id.in_(chunk))
        ).all():
            epss[row[0].upper()] = (float(row[1]), float(row[2]))

    changed = flipped = 0
    for f in findings:
        is_kev, kev_date, score, pct = compute_enrichment(per_finding[f.id], kev, epss)
        new_epss = None if score is None else round(score, 5)
        new_pct = None if pct is None else round(pct, 5)
        cur_epss = None if f.epss_score is None else round(float(f.epss_score), 5)
        cur_pct = None if f.epss_percentile is None else round(float(f.epss_percentile), 5)
        if (f.kev, f.kev_added_date, cur_epss, cur_pct) == (is_kev, kev_date, new_epss, new_pct):
            continue
        if is_kev and not f.kev:
            if flipped == 0:
                kev_alert_cutoff(session)
            flipped += 1
            session.add(FindingEvent(finding_id=f.id, event_type="KEV_ADDED", reason="cisa_kev_catalog"))
        f.kev, f.kev_added_date, f.epss_score, f.epss_percentile = is_kev, kev_date, new_epss, new_pct
        changed += 1
    return {"examined": len(findings), "changed": changed, "kev_flipped": flipped}
