"""Ozet ve kategori analiz sayfalarinin (repo / imaj / sunucu) ortak, SALT-OKUNUR sorgulari.

Uc bulgu tablosu (`findings`, `image_findings`, `host_findings`) ayni alan adlarini tasir; sayimlar SQL'de
yapilir (sunucu bulgulari on binlerce satir olabilir, Python'a cekilmez)."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Mapping, Optional

from sqlalchemy import Date, and_, case, cast, func, not_, or_, select
from sqlalchemy.orm import Session as DbSession

from app.chart_helpers import bar_percentages, daily_open_counts, donut_segments, trend_polyline_points
from app.i18n import N_
from core.config import load_settings
from core.finding_dedupe import (
    GROUP_FIELDS, OPEN_STATUSES, distinct_only, panel_clusters, repeats, shared_id_rows,
)
from core.view_policy import actionable_clause
from core.sla import DEFAULT_SLA_DAYS, local_date, zone

DISPLAY_TZ = load_settings().display_timezone

TREND_DAYS = 90
EPSS_HIGH = 0.10  # app/deps.py epss_badge ile ayni esik
SEVERITIES = ("critical", "high", "medium", "low", "none")
# Etiketler Turkce kaynak metindir; sablonlar `tr()` ile arayuz diline cevirir.
SEVERITY_LABELS = {"critical": N_("Kritik"), "high": N_("Yüksek"), "medium": N_("Orta"), "low": N_("Düşük"), "none": N_("Skor yok")}
SEVERITY_COLORS = {key: f"var(--sev-{key})" for key in SEVERITIES}
FIX_LABELS = {"patch_available": N_("Yama mevcut"), "no_fix_yet": N_("Henüz yama yok"), "unknown": N_("Durum bilinmiyor"), "other": N_("Diğer")}
FIX_COLORS = {
    "patch_available": "var(--success-text)", "no_fix_yet": "var(--chart-bar)",
    "unknown": "var(--neutral-text)", "other": "var(--sev-none)",
}
_FIX_BUCKETS = {
    "PATCH_AVAILABLE": "patch_available", "NO_FIX_YET": "no_fix_yet", "FIX_UNKNOWN": "unknown",
    "WONT_FIX": "other", "CONSTRAINT_BLOCKED": "other", "WORKAROUND": "other",
}


def severity_expr(model: Any) -> Any:
    score = model.severity_cvss_score
    return case((score >= 9.0, "critical"), (score >= 7.0, "high"), (score >= 4.0, "medium"),
                (score.is_not(None), "low"), else_="none")


def _open(model: Any, where: tuple) -> tuple:
    return (model.lifecycle_status.in_(OPEN_STATUSES), *where)


def overdue_clause(model: Any, sla_days: Mapping[str, int], today: dt.date) -> Any:
    """core.sla.compute_due_date + is_overdue ile AYNI kural: ilk gorulme gunu + hedef gun < bugun (yerel gun)."""
    seen = cast(func.timezone(getattr(zone(DISPLAY_TZ), "key", "UTC"), model.first_seen_at), Date)

    def older(tier: str) -> Any:
        return seen < today - dt.timedelta(days=sla_days.get(tier, DEFAULT_SLA_DAYS[tier]))

    score = model.severity_cvss_score
    kev = model.kev.is_(True)
    return or_(
        and_(kev, older("kev")),
        and_(not_(kev), score >= 9, older("cvss_9")),
        and_(not_(kev), score >= 7, score < 9, older("cvss_7")),
        and_(not_(kev), score >= 4, score < 7, older("cvss_4")),
        and_(not_(kev), or_(score.is_(None), score < 4), older("default")),
    )


def totals(db: DbSession, model: Any, sla_days: Mapping[str, int], *where: Any, today: Optional[dt.date] = None) -> Dict[str, Any]:
    """Acik bulgu ozeti: toplam, siddet dagilimi, KEV, EPSS, yama durumu, SLA. Ayni zafiyetin farkli kimlikli
    kayitlari bir kez sayilir (core/finding_dedupe.py); her sayi, bagli oldugu filtreli listenin satir sayisidir."""
    today = today or local_date(tz_name=DISPLAY_TZ)
    overdue = overdue_clause(model, sla_days, today)
    severity = severity_expr(model).label("severity")
    rows = db.execute(
        select(severity, model.fix_status, func.count(), func.count().filter(overdue), func.count().filter(model.kev.is_(True)),
               func.count().filter(model.epss_score >= EPSS_HIGH), func.count().filter(actionable_clause(model)))
        .select_from(model).where(*_open(model, where)).group_by(severity, model.fix_status)
    ).all()
    out: Dict[str, Any] = {
        "severity": {key: 0 for key in SEVERITIES}, "overdue_by_severity": {key: 0 for key in SEVERITIES},
        "open": 0, "overdue": 0, "kev": 0, "epss_high": 0, "actionable": 0, "fix": {key: 0 for key in FIX_LABELS},
    }
    for key, status, count, late, kev, epss, actionable in rows:
        out["severity"][key] += count
        out["overdue_by_severity"][key] += late
        out["open"] += count
        out["overdue"] += late
        out["kev"] += kev
        out["epss_high"] += epss
        out["actionable"] += actionable
        out["fix"][_FIX_BUCKETS.get(status, "unknown")] += count
    _drop_repeats(out, model, shared_id_rows(
        db, model, *_open(model, where), severity=severity_expr(model), late=overdue, epss=model.epss_score >= EPSS_HIGH,
        actionable=actionable_clause(model)))
    out["severity_pct"] = {k: round(v * 100 / (out["open"] or 1), 1) for k, v in out["severity"].items()}
    return out


def _drop_repeats(out: Dict[str, Any], model: Any, rows: List[Any]) -> None:
    patched = [r for r in rows if r.fix_status == "PATCH_AVAILABLE"]
    # The patch and SLA links filter before clustering. An excluded alias can
    # be the only link between two rows that both match the filter.
    out["patchable"] = out["fix"]["patch_available"] - len(repeats(model, patched))
    # A group is overdue when any member is (its deadline is the earliest one); an on-time alias can link
    # two overdue rows, so count from complete groups.
    out["overdue"] -= sum(max(0, sum(bool(f.late) for f in group) - 1) for group in panel_clusters(model, rows))
    for key, flagged in (("kev", [r for r in rows if r.kev]), ("epss_high", [r for r in rows if r.epss]),
                         ("actionable", [r for r in rows if r.actionable])):
        out[key] -= len(repeats(model, flagged))
    for members in panel_clusters(model, rows):
        rep, *duplicates = members
        for f in duplicates:
            out["severity"][f.severity] -= 1
        out["open"] -= len(duplicates)
        # The severity chart buckets the displayed findings. Assign a
        # cluster with an overdue member to the representative's bucket.
        for f in members:
            if f.late:
                out["overdue_by_severity"][f.severity] -= 1
        if any(f.late for f in members):
            out["overdue_by_severity"][rep.severity] += 1
        buckets = [_FIX_BUCKETS.get(f.fix_status, "unknown") for f in members]
        buckets.remove("patch_available" if "patch_available" in buckets else buckets[0])
        for bucket in buckets:  # bir kaydinin yamasi olan zafiyet "yamasi var" sayilir
            out["fix"][bucket] -= 1


CLOSED_WINDOW_DAYS = 30


def closed_totals(
    db: DbSession, model: Any, *where: Any, status: str = "RESOLVED", closed_at: Any = None,
    now: Optional[dt.datetime] = None,
) -> Dict[str, int]:
    """Ozet ekraninin "Kapatilan" sayilari: `status` durumundaki bulgu sayisi ve bunlardan son 30 gunde
    kapananlar. YALNIZ gercekten cozulenler sayilir (SCA/imaj/sunucu: RESOLVED + `resolved_at`; secret:
    ROTATED + `rotated_at`); FALSE_POSITIVE / ACCEPTED_RISK / NOT_AFFECTED cozum degildir, sayilmaz."""
    column = closed_at if closed_at is not None else model.resolved_at
    since = (now or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(days=CLOSED_WINDOW_DAYS)
    total, recent = db.execute(
        select(func.count(), func.count().filter(column >= since))
        .select_from(model).where(model.lifecycle_status == status, *where)
    ).one()
    if model in GROUP_FIELDS:
        rows = shared_id_rows(db, model, model.lifecycle_status == status, *where, recent=column >= since)
        total -= len(repeats(model, rows))
        recent -= len(repeats(model, [r for r in rows if r.recent]))
    return {"closed": total, "closed_30d": recent}


def donut(buckets: Mapping[str, int], colors: Mapping[str, str], labels: Mapping[str, str]) -> Dict[str, Any]:
    keys = [k for k in colors if buckets.get(k)]
    segments = donut_segments([buckets[k] for k in keys])
    rows = [
        {"label": labels[k], "value": buckets[k], "pct": s.pct, "color": colors[k], "dash_array": s.dash_array,
         "dash_offset": s.dash_offset}
        for k, s in zip(keys, segments)
    ]
    return {"rows": rows, "total": sum(buckets.values())}


def severity_donut(data: Mapping[str, Any]) -> Dict[str, Any]:
    return donut(data["severity"], SEVERITY_COLORS, SEVERITY_LABELS)


def fix_donut(data: Mapping[str, Any]) -> Dict[str, Any]:
    return donut(data["fix"], FIX_COLORS, FIX_LABELS)


def sla_rows(data: Mapping[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for key in SEVERITIES:
        total, late = data["severity"][key], data["overdue_by_severity"][key]
        if not total:
            continue
        rows.append({
            "label": SEVERITY_LABELS[key], "on_time": total - late, "overdue": late,
            "on_time_pct": round((total - late) * 100 / total, 1), "overdue_pct": round(late * 100 / total, 1),
        })
    return rows


def open_series(db: DbSession, model: Any, closed_column: Any, *where: Any, today: Optional[dt.date] = None) -> Dict[str, Any]:
    """Son 90 gunun gunluk acik bulgu sayisi. Elle kapatilanlar (FALSE_POSITIVE vb., kapanis tarihi yok) seriye
    hic girmez; boylece son nokta guncel acik sayiyla uyusur."""
    today = today or dt.datetime.now(dt.timezone.utc).date()
    start = today - dt.timedelta(days=TREND_DAYS - 1)
    first = cast(func.timezone("UTC", model.first_seen_at), Date)
    closed = cast(func.timezone("UTC", closed_column), Date)
    where = (or_(model.lifecycle_status.in_(OPEN_STATUSES), closed_column.is_not(None)), *where)
    if model in GROUP_FIELDS:
        where = (*where, distinct_only(db, model, *where))
    grouped = db.execute(
        select(first, closed, func.count()).select_from(model)
        .where(*where)
        .group_by(first, closed)
    ).all()
    values = daily_open_counts([(f, c) for f, c, _ in grouped], start, TREND_DAYS, weights=[n for _, _, n in grouped])
    return {"values": values, "start": start, "has_data": bool(grouped)}


def trend_chart(series: List[Dict[str, Any]], today: Optional[dt.date] = None) -> Dict[str, Any]:
    """`series`: [{label, css, color, data: open_series(...)}]. Tum seriler TEK sifir tabanli olcekte cizilir."""
    today = today or dt.datetime.now(dt.timezone.utc).date()
    start = today - dt.timedelta(days=TREND_DAYS - 1)
    peak = max((max(s["data"]["values"], default=0) for s in series), default=0)
    lines = [
        # "series": sablonda `line.values` sozluk metoduyla cakisirdi.
        {"label": s["label"], "css": s["css"], "color": s["color"], "series": s["data"]["values"],
         "latest": s["data"]["values"][-1] if s["data"]["values"] else 0,
         "points": trend_polyline_points(s["data"]["values"], peak=peak)}
        for s in series
    ]
    return {
        "lines": lines, "peak": peak, "has_data": any(s["data"]["has_data"] for s in series),
        "start_label": start.isoformat(), "mid_label": (start + dt.timedelta(days=TREND_DAYS // 2)).isoformat(),
        "end_label": today.isoformat(), "days": [(start + dt.timedelta(days=i)).isoformat() for i in range(TREND_DAYS)],
    }


def bars(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """[{label, count, href?}] -> genislik yuzdesi eklenir."""
    widths = bar_percentages([i["count"] for i in items])
    return [{**item, "width_pct": width} for item, width in zip(items, widths)]


def top_values(db: DbSession, model: Any, column: Any, limit: int, *where: Any) -> List[Dict[str, Any]]:
    where = _open(model, where)
    rows = db.execute(
        select(column, func.count()).select_from(model).where(*where, distinct_only(db, model, *where))
        .group_by(column).order_by(func.count().desc(), column).limit(limit)
    ).all()
    return bars([{"label": value if value is not None else "-", "count": count} for value, count in rows])


def engine_split(db: DbSession, model: Any, *where: Any) -> List[Dict[str, Any]]:
    """Acik bulgulari bildiren motor birlesimine gore sayar."""
    where = _open(model, where)
    rows = db.execute(
        select(model.engines, func.count()).where(*where, distinct_only(db, model, *where)).group_by(model.engines)
    ).all()
    counts: Dict[str, int] = {}
    for engines, count in rows:
        names = set(engines or ["trivy"])
        if "osv-go" in names:
            label = N_("Üst sürüm eşlemesi (runtime)")
        elif {"trivy", "grype"} <= names:
            label = N_("Trivy + Grype")
        elif "grype" in names:
            label = N_("Yalnız Grype")
        else:
            label = N_("Yalnız Trivy")
        counts[label] = counts.get(label, 0) + count
    return bars([{"label": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: -kv[1])])


def priority_findings(db: DbSession, model: Any, limit: int, *where: Any) -> List[Any]:
    """Analiz sayfalarinin "Aksiyon alinabilir bulgular" tablosu: yalniz CVSS >= 7 VE yamasi
    olan acik bulgular (core.view_policy.actionable_clause); sira KEV > CVSS > EPSS > yenilik."""
    where = (*_open(model, where), actionable_clause(model))
    return list(db.execute(
        select(model).where(*where, distinct_only(db, model, *where)).order_by(
            model.kev.desc(), model.severity_cvss_score.desc().nullslast(), model.epss_score.desc().nullslast(),
            model.first_seen_at.desc(), model.id,
        ).limit(limit)
    ).scalars().all())
