"""SCA bulgu listesi/detayi + manuel durum degisikligi (master_prompt.md
4.2/4.3/4.5, 5-RBAC). Viewer SADECE okur; admin durumu degistirebilir
(RESOLVED HARIC -- o SADECE eslestirme motorunun karari, bkz.
orchestrator/matching.py; panelden manuel RESOLVED yapilamaz)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.csrf import require_csrf
from app.finding_queries import finding_query
from app.finding_status import can_set_status, change_finding_status, statuses_for
from app.deps import clamp_page, get_db, get_repo_names, render_page, require_user, status_redirect
from app.category_stats import DISPLAY_TZ
from core.access import scope_for_user
from core.digest import earliest_finding_due
from core.finding_dedupe import GROUP_FIELDS, OPEN_STATUSES, clusters, match_ids, package_clause
from core.finding_actions import MANUAL_ALLOWED_STATUSES, StatusError
from core.models import Finding, FindingEvent, FindingSource, ScanRun, User
from core.settings_store import SLA_DAYS_KEY, get_setting
from core.sla import compute_due_date, days_remaining, is_overdue, local_date, merged_sla_days

router = APIRouter()


def _sla_info(finding: Finding, sla_days: dict, members=None) -> dict:
    """Same deadline as the digest: the earliest one computed for a member of the finding's group."""
    due = earliest_finding_due(members or [finding], sla_days=sla_days, tz_name=DISPLAY_TZ)
    today = local_date(tz_name=DISPLAY_TZ)
    return {"due_date": due, "overdue": is_overdue(due, today), "days_remaining": days_remaining(due, today)}


def _sla_by_id(db, findings, scope, sla_days) -> dict:
    opened = [f for f in findings if f.lifecycle_status in OPEN_STATUSES]
    if not opened:
        return {}
    ids = {f.id for f in opened}
    # Load only the rows that can share an identity with the page: a package can have tens of thousands of
    # findings. Grow the identity set until no further row links in (a chain of aliases).
    package = or_(*(package_clause(Finding, f) for f in opened))
    seen = set().union(*(match_ids(f) for f in opened))
    members: dict = {}
    for _ in range(6):
        wanted = list(seen)
        found = db.scalars(select(Finding).where(
            scope.clause(Finding), Finding.lifecycle_status.in_(OPEN_STATUSES), package,
            or_(Finding.id.in_(ids), Finding.canonical_vulnerability_id.in_(wanted),
                Finding.aliases.has_any(pg_array(wanted))),
        )).all()
        members.update({f.id: f for f in found})
        grown = seen.union(*(match_ids(f) for f in found))
        if grown == seen:
            break
        seen = grown
    members = list(members.values())
    return {f.id: _sla_info(f, sla_days, group)
            for group in clusters(members, GROUP_FIELDS[Finding]) for f in group if f.id in ids}


# master_prompt.md 4.3: RESOLVED sadece eslestirme motorunun (sanity-gate
# gecmis, taze advisory DB ile) karari -- panelden elle set EDILEMEZ.
_MANUAL_ALLOWED_STATUSES = set(MANUAL_ALLOWED_STATUSES)


FINDINGS_PAGE_SIZE = 100

@router.get("/findings")
def list_findings(
    request: Request, page: int = 1, db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    scope = scope_for_user(db, user)
    query, filters, status, sort, dir = finding_query(db, Finding, scope, request.query_params)
    total = filters.counts[filters.view]
    page = clamp_page(page, FINDINGS_PAGE_SIZE, total)
    findings = db.execute(
        query.offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    repo_names = get_repo_names(db, [f.repo_id for f in findings])
    sla_days = merged_sla_days(get_setting(db, SLA_DAYS_KEY))
    sla_by_id = _sla_by_id(db, findings, scope, sla_days)
    return render_page(
        request, "findings.html",
        {"findings": findings, "repo_names": repo_names, "status_filter": status,
         "allowed_statuses": sorted(_MANUAL_ALLOWED_STATUSES | {"RESOLVED"}), "sla_by_id": sla_by_id,
         "filters": filters, "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "sort": sort, "dir": dir},
        user=user,
    )


@router.get("/findings/{finding_id}")
def finding_detail(request: Request, finding_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    finding = db.get(Finding, finding_id)
    scope = scope_for_user(db, user)
    if finding is None or not scope.can_repo(finding.repo_id):
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    repo_names = get_repo_names(db, [finding.repo_id])
    events = db.execute(
        select(FindingEvent).where(FindingEvent.finding_id == finding_id).order_by(FindingEvent.created_at.desc())
    ).scalars().all()
    sla_days = merged_sla_days(get_setting(db, SLA_DAYS_KEY))
    sla = _sla_by_id(db, [finding], scope, sla_days).get(finding.id)

    # A4 kanit paneli (master_prompt.md 6): "hangi tarama/eslestirme
    # run'indan" -- bir bulgu BIRDEN COK scan_run'dan kanit alabilir
    # (finding_sources, master_prompt.md 4.5).
    source_runs = db.execute(
        select(ScanRun).join(FindingSource, FindingSource.scan_run_id == ScanRun.id)
        .where(FindingSource.finding_id == finding_id).order_by(ScanRun.started_at.desc())
    ).scalars().all()

    return render_page(
        request, "finding_detail.html",
        {"finding": finding, "repo_name": repo_names.get(finding.repo_id, str(finding.repo_id)),
         "events": events, "manual_statuses": statuses_for(user, _MANUAL_ALLOWED_STATUSES), "sla": sla,
         "can_set_status": can_set_status(user, finding.lifecycle_status),
         "source_runs": source_runs},
        user=user,
    )


@router.post("/findings/{finding_id}/status")
def update_finding_status(
    finding_id: int,
    new_status: str = Form(""),
    reason: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_user),
    _csrf: None = Depends(require_csrf),
    return_to: str = Form(""),
):
    """Yonetici her bulguda; goruntuleyici yalniz kendi kaynaklarinda ve risk kabulu disinda (2026-12-25)."""
    if new_status not in _MANUAL_ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail="bu durum panelden elle ayarlanamaz")
    try:
        found = change_finding_status(db, Finding, FindingEvent, "finding", finding_id, new_status, reason, user,
                                      require_reason=False)
    except StatusError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not found:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    return RedirectResponse(status_redirect(f"/findings/{finding_id}", return_to), status_code=303)
