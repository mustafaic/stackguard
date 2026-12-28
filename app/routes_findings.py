"""SCA bulgu listesi/detayi + manuel durum degisikligi (master_prompt.md
4.2/4.3/4.5, 5-RBAC). Viewer SADECE okur; admin durumu degistirebilir
(RESOLVED HARIC -- o SADECE eslestirme motorunun karari, bkz.
orchestrator/matching.py; panelden manuel RESOLVED yapilamaz)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.csrf import require_csrf
from app.finding_queries import finding_query
from app.finding_status import can_set_status, change_finding_status, statuses_for
from app.deps import clamp_page, get_db, get_repo_names, render_page, require_user, status_redirect
from core.access import scope_for_user
from core.finding_actions import MANUAL_ALLOWED_STATUSES, StatusError
from core.models import Finding, FindingEvent, FindingSource, ScanRun, User

router = APIRouter()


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
    return render_page(
        request, "findings.html",
        {"findings": findings, "repo_names": repo_names, "status_filter": status,
         "allowed_statuses": sorted(_MANUAL_ALLOWED_STATUSES | {"RESOLVED"}),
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
         "events": events, "manual_statuses": statuses_for(user, _MANUAL_ALLOWED_STATUSES),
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
