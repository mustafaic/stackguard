"""System health, update checks and admin-only incident diagnostics."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.auth_service import record_audit
from app.csrf import require_csrf
from app.diagnostic_report import TYPES, health_summary, render, scan_summary
from app.deps import get_db, render_page, require_admin, require_user
from app.health_queries import build_health
from app.i18n import gettext as _
from core import diagnostics
from core.access import scope_for_user
from core.branding import FILE_PREFIX
from core.config import load_settings
from core.models import User
from core.update_check import ADVISORY_UPDATE_KEY, in_progress, request_update, summarize, update_state

router = APIRouter()
_settings = load_settings()

_SOURCE_LABELS = {"kev": "CISA KEV", "epss": "EPSS", "trivy-db": "Trivy DB", "grype-db": "Grype DB"}


def _update_context(db: DbSession) -> dict:
    state = update_state(db)
    results = [
        {**row, "label": _SOURCE_LABELS.get(row.get("source"), (row.get("source") or "").replace("osv-", "OSV "))}
        for row in state.get("results") or []
    ]
    return {**state, "results": results, "busy": in_progress(state), "summary": summarize(results)}


@router.get("/health")
def health_page(request: Request, update: str = "", logs: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    if user.role != "admin":
        # Servis/dongu/kuyruk durumu operasyonel bilgi; goruntuleyici kendi kaynaklarinin kapsamini gorur (2026-12-25).
        return RedirectResponse("/coverage", status_code=303)
    context = {"health": build_health(db, _settings, scope=scope_for_user(db, user)), "update": _update_context(db)}
    if user.role == "admin":
        context["retention_choices"] = diagnostics.RETENTION
        try:
            context["diagnostics"] = diagnostics.snapshot(summary=True)
        except diagnostics.UNAVAILABLE:
            context["diagnostics"] = None
        if logs == "saved":
            context["flash_ok"] = _("Günlük saklama süresi kaydedildi.")
    if update == "requested":
        context["flash_ok"] = _("Güncelleme denetimi başlatıldı. Veritabanları indirilirken bu sayfa kendini günceller; birkaç dakika sürebilir.")
    elif update == "busy":
        context["flash_error"] = _("Zaten süren bir güncelleme denetimi var; bitmesini bekleyin.")
    return render_page(request, "health.html", context, user=user)


@router.post("/health/check-updates")
def check_updates(db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    started = request_update(db, user.username, user.id)
    if started:
        record_audit(db, user, "advisory_update_requested", "settings", ADVISORY_UPDATE_KEY)
    return RedirectResponse(f"/health?update={'requested' if started else 'busy'}#db-updates", status_code=303)


@router.post("/health/logs/retention")
def retention(days: int = Form(...), db: DbSession = Depends(get_db),
              user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    if days not in diagnostics.RETENTION:
        raise HTTPException(422, detail="invalid_retention")
    try:
        diagnostics.retain(days)
    except diagnostics.UNAVAILABLE:
        raise HTTPException(503, detail="diagnostics_unavailable") from None
    record_audit(db, user, "diagnostics_retention_changed", "settings", "diagnostics", {"days": days})
    return RedirectResponse("/health?logs=saved#diagnostics", status_code=303)


@router.post("/health/logs/download")
def download_logs(hours: int = Form(24), fmt: str = Form("json"), db: DbSession = Depends(get_db),
                  user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    if hours not in (0, 1, 24, 168) or fmt not in TYPES:
        raise HTTPException(422, detail="invalid_report_options")
    try:
        report = diagnostics.snapshot(hours)
    except diagnostics.UNAVAILABLE:
        raise HTTPException(503, detail="diagnostics_unavailable") from None
    scan_summary(db, report)
    report["health"] = health_summary(build_health(db, _settings))
    record_audit(db, user, "diagnostics_exported", "system", "diagnostics",
                 {"hours": hours, "format": fmt, "count": report["total"]})
    date = report["generated_at"][:19].replace(":", "")
    return Response(render(report, fmt), media_type=TYPES[fmt], headers={
        "Content-Disposition": f'attachment; filename="{FILE_PREFIX}-{date}Z.{fmt}"',
        "Cache-Control": "private, no-store",
    })
