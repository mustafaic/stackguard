"""FastAPI panel servisi (master_prompt.md 3.4, 5): Jinja2+HTMX panel,
oturum-cerezi tabanli yerel auth + RBAC, audit log, read-only API token'lari,
CSRF (double-submit cookie) + CSP/guvenlik header'lari.

`app` servisi GitHub App key'ini GORMEZ, orchestrator modullerini import
ETMEZ (bkz. deploy/Dockerfile.app: sadece core/+app/ kopyalanir) -- repo
durumu/bulgular SADECE ortak Postgres uzerinden okunur/yazilir, elle
tetikleme de ayni sekilde core.models.ScanTrigger'a dogrudan INSERT ile
yapilir (orchestrator'in claim loop'u kendi dongusunde isler)."""

from __future__ import annotations

from pathlib import Path
from typing import Dict
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import (
    api,
    routes_analytics,
    routes_blast_radius,
    routes_audit,
    routes_auth,
    routes_connections,
    routes_coverage,
    routes_dashboard,
    routes_export,
    routes_findings,
    routes_health,
    routes_asset_bulk,
    routes_hosts,
    routes_infra,
    routes_my_resources,
    routes_owners,
    routes_notifications,
    routes_profile,
    routes_repos,
    routes_scan_history,
    routes_schedule,
    routes_secrets,
    routes_settings,
    routes_tokens,
    routes_users,
)
from app.deps import SESSION_COOKIE_NAME, get_current_user, render_page, request_target, return_target
from app.i18n import LanguageMiddleware
from app.security import SecurityHeadersMiddleware
from core.branding import APP_NAME
from core.config import load_settings
from core.db import init_engine, session_scope
from core import diagnostics
from core.logging_setup import configure_logging

settings = load_settings()
configure_logging("app", settings.log_level)
init_engine(settings.database_url)

app = FastAPI(title=APP_NAME)
if diagnostics.enabled():
    app.add_middleware(diagnostics.IncidentMiddleware, service="app")
app.add_middleware(SecurityHeadersMiddleware)
# En dista: dil contextvar'i tum alt katmanlara (route'lar, render) gecsin.
app.add_middleware(LanguageMiddleware)

_STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

app.include_router(routes_auth.router)
app.include_router(routes_dashboard.router)
app.include_router(routes_scan_history.router)
app.include_router(routes_analytics.router)
app.include_router(routes_health.router)
app.include_router(routes_my_resources.router)
app.include_router(routes_owners.router)
# GitHub baglantilari: sabit "/repositories/connections/..." yollari repo_id parametreli yollardan ONCE.
app.include_router(routes_connections.router)
app.include_router(routes_repos.router)
# NOT: export router'i {finding_id}/{secret_id} path-parametreli router'lardan
# ONCE register edilmeli -- Starlette rotalari eklenme sirasina gore dener,
# "/findings/export.csv" "/findings/{finding_id}"'den SONRA gelirse "export.csv"
# finding_id'ye int donusturme hatasiyla (422) eslesmeye calisilirdi.
app.include_router(routes_export.router)
app.include_router(routes_findings.router)
app.include_router(routes_infra.router)
app.include_router(routes_asset_bulk.router)
app.include_router(routes_hosts.router)
app.include_router(routes_secrets.router)
app.include_router(routes_audit.router)
app.include_router(routes_tokens.router)
app.include_router(routes_blast_radius.router)
app.include_router(routes_coverage.router)
app.include_router(routes_users.router)
app.include_router(routes_profile.router)
app.include_router(routes_settings.router)
app.include_router(routes_schedule.router)
app.include_router(routes_notifications.router)
app.include_router(api.router)


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    if "text/html" in request.headers.get("accept", "") and request.url.path != "/api" and not request.url.path.startswith("/api/"):
        return _panel_error_handler(request, StarletteHTTPException(status_code=422))
    return await request_validation_exception_handler(request, exc)


@app.exception_handler(StarletteHTTPException)
def _panel_error_handler(request: Request, exc: StarletteHTTPException):
    path = request.url.path
    if not (path == "/api" or path.startswith("/api/")):
        if exc.status_code == 401:
            next_query = urlencode({"next": request_target(request)})
            return RedirectResponse(f"/login?{next_query}", status_code=303)
        if exc.status_code in (400, 403, 404, 409, 422) and "text/html" in request.headers.get("accept", ""):
            lists = ("/repositories", "/findings", "/secrets", "/infra/host-findings", "/infra/findings", "/scan-history")
            parent = path.rpartition("/")[0]
            list_href = return_target(request.query_params.get("return_to", ""), parent) if parent in lists else ""
            context = {"code": exc.status_code, "list_href": list_href}
            if request.cookies.get(SESSION_COOKIE_NAME):
                with session_scope() as db:
                    user = get_current_user(request, db)
                    return render_page(request, "panel_error.html", context,
                                       user=user, status_code=exc.status_code)
            return render_page(request, "panel_error.html", context, status_code=exc.status_code)
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


@app.get("/healthz")
def healthz() -> Dict[str, str]:
    try:
        with session_scope() as session:
            session.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail="db unavailable") from exc
    return {"status": "ok"}
