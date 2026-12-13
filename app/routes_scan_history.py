"""Tarama gecmisi sayfalari: /scan-history (birlesik zaman cizelgesi, kategori
filtreli) ve /scan-history/{id} (bir run'in detayi + o run'dan kaynaklanan
bulgular). Kullanici istegi: ana sayfa cok yogun, "en son ne tarandi, gecmiste
neler bulundu" tek yerde gorunmeli. SALT-OKUNUR, yeni tablo yok (bkz.
app/scan_history.py)."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.deps import get_db, render_page, require_user
from app.i18n import N_
from app.scan_history import CATEGORY_LABELS, CATEGORY_RUN_TYPES, active_scans, annotate, list_runs, run_allowed, run_category
from core.access import scope_for_user
from core.config import load_settings
from core.models import Finding, FindingSource, HostFinding, ImageFinding, ScanRun, User

router = APIRouter()
PAGE_SIZE = 50
_DETAIL_FINDING_LIMIT = 200
_settings = load_settings()
_SCAN_TYPES = {
    "extraction": N_("Bağımlılık envanteri"),
    "immediate_match": N_("Repo zafiyet taraması"),
    "daily_match": N_("Yayımlanan zafiyetlerle eşleştirme"),
    "secret_scan": N_("Sızan anahtar ve parola taraması"),
    "image_scan": N_("İmaj zafiyet taraması"),
    "host_scan": N_("Sunucu zafiyet taraması"),
}
_ASSET_LINKS = {"repo": "/repositories", "image": "/infra/images", "host": "/infra/servers"}


@router.get("/scan-history")
def scan_history(
    request: Request, category: str = "", page: int = 1, db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    category = category if category in CATEGORY_RUN_TYPES else ""
    scope = scope_for_user(db, user)
    filters = {key: request.query_params.get(key, "") for key in ("status", "q", "date")}
    rows, total, page = list_runs(db, category, page, PAGE_SIZE, scope=scope, **filters)
    pending, pending_total = active_scans(
        db, category, scope, include_images=_settings.image_scan_enabled or _settings.host_image_scan_enabled,
    )
    extra_qs = f"category={category}" if category else ""
    return render_page(
        request, "scan_history.html",
        {"filters": filters, "rows": rows, "category": category, "categories": CATEGORY_LABELS, "page": page, "page_size": PAGE_SIZE,
         "total": total, "extra_qs": extra_qs, "pending": pending, "pending_total": pending_total},
        user=user,
    )


@router.get("/scan-history/{run_id}")
def scan_history_detail(request: Request, run_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    run = db.get(ScanRun, run_id)
    scope = scope_for_user(db, user)
    if run is None or not run_allowed(run, scope):
        raise HTTPException(status_code=404, detail="tarama bulunamadi")
    [row] = annotate(db, [run])
    category = run_category(run.run_type)
    findings: list = []
    finding_href = ""
    if category == "host":
        findings = db.execute(
            select(HostFinding).where(HostFinding.last_scan_run_id == run_id, scope.clause(HostFinding)).limit(_DETAIL_FINDING_LIMIT)
        ).scalars().all()
        finding_href = "/infra/host-findings/{id}"
    elif category == "image":
        findings = db.execute(
            select(ImageFinding).where(ImageFinding.last_scan_run_id == run_id, scope.clause(ImageFinding)).limit(_DETAIL_FINDING_LIMIT)
        ).scalars().all()
        finding_href = "/infra/findings/{id}"
    elif run.run_type != "secret_scan":
        findings = db.execute(
            select(Finding).join(FindingSource, FindingSource.finding_id == Finding.id)
            .where(FindingSource.scan_run_id == run_id, scope.clause(Finding)).limit(_DETAIL_FINDING_LIMIT)
        ).scalars().all()
        finding_href = "/findings/{id}"
    current_href = ""
    if category == "host" and scope.can_host((run.details or {}).get("host_id")):
        host_id = (run.details or {}).get("host_id")
        if isinstance(host_id, int):
            current_href = f"/infra/servers/{host_id}?view=all#findings"
    if category == "image":
        digest = (run.details or {}).get("digest")
        if isinstance(digest, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", digest) and scope.can_image(digest):
            current_href = f"/infra/images/{digest}?view=all#findings"
    return render_page(
        request, "scan_history_detail.html",
        {"row": row, "current_href": current_href, "findings": findings, "finding_href": finding_href, "finding_limit": _DETAIL_FINDING_LIMIT,
         "categories": CATEGORY_LABELS, "scan_type": _SCAN_TYPES.get(run.run_type, run.run_type),
         "asset_href": _ASSET_LINKS.get(category, "/scan-history")},
        user=user,
    )
