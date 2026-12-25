"""V3-2: Infrastructure Security -- Overview, Images, Findings (imaj CVE'leri).
Servers sayfasi V3-3'te eklenir. Bulgunun KENDI durumu panelden degistirilmez (bkz. apply_manual_status
cagrisi altta -- bu sadece bulgu lifecycle'i icin, imaj kaydi icin degil); TEK istisna admin'in imaji
gecici olarak taramadan haric tutmasi (scan_excluded, repositories.scan_excluded ile AYNI desen).

Imaj/paket/surum/supplier alanlari GUVENILMEYEN metindir: Jinja autoescape + ayristirmada
uzunluk limitleri (adapters/trivy_image.py). Digest URL parametresi katı regex ile dogrulanir."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession, defer
from starlette.requests import Request

from app.asset_deletion import remove_image
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.finding_queries import finding_query
from app.deps import clamp_page, get_db, get_repo_names, render_page, require_admin, require_user, status_redirect, templates
from app.finding_export import ALL_STATUSES, IMAGE_FIELDS, UNIFIED_FIELDS, image_rows, unified_rows
from app.list_sort import resolve_sort
from app.routes_export import csv_response, json_response
from app.infra_queries import (
    DIGEST_RE, OPEN_STATUSES, host_coverage, image_coverage, open_counts_by_digest, referenced_by_digest,
    running_by_digest, running_counts,
)
from core.digest import image_labels
from app.routes_asset_bulk import bulk_context
from app.image_inventory import image_inventory
from core.access import KIND_IMAGE, owner_names_by_key, scope_for_user, source_owners
from core.config import load_settings
from core.finding_dedupe import grouped_counts
from app.finding_status import can_set_status, change_finding_status, statuses_for
from core.finding_actions import MANUAL_ALLOWED_STATUSES, StatusError
from core.models import Image, ImageFinding, ImageFindingEvent, User
from app.i18n import N_, gettext as _, safe_next
from app.list_filters import INFRA_FIX_VALUES, apply_filters, parse_filters, fix_sort_expr
from core.view_policy import image_default_view_clause

router = APIRouter()
_settings = load_settings()

_REASON_LABELS = {
    "registry_not_allowed": N_("Registry izinli listede değil (ops IMAGE_REGISTRY_ALLOWLIST'e ekler)"),
    "not_found": N_("Registry'de bulunamadı"),
    "unauthorized": N_("Yetki yok (pull-only kimlik gerekli olabilir)"),
    "too_large": N_("Boyut limitini aşıyor"),
    "too_many_layers": N_("Katman sayısı limiti aşıyor"),
    "platform_not_found": N_("İstenen platform (linux/amd64) imajda yok"),
    "bad_manifest": N_("Manifest geçersiz"),
    "pull_failed": N_("Tekrarlanan çekim hatası"),
    "transient": N_("Geçici ağ hatası (tekrar denenecek)"),
    "insufficient_disk": N_("Depolama alanı yetersiz (yer açılınca denenecek)"),
    "sbom_failed": N_("Envanter çıkarılamadı"),
    "invalid_reference": N_("Geçersiz imaj referansı"),
    "empty_or_multiline_value": N_("Değer boş/çok satırlı"),
    "via_default_arg": N_("ARG varsayılanıyla çözüldü (build-arg gerçek değeri değiştirebilir)"),
    "local_build": N_("LOCAL_BUILD: compose servisi imajı kendisi üretiyor (build:), registry'ye sorulmaz"),
    "rate_limited": N_("Registry hız sınırı (sonraki turda denenecek)"),
    "LOCAL_BUILD": N_("LOCAL_BUILD: imaj sunucuda üretilmiş, registry'de karşılığı yok"),
    "REGISTRY_NOT_ALLOWED": N_("Registry izinli listede değil (hiç bağlanılmadı)"),
    "REGISTRY_NOT_FOUND": N_("Registry'de bulunamadı"),
    "REGISTRY_UNVERIFIED": N_("Registry manifesti çalışan imajla eşleşmedi / okunamadı"),
    "PENDING_VERIFICATION": N_("Registry doğrulaması bekliyor"),
    "NO_IMAGE_INFO": N_("Sunucuda imaj bilgisi okunamadı"),
    "PENDING_SCAN": N_("Tarama bekliyor"),
    "SCAN_FAILED": N_("Tarama başarısız (tekrar denenecek)"),
    "HOST_IMAGE_SCAN_DISABLED": N_("Çalışan imaj taraması kapalı (HOST_IMAGE_SCAN_ENABLED)"),
    "TOO_LARGE": N_("Boyut limitini aşıyor"),
    "TOO_MANY_LAYERS": N_("Katman sayısı limiti aşıyor"),
    "PULL_FAILED": N_("Tekrarlanan çekim hatası"),
    "UNAUTHORIZED": N_("Registry yetkisi yok"),
    "NOT_FOUND": N_("Registry'de bulunamadı"),
    "PLATFORM_NOT_FOUND": N_("İstenen platform imajda yok"),
    "BAD_MANIFEST": N_("Manifest geçersiz"),
}


def image_reason(code: object) -> str:
    """Neden kodunu okunur metne cevirir (bilinmeyen kod ham gosterilir -- autoescape'li)."""
    text = str(code or "")
    if text.startswith("unset_variable:"):
        return _("Değişken/ARG çözülemedi: {name}").format(name=text.split(':', 1)[1])
    head = text.split(":", 1)[0]
    return _(_REASON_LABELS[head]) if head in _REASON_LABELS else text


templates.env.filters["image_reason"] = image_reason

FINDINGS_PAGE_SIZE = 100


_DETAIL_SORT_COLUMNS = {
    "package": ImageFinding.package_name, "cve": ImageFinding.canonical_vulnerability_id,
    "severity": ImageFinding.severity_cvss_score,
    "fix": fix_sort_expr(ImageFinding), "first_seen": ImageFinding.first_seen_at,
}

def _ref_repo_names(db: DbSession, refs: dict) -> dict:
    """Gosterilen repo referanslarinin adlari (onceden tum Coverage hesaplanip yalniz bu sozluk aliniyordu)."""
    return get_repo_names(db, list({r.repo_id for rows in refs.values() for r in rows}))


@router.get("/infra")
def infra_overview(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    if user.role != "admin":
        return RedirectResponse("/coverage", status_code=303)  # Sistem sagligi sekmesi (2026-12-25)
    scope = scope_for_user(db, user)
    cov = image_coverage(db, _settings.host_image_scan_enabled, scope=scope)
    per_image = grouped_counts(db, ImageFinding, ImageFinding.image_digest, {
        "open": None, "default": image_default_view_clause(), "kev": ImageFinding.kev.is_(True),
        "patch": ImageFinding.fix_status == "PATCH_AVAILABLE",
    }, ImageFinding.lifecycle_status.in_(OPEN_STATUSES), scope.clause(ImageFinding)).values()
    totals = {name: sum(row[name] for row in per_image) for name in ("open", "default", "kev", "patch")}
    status_counts = dict(db.execute(
        select(Image.status, func.count()).where(scope.clause(Image)).group_by(Image.status)).all())
    return render_page(
        request, "infra_overview.html",
        {"cov": cov, "open_total": totals["open"], "open_default": totals["default"], "kev": totals["kev"],
         "patchable": totals["patch"],
         "status_counts": status_counts, "hcov": host_coverage(db, _settings.rhel_validated, scope=scope)},
        user=user,
    )


@router.get("/infra/images")
def infra_images(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    inventory = image_inventory(db, scope, request.query_params)
    digests = [i.digest for i in inventory["images"]]
    if scope.unrestricted:
        # Ozet e-postasiyla ayni kural: imaj adinin, gectigi reponun ve calistigi sunucunun sorumlulari.
        owners = {digest: sorted(owner.username for owner in found)
                  for digest, found in source_owners(db, KIND_IMAGE, digests).items()}
    else:
        # Goruntuleyici, kapsami disindaki repo / sunucunun sorumlusunu imaj uzerinden ogrenmez.
        by_name = owner_names_by_key(db, KIND_IMAGE, inventory["name_versions"])
        owners = {digest: sorted({user for name in names for user in by_name.get(name, [])})
                  for digest, names in inventory["names_by_digest"].items()}
    return render_page(
        request, "infra_images.html",
        {**inventory, **bulk_context(db, user, request.query_params), "counts": open_counts_by_digest(db, digests), "owners": owners, "running": running_counts(db, digests, scope)},
        user=user,
    )


@router.get("/infra/images/{digest}")
def infra_image_detail(
    request: Request, digest: str, view: str = "", show: str = "", q: str = "", page: int = 1,
    sev: str = "", fix: str = "", kev: str = "", cvss: str = "", sort: str = "", dir: str = "desc",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    if not DIGEST_RE.match(digest):
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image = db.get(Image, digest, options=[defer(Image.sbom_gz)])
    scope = scope_for_user(db, user)
    if image is None or not scope.can_image(digest):
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    refs = referenced_by_digest(db, [digest], scope).get(digest, [])
    base = select(ImageFinding).where(ImageFinding.image_digest == digest, ImageFinding.lifecycle_status.in_(OPEN_STATUSES))
    filters = parse_filters(view, show, sev, fix, kev, q, INFRA_FIX_VALUES, cvss=cvss)
    base = apply_filters(db, base, ImageFinding, filters)
    total = filters.counts[filters.view]
    page = clamp_page(page, FINDINGS_PAGE_SIZE, total)
    sort, dir, order_expr = resolve_sort(_DETAIL_SORT_COLUMNS, sort, dir)
    order_by = (order_expr, ImageFinding.id) if order_expr is not None else (
        ImageFinding.kev.desc(), ImageFinding.severity_cvss_score.desc().nullslast(), ImageFinding.canonical_vulnerability_id,
        ImageFinding.id)
    findings = db.execute(
        base.order_by(*order_by).offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    return render_page(
        request, "infra_image_detail.html",
        {"image": image, "refs": refs, "findings": findings, "repo_names": _ref_repo_names(db, {digest: refs}),
         "label": image_labels(db, [digest]).get(digest), "running": running_by_digest(db, [digest], scope).get(digest, []), "filters": filters,
         "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "sort": sort, "dir": dir,
         "counts": open_counts_by_digest(db, [digest]).get(digest, {"open": 0, "patch": 0, "no_fix": 0, "kev": 0, "actionable": 0})},
        user=user,
    )


@router.post("/infra/images/{digest}/delete")
def delete_image(digest: str, db: DbSession = Depends(get_db), user: User = Depends(require_admin),
                 _csrf: None = Depends(require_csrf)):
    image = db.get(Image, digest, with_for_update=True) if DIGEST_RE.fullmatch(digest) else None
    if image is None:
        raise HTTPException(404, detail="imaj bulunamadi")
    detail = remove_image(db, image)
    record_audit(db, user, "image_deleted", "image", digest, detail)
    return RedirectResponse("/infra/images", status_code=303)


@router.post("/infra/images/{digest}/exclude")
def exclude_image(
    digest: str, reason: str = Form(""), next: str = Form(""), db: DbSession = Depends(get_db), user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    if not DIGEST_RE.match(digest):
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image = db.get(Image, digest)
    if image is None:
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    if not reason.strip():
        raise HTTPException(status_code=400, detail="gerekce zorunlu")
    image.scan_excluded = True
    image.scan_exclude_reason = reason.strip()
    record_audit(db, user, "image_scan_excluded", "image", digest, {"reason": reason.strip()})
    return RedirectResponse(safe_next(next) if next else f"/infra/images/{digest}", status_code=303)


@router.post("/infra/images/{digest}/unexclude")
def unexclude_image(
    digest: str, next: str = Form(""), db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    if not DIGEST_RE.match(digest):
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image = db.get(Image, digest)
    if image is None:
        raise HTTPException(status_code=404, detail="imaj bulunamadi")
    image.scan_excluded = False
    image.scan_exclude_reason = None
    record_audit(db, user, "image_scan_included", "image", digest)
    return RedirectResponse(safe_next(next) if next else f"/infra/images/{digest}", status_code=303)


@router.get("/infra/findings")
def infra_findings(
    request: Request, page: int = 1, db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    scope = scope_for_user(db, user)
    query, filters, status, sort, dir = finding_query(db, ImageFinding, scope, request.query_params)
    total = filters.counts[filters.view]
    page = clamp_page(page, FINDINGS_PAGE_SIZE, total)
    findings = db.execute(
        query.offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    digests = list({f.image_digest for f in findings})
    refs = referenced_by_digest(db, digests, scope)
    return render_page(
        request, "infra_findings.html",
        {"findings": findings, "refs": refs, "repo_names": _ref_repo_names(db, refs), "status_filter": status,
         "labels": image_labels(db, digests), "running": running_by_digest(db, digests, scope), "statuses": ALL_STATUSES, "filters": filters,
         "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "sort": sort, "dir": dir},
        user=user,
    )


@router.get("/infra/findings/export.csv")
def export_image_findings_csv(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    query, *_ = finding_query(db, ImageFinding, scope, request.query_params, export=True)
    return csv_response(IMAGE_FIELDS, image_rows(db, scope=scope, query=query), "image_findings.csv")


@router.get("/infra/findings/export.json")
def export_image_findings_json(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    query, *_ = finding_query(db, ImageFinding, scope, request.query_params, export=True)
    return json_response(image_rows(db, scope=scope, query=query), "image_findings.json")


@router.get("/infra/all-findings/export.csv")
def export_all_findings_csv(
    status: str = "", source_type: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)
):
    return csv_response(UNIFIED_FIELDS, unified_rows(db, status, source_type, scope=scope_for_user(db, user), dedupe=True),
                        "all_findings.csv")


@router.get("/infra/all-findings/export.json")
def export_all_findings_json(
    status: str = "", source_type: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_user)
):
    return json_response(unified_rows(db, status, source_type, scope=scope_for_user(db, user), dedupe=True),
                         "all_findings.json")


@router.get("/infra/findings/{finding_id}")
def infra_finding_detail(request: Request, finding_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    finding = db.get(ImageFinding, finding_id)
    scope = scope_for_user(db, user)
    if finding is None or not scope.can_image(finding.image_digest):
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    events = db.execute(
        select(ImageFindingEvent).where(ImageFindingEvent.finding_id == finding_id).order_by(ImageFindingEvent.created_at.desc())
    ).scalars().all()
    refs = referenced_by_digest(db, [finding.image_digest], scope).get(finding.image_digest, [])
    return render_page(
        request, "infra_finding_detail.html",
        {"finding": finding, "events": events, "refs": refs, "repo_names": _ref_repo_names(db, {finding.image_digest: refs}),
         "label": image_labels(db, [finding.image_digest]).get(finding.image_digest),
         "running": running_by_digest(db, [finding.image_digest], scope).get(finding.image_digest, []),
         "manual_statuses": statuses_for(user, MANUAL_ALLOWED_STATUSES),
         "can_set_status": can_set_status(user, finding.lifecycle_status)},
        user=user,
    )


@router.post("/infra/findings/{finding_id}/status")
def update_image_finding_status(
    request: Request, finding_id: int, new_status: str = Form(""), reason: str = Form(""), db: DbSession = Depends(get_db),
    user: User = Depends(require_user), _csrf: None = Depends(require_csrf),
    return_to: str = Form(""),
):
    try:
        found = change_finding_status(db, ImageFinding, ImageFindingEvent, "image_finding", finding_id,
                                      new_status, reason, user)
    except StatusError as exc:
        if new_status in MANUAL_ALLOWED_STATUSES and "text/html" in request.headers.get("accept", ""):
            request.state.decision = {"status": new_status}
            request.state.return_to = return_to
            response = infra_finding_detail(request, finding_id, db, user)
            response.status_code = 400
            return response
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not found:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    return RedirectResponse(status_redirect(f"/infra/findings/{finding_id}", return_to), status_code=303)
