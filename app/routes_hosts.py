"""V3-3 S1/S7: Sunucular (host OS CVE) -- liste, ekleme/devre disi/silme/"simdi tara" (SADECE admin, CSRF,
audit), kill-switch ve host bulgulari. SSH ozel anahtari panelde ASLA yok: `credential_ref` yalniz executor
anahtar dizinindeki dosya adidir. Host/paket/maintainer metinleri GUVENILMEYEN: Jinja autoescape."""

from __future__ import annotations

import datetime as dt
import logging
from typing import Dict, List

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession, defer
from starlette.requests import Request

from app.i18n import N_, gettext as _, safe_next
from app.time_display import local_window_to_utc, utc_window_to_local
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.finding_queries import finding_query
from app.deps import clamp_page, get_db, render_page, require_admin, require_user, status_redirect
from app.finding_export import ALL_STATUSES, HOST_FIELDS, host_rows
from app.list_sort import resolve_sort
from app.routes_export import csv_response, json_response
from app.pagination import Page
from app.infra_queries import container_assessments, open_counts_by_digest
from core.access import KIND_HOST, delete_resource_owners, owner_names_by_key, scope_for_user
from core.config import load_settings
from core.eol import eol_status
from core.finding_actions import MANUAL_ALLOWED_STATUSES, StatusError, apply_manual_status
from core.host_collector import CURRENT_COLLECTOR_VERSION
from core.host_schedule import limit_remaining
from core.host_validation import ENVIRONMENTS, validate_host_input
from core.image_model import resolve_for_removed_host
from core.image_usage import digests_in_use
from core.netbox_client import NetboxError, load_credentials as netbox_credentials, search_servers
from core.rhel_gate import rhel_blocked, rhel_unverified
from core.models import (
    CollectionJob, Host, HostFinding, HostFindingEvent, HostScan, ImageInstance, RawCollection, ScanRun, User,
)
from core.settings_store import DEFAULT_HOST_SCHEDULE, HOST_KILL_SWITCH_KEY, HOST_SCHEDULE_KEY, get_setting, set_setting
from app.list_filters import INFRA_FIX_VALUES, apply_filters, parse_filters, fix_sort_expr
from core.view_policy import actionable_clause

LOG = logging.getLogger(__name__)
router = APIRouter()
_settings = load_settings()
FINDINGS_PAGE_SIZE = 100


OPEN = ("OPEN", "IN_PROGRESS", "REOPENED")
_NOTICES = {
    "queued": N_("Toplama isteği kaydedildi: sıradaki döngüde (bakım penceresi ve kill-switch kurallarıyla) çalışır."),
    "limit": N_("Günlük toplama limiti dolu: bu sunucuda toplayıcı yakın zamanda çalıştı, istek kaydedilmedi."),
    "accepted": N_("Envanter taban olarak kabul edildi (audit'lendi)."),
}

_ERROR_LABELS = {
    "hostname": N_("Sunucu adı geçersiz."), "ip": N_("IP adresi geçersiz."), "ssh_port": N_("SSH portu 1-65535 olmalı."),
    "ssh_user": N_("SSH kullanıcısı geçersiz (küçük harf/rakam/_/-; root yasak)."),
    "environment": N_("Ortam prod veya nonprod olmalı."),
    "credential_ref": N_("Anahtar referansı ortamla başlamalı: 'prod-…' (prod) veya 'nonprod-…' (nonprod)."),
    "host_key_format": N_("Host anahtarı biçimi geçersiz (örn. 'ssh-ed25519 AAAA…')."),
    "host_key_base64": N_("Host anahtarı bozuk (base64)."), "host_key_short": N_("Host anahtarı çok kısa."),
    "host_key_type_mismatch": N_("Anahtar türü ile içeriği uyuşmuyor."),
    "host_key_fingerprint_mismatch": N_("Yapıştırılan host anahtarının parmak izi, girdiğiniz beklenen parmak iziyle UYUŞMUYOR."),
    "host_key_confirm": N_("Host anahtarı değişiyor: sunucu konsolundan alınan beklenen parmak izini girmek ZORUNLU."),
    "scan_frequency": N_("Tarama sıklığı 1-336 saat olmalı."),
    "maintenance_window": N_("Bakım penceresi 'SS:DD-SS:DD' biçiminde olmalı, örn. 01:00-07:00."),
}


def _window_to_utc(value: str) -> str:
    """Bakim penceresi formda gosterim diliminde (Turkiye saati) girilir, DB'de UTC saklanir. Gecersiz giris
    oldugu gibi dogrulamaya gider (anlasilir hata mesaji orada uretilir)."""
    converted = local_window_to_utc(value)
    return value if converted is None else converted


def kill_switch_state(db: DbSession) -> dict:
    return get_setting(db, HOST_KILL_SWITCH_KEY, default={}) or {}


@router.get("/infra/servers")
def servers(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    query = select(Host).where(scope.clause(Host))
    collection = request.query_params.get("collection")
    if collection == "failed":
        query = query.where(Host.enabled.is_(True), Host.last_collect_status == "failed")
    elif collection == "never":
        query = query.where(Host.enabled.is_(True), Host.last_success_scan_at.is_(None))
    hosts = db.scalars(query.order_by(Host.environment.desc(), Host.hostname, Host.id)).all()
    counts: Dict[int, Dict[str, int]] = {}
    for hid, total, patch, kev, actionable in db.execute(
        select(HostFinding.host_id, func.count(), func.count().filter(HostFinding.fix_status == "PATCH_AVAILABLE"),
               func.count().filter(HostFinding.kev.is_(True)), func.count().filter(actionable_clause(HostFinding)))
        .where(HostFinding.lifecycle_status.in_(OPEN), scope.clause(HostFinding)).group_by(HostFinding.host_id)
    ).all():
        counts[hid] = {"open": total, "patch": patch, "kev": kev, "actionable": actionable}
    return render_page(
        request, "infra_servers.html",
        {"flash_error": _("Tarama sürüyor. Silmek için taramanın bitmesini bekleyin.")
         if request.query_params.get("delete_busy") else None,
         "hosts": hosts, "counts": counts, "owners": owner_names_by_key(db, KIND_HOST, (h.id for h in hosts)),
         "kill": kill_switch_state(db),
         "dry": _settings.host_dry_inventory, "enabled": _settings.host_scan_enabled,
         "eol": {h.id: eol_status(h.os_id, h.os_version_id)[0] for h in hosts if h.os_id}},
        user=user,
    )


def _server_form_context(db: DbSession, form: dict, errors: list, edit_host: Host | None = None):
    # Never echo accidentally pasted private keys back into the HTML.
    safe_form = {k: "" if "PRIVATE KEY" in str(v) else v for k, v in form.items()}
    fields = {"host_key_confirm": "expected_fingerprint", "host_key_fingerprint_mismatch": "expected_fingerprint",
              "scan_frequency": "scan_frequency_hours"}
    invalid = {}
    for code, label in _ERROR_LABELS.items():
        if label in errors:
            key = fields.get(code, "host_key" if code.startswith("host_key") else code)
            invalid[key] = label
    return {"form": safe_form, "invalid": invalid, "errors": errors, "edit_host": edit_host, "environments": ENVIRONMENTS,
            "key_refs": _key_refs(db), "netbox_available": not edit_host and netbox_credentials(db, _settings) is not None}


def _key_refs(db: DbSession):
    # Metadata only. The web process never mounts the executor key directory.
    return db.scalars(select(Host.credential_ref).distinct().order_by(Host.credential_ref)).all()


@router.get("/infra/servers/new")
def server_new_form(
    request: Request, hostname: str = "", ip: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_admin),
):
    # NetBox secici "bu bilgilerle doldur" linkinden donuste ad/IP onceden
    # doldurulur (bkz. /infra/servers/new/netbox) -- NetBox SSH bilgisi tutmadigi
    # icin form tam otomatik gonderilmez, admin diger alanlari elle tamamlar.
    form = {k: v for k, v in (("hostname", hostname), ("ip", ip)) if v}
    return render_page(
        request, "infra_server_form.html",
        _server_form_context(db, form, []),
        user=user,
    )


@router.get("/infra/servers/new/netbox")
def server_new_netbox(
    request: Request, q: str = "", db: DbSession = Depends(get_db), user: User = Depends(require_admin),
):
    creds = netbox_credentials(db, _settings)
    error = None
    devices: List[dict] = []
    warnings: List[str] = []
    if creds is None:
        error = _("NetBox yapılandırılmamış ya da API key çözülemiyor -- bkz. Ayarlar.")
    else:
        base_url, api_key = creds
        try:
            devices, warnings = search_servers(base_url, api_key, q=q)
        except NetboxError as exc:
            LOG.warning("NetBox sunucu listesi alinamadi: %s", exc)
            error = _("NetBox'a bağlanılamadı (sunucu loglarına bakın).")
        if warnings:
            LOG.warning("NetBox sunucu listesi eksik: %s", "; ".join(warnings))
    return render_page(
        request, "infra_server_netbox_picker.html",
        {"devices": devices, "q": q, "error": error, "warnings": warnings},
        user=user,
    )


@router.post("/infra/servers")
def server_create(
    request: Request, hostname: str = Form(""), ip: str = Form(""), ssh_port: str = Form("22"), ssh_user: str = Form(""),
    credential_ref: str = Form(""), host_key: str = Form(""), expected_fingerprint: str = Form(""), environment: str = Form(""),
    owner: str = Form(""), scan_frequency_hours: str = Form(""), maintenance_window: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    inp, errors = validate_host_input(hostname, ip, ssh_port, ssh_user, credential_ref, host_key, environment, owner,
                                      scan_frequency_hours, expected_fingerprint, _window_to_utc(maintenance_window))
    form = {"hostname": hostname, "ip": ip, "ssh_port": ssh_port, "ssh_user": ssh_user, "credential_ref": credential_ref,
            "host_key": host_key, "expected_fingerprint": expected_fingerprint, "environment": environment, "owner": owner,
            "scan_frequency_hours": scan_frequency_hours, "maintenance_window": maintenance_window}
    if inp is None:
        return render_page(request, "infra_server_form.html",
                           _server_form_context(db, form, [_ERROR_LABELS.get(e, e) for e in errors]),
                           user=user, status_code=400)
    host = Host(hostname=inp.hostname, ip=inp.ip, ssh_port=inp.ssh_port, ssh_user=inp.ssh_user, credential_ref=inp.credential_ref,
                host_key=inp.host_key, host_key_fingerprint=inp.host_key_fingerprint, environment=inp.environment, owner=inp.owner,
                scan_frequency_hours=inp.scan_frequency_hours, maintenance_window=inp.maintenance_window)
    db.add(host)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return render_page(request, "infra_server_form.html",
                           _server_form_context(db, form, [_("Bu sunucu adı zaten kayıtlı.")]), user=user, status_code=400)
    record_audit(db, user, "host_created", "host", str(host.id),
                 {"hostname": host.hostname, "ip": host.ip, "environment": host.environment, "credential_ref": host.credential_ref,
                  "host_key_fingerprint": host.host_key_fingerprint})
    return RedirectResponse(f"/infra/servers/{host.id}", status_code=303)


def _cancel_pending_jobs(db: DbSession, host_id: int, reason: str) -> None:
    for job in db.execute(select(CollectionJob).where(CollectionJob.host_id == host_id, CollectionJob.status == "pending")).scalars():
        job.status, job.error, job.finished_at = "cancelled", reason, dt.datetime.now(dt.timezone.utc)


def _host_or_404(db: DbSession, host_id: int) -> Host:
    host = db.get(Host, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="sunucu bulunamadi")
    return host


_INVENTORY_STATUSES = ("success", "partial", "inventory")
_HISTORY_LIMIT = 15


def _latest_inventory(db: DbSession, host_id: int):
    return db.scalar(
        select(HostScan).options(defer(HostScan.sbom_gz))
        .where(HostScan.host_id == host_id, HostScan.status.in_(_INVENTORY_STATUSES))
        .order_by(HostScan.id.desc()).limit(1)
    )


_DETAIL_SORT_COLUMNS = {
    "package": HostFinding.package_name, "cve": HostFinding.canonical_vulnerability_id,
    "severity": HostFinding.severity_cvss_score,
    "fix": fix_sort_expr(HostFinding), "first_seen": HostFinding.first_seen_at,
}


@router.get("/infra/servers/{host_id}")
def server_detail(
    request: Request, host_id: int, view: str = "", show: str = "", notice: str = "", q: str = "", page: int = 1,
    sev: str = "", fix: str = "", kev: str = "", cvss: str = "", sort: str = "", dir: str = "desc",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    host = _host_or_404(db, host_id)
    if not scope_for_user(db, user).can_host(host_id):
        raise HTTPException(status_code=404, detail="sunucu bulunamadi")
    scans = db.scalars(select(HostScan).options(defer(HostScan.sbom_gz)).where(HostScan.host_id == host_id)
                       .order_by(HostScan.id.desc()).limit(_HISTORY_LIMIT)).all()
    latest = next((s for s in scans if s.status in _INVENTORY_STATUSES), None)
    if latest is None and len(scans) == _HISTORY_LIMIT:
        latest = _latest_inventory(db, host_id)
    container_total = db.scalar(select(func.count()).where(ImageInstance.host_id == host_id, ImageInstance.running.is_(True)))
    container_page = Page.from_params(request.query_params, "container_page", container_total)
    containers = container_assessments(db, _settings.host_image_scan_enabled, host_id,
                                       limit=container_page.size, offset=container_page.offset)
    digests = sorted({c["image"].digest for c in containers if c["image"] is not None})
    eol_state, eol_date = eol_status(host.os_id, host.os_version_id) if host.os_id else (None, None)
    base = select(HostFinding).where(HostFinding.host_id == host_id, HostFinding.lifecycle_status.in_(OPEN))
    filters = parse_filters(view, show, sev, fix, kev, q, INFRA_FIX_VALUES, cvss=cvss)
    base = apply_filters(db, base, HostFinding, filters)
    total = filters.counts[filters.view]
    page = clamp_page(page, FINDINGS_PAGE_SIZE, total)
    sort, dir, order_expr = resolve_sort(_DETAIL_SORT_COLUMNS, sort, dir)
    order_by = (order_expr, HostFinding.id) if order_expr is not None else (
        HostFinding.kev.desc(), HostFinding.severity_cvss_score.desc().nullslast(), HostFinding.canonical_vulnerability_id)
    findings = db.execute(
        base.order_by(*order_by).offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    return render_page(
        request, "infra_server_detail.html",
        {"host": host, "scans": scans, "latest": latest, "findings": findings, "filters": filters,
         "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "sort": sort, "dir": dir,
         "kill": kill_switch_state(db), "containers": containers, "container_page": container_page, "eol_state": eol_state, "eol_date": eol_date,
         "image_counts": open_counts_by_digest(db, digests),
         "rhel_blocked": rhel_blocked(host.os_id, host.environment, _settings.rhel_validated),
         "rhel_unverified": rhel_unverified(host.os_id, _settings.rhel_validated),
         "rhel_validated": _settings.rhel_validated,
         "dry": _settings.host_dry_inventory, "current_collector": CURRENT_COLLECTOR_VERSION,
         "flash_ok": _NOTICES.get(notice) if notice != "limit" else None,
         "flash_error": _NOTICES["limit"] if notice == "limit" else None},
        user=user,
    )


_IDENTITY_FIELDS = ("ip", "ssh_port", "ssh_user", "host_key_fingerprint")
_EDITABLE = ("hostname", "ip", "ssh_port", "ssh_user", "credential_ref", "host_key", "host_key_fingerprint",
             "environment", "owner", "scan_frequency_hours", "maintenance_window")


def _edit_page(db: DbSession, request: Request, host: Host, form: dict, errors: list, user: User, status_code: int = 200):
    return render_page(
        request, "infra_server_form.html",
        _server_form_context(db, form, errors, host),
        user=user, status_code=status_code)


@router.get("/infra/servers/{host_id}/edit")
def server_edit_form(request: Request, host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    host = _host_or_404(db, host_id)
    form = {name: ("" if getattr(host, name) is None else str(getattr(host, name))) for name in _EDITABLE}
    form["maintenance_window"] = utc_window_to_local(host.maintenance_window)
    return _edit_page(db, request, host, form, [], user)


@router.post("/infra/servers/{host_id}/edit")
def server_edit(
    request: Request, host_id: int, hostname: str = Form(""), ip: str = Form(""), ssh_port: str = Form("22"),
    ssh_user: str = Form(""), credential_ref: str = Form(""), host_key: str = Form(""),
    expected_fingerprint: str = Form(""), environment: str = Form(""), owner: str = Form(""),
    scan_frequency_hours: str = Form(""), maintenance_window: str = Form(""),
    db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """Kayit duzenlenir (bulgu ve tarama gecmisi korunur). Pinli host anahtari degisiyorsa beklenen parmak
    izi ZORUNLU: pinli anahtari degistirmek araya girmenin (MITM) yoludur (S7)."""
    host = _host_or_404(db, host_id)
    inp, errors = validate_host_input(hostname, ip, ssh_port, ssh_user, credential_ref, host_key, environment, owner,
                                      scan_frequency_hours, expected_fingerprint, _window_to_utc(maintenance_window))
    form = {"hostname": hostname, "ip": ip, "ssh_port": ssh_port, "ssh_user": ssh_user, "credential_ref": credential_ref,
            "host_key": host_key, "expected_fingerprint": expected_fingerprint, "environment": environment, "owner": owner,
            "scan_frequency_hours": scan_frequency_hours, "maintenance_window": maintenance_window}
    if inp is not None and inp.host_key_fingerprint != host.host_key_fingerprint and not expected_fingerprint.strip():
        inp, errors = None, ["host_key_confirm"]
    if inp is None:
        return _edit_page(db, request, host, form, [_ERROR_LABELS.get(e, e) for e in errors], user, 400)
    changes = {
        name: [getattr(host, name), getattr(inp, name)] for name in _EDITABLE
        if name != "host_key" and getattr(host, name) != getattr(inp, name)
    }
    if not changes:
        return RedirectResponse(f"/infra/servers/{host_id}", status_code=303)
    try:
        with db.begin_nested():
            for name in _EDITABLE:
                setattr(host, name, getattr(inp, name))
            db.flush()
    except IntegrityError:
        db.refresh(host)
        return _edit_page(db, request, host, form, [_("Bu sunucu adı zaten kayıtlı.")], user, 400)
    if any(name in changes for name in (*_IDENTITY_FIELDS, "credential_ref", "environment")):
        _cancel_pending_jobs(db, host.id, "host_edited")  # eski baglanti bilgisiyle is calismasin
        host.last_collect_error = None
    record_audit(db, user, "host_updated", "host", str(host.id), {"hostname": host.hostname, "changes": changes})
    return RedirectResponse(f"/infra/servers/{host_id}", status_code=303)


@router.post("/infra/servers/{host_id}/toggle")
def server_toggle(
    host_id: int, next: str = Form(""), db: DbSession = Depends(get_db), user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """`next`: istegin geldigi sayfaya donus (ör. Tarama plani); yalniz uygulama ici goreli yol kabul edilir."""
    host = _host_or_404(db, host_id)
    host.enabled = not host.enabled
    if not host.enabled:
        _cancel_pending_jobs(db, host.id, "host_disabled")
    record_audit(db, user, "host_enabled_changed", "host", str(host.id), {"hostname": host.hostname, "enabled": host.enabled})
    return RedirectResponse(safe_next(next) if next else f"/infra/servers/{host_id}", status_code=303)


@router.post("/infra/servers/{host_id}/scan-now")
def server_scan_now(host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    host = _host_or_404(db, host_id)
    now = dt.datetime.now(dt.timezone.utc)
    schedule = {**DEFAULT_HOST_SCHEDULE, **(get_setting(db, HOST_SCHEDULE_KEY) or {})}
    min_interval_hours = schedule.get("min_interval_hours") or _settings.host_min_collect_interval_hours
    limited = limit_remaining(host.last_executed_at, min_interval_hours, now) > dt.timedelta(0)
    if not limited:
        host.collect_requested_at = now  # orchestrator zamanlar (pencere/kill-switch kurallari gecerli)
    record_audit(db, user, "host_scan_requested", "host", str(host.id), {"hostname": host.hostname, "limited": limited})
    return RedirectResponse(f"/infra/servers/{host_id}?notice={'limit' if limited else 'queued'}", status_code=303)


@router.post("/infra/servers/{host_id}/accept-inventory")
def server_accept_inventory(
    host_id: int, scan_id: int = Form(...), db: DbSession = Depends(get_db), user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """S6: sanity gate'e takilan MESRU degisikligi (buyuk temizlik, OS degisimi) admin taban olarak kabul eder.
    Yalniz EN SON envanter kabul edilebilir (eski bir supheli tarama geri getirilemez)."""
    host = _host_or_404(db, host_id)
    latest = _latest_inventory(db, host_id)
    if latest is None or latest.id != scan_id or not latest.gate_reason:
        raise HTTPException(status_code=409, detail="yalniz gate'e takilan EN SON envanter kabul edilebilir")
    reason = latest.gate_reason
    latest.gate_reason = None
    latest.details = {**(latest.details or {}), "partial_reasons": [], "accepted_gate_reason": reason, "accepted_by": user.username}
    if latest.status == "partial" and latest.last_matched_at is None:
        latest.status = "inventory"
    latest.last_matched_at = None  # tarama modunda siradaki dongude yeniden eslestirilir
    host.last_collect_error = None
    record_audit(db, user, "host_inventory_accepted", "host", str(host.id),
                 {"hostname": host.hostname, "scan_id": scan_id, "gate_reason": reason, "package_count": latest.package_count})
    return RedirectResponse(f"/infra/servers/{host_id}?notice=accepted", status_code=303)


@router.post("/infra/servers/{host_id}/delete")
def server_delete(host_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)):
    host = db.get(Host, host_id, with_for_update=True)
    if host is None:
        raise HTTPException(404, detail="sunucu bulunamadi")
    jobs = db.scalars(select(CollectionJob.status).where(CollectionJob.host_id == host_id,
                      CollectionJob.status.in_(("pending", "running"))).with_for_update()).all()
    if "running" in jobs:
        return RedirectResponse("/infra/servers?delete_busy=1", status_code=303)
    detail = {"hostname": host.hostname, "ip": host.ip}
    db.execute(delete(ScanRun).where(ScanRun.run_type == "host_scan", ScanRun.details["host_id"].astext == str(host_id)))
    scan_ids = db.execute(select(HostScan.id).where(HostScan.host_id == host_id)).scalars().all()
    finding_ids = db.execute(select(HostFinding.id).where(HostFinding.host_id == host_id)).scalars().all()
    if finding_ids:
        db.query(HostFindingEvent).filter(HostFindingEvent.finding_id.in_(finding_ids)).delete(synchronize_session=False)
        db.query(HostFinding).filter(HostFinding.host_id == host_id).delete(synchronize_session=False)
    if scan_ids:
        db.query(HostScan).filter(HostScan.host_id == host_id).delete(synchronize_session=False)
    job_ids = db.execute(select(CollectionJob.id).where(CollectionJob.host_id == host_id)).scalars().all()
    if job_ids:
        db.query(RawCollection).filter(RawCollection.job_id.in_(job_ids)).delete(synchronize_session=False)
        db.query(CollectionJob).filter(CollectionJob.host_id == host_id).delete(synchronize_session=False)
    used = db.execute(
        select(ImageInstance.platform_digest, ImageInstance.held_digest).where(ImageInstance.host_id == host_id)
    ).all()
    db.query(ImageInstance).filter(ImageInstance.host_id == host_id).delete(synchronize_session=False)
    db.flush()
    orphaned = {d for row in used for d in row if d} - digests_in_use(db)
    detail["image_findings_closed"] = resolve_for_removed_host(db, orphaned)
    detail["owners_removed"] = delete_resource_owners(db, KIND_HOST, host_id)
    db.delete(host)
    record_audit(db, user, "host_deleted", "host", str(host_id), detail)
    return RedirectResponse("/infra/servers", status_code=303)


@router.post("/infra/servers/kill-switch")
def kill_switch(
    stopped: str = Form(""), db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf)
):
    """S7: TUM sunucu SSH taramalarini durdur/surdur. Executor her dongude ve her baglantidan once okur."""
    on = stopped == "1"
    set_setting(db, HOST_KILL_SWITCH_KEY, {"stopped": on, "by": user.username, "at": dt.datetime.now(dt.timezone.utc).isoformat()}, user.id)
    record_audit(db, user, "host_kill_switch", "setting", HOST_KILL_SWITCH_KEY, {"stopped": on})
    return RedirectResponse("/infra/servers", status_code=303)


# --- host bulgulari ---------------------------------------------------------------------------



@router.get("/infra/host-findings")
def host_findings(
    request: Request, page: int = 1, db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    scope = scope_for_user(db, user)
    query, filters, status, sort, dir = finding_query(db, HostFinding, scope, request.query_params)
    total = filters.counts[filters.view]
    page = clamp_page(page, FINDINGS_PAGE_SIZE, total)
    findings = db.execute(
        query.offset((page - 1) * FINDINGS_PAGE_SIZE).limit(FINDINGS_PAGE_SIZE)
    ).scalars().all()
    names = {h.id: h for h in db.execute(select(Host).where(Host.id.in_({f.host_id for f in findings}))).scalars()} if findings else {}
    return render_page(
        request, "infra_host_findings.html",
        {"findings": findings, "hosts": names, "status_filter": status, "statuses": ALL_STATUSES, "filters": filters,
         "page": page, "page_size": FINDINGS_PAGE_SIZE, "total": total, "sort": sort, "dir": dir,
         "rhel_validated": _settings.rhel_validated},
        user=user,
    )


@router.get("/infra/host-findings/export.csv")
def export_host_findings_csv(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    query, *_ = finding_query(db, HostFinding, scope, request.query_params, export=True)
    return csv_response(HOST_FIELDS, host_rows(db, scope=scope, query=query), "host_findings.csv")


@router.get("/infra/host-findings/export.json")
def export_host_findings_json(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    query, *_ = finding_query(db, HostFinding, scope, request.query_params, export=True)
    return json_response(host_rows(db, scope=scope, query=query), "host_findings.json")


@router.post("/infra/host-findings/{finding_id}/status")
def update_host_finding_status(
    request: Request, finding_id: int, new_status: str = Form(""), reason: str = Form(""), db: DbSession = Depends(get_db),
    user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
    return_to: str = Form(""),
):
    finding = db.get(HostFinding, finding_id, with_for_update=True)
    if finding is None:
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    if new_status == finding.lifecycle_status:
        return RedirectResponse(status_redirect(f"/infra/host-findings/{finding_id}", return_to), status_code=303)
    try:
        old, new, cleaned = apply_manual_status(db, finding, HostFindingEvent, new_status, user.username, reason)
    except StatusError as exc:
        if new_status in MANUAL_ALLOWED_STATUSES and "text/html" in request.headers.get("accept", ""):
            request.state.decision = {"status": new_status}
            request.state.return_to = return_to
            response = host_finding_detail(request, finding_id, db, user)
            response.status_code = 400
            return response
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(db, user, "finding_status_changed", "host_finding", str(finding.id),
                 {"from": old, "to": new, "reason": cleaned})
    return RedirectResponse(status_redirect(f"/infra/host-findings/{finding_id}", return_to), status_code=303)


@router.get("/infra/host-findings/{finding_id}")
def host_finding_detail(request: Request, finding_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    finding = db.get(HostFinding, finding_id)
    if finding is None or not scope_for_user(db, user).can_host(finding.host_id):
        raise HTTPException(status_code=404, detail="bulgu bulunamadi")
    host = db.get(Host, finding.host_id)
    events: List[HostFindingEvent] = db.execute(
        select(HostFindingEvent).where(HostFindingEvent.finding_id == finding_id).order_by(HostFindingEvent.created_at.desc())
    ).scalars().all()
    return render_page(request, "infra_host_finding_detail.html", {"finding": finding, "host": host, "events": events,
                        "rhel_validated": _settings.rhel_validated,
                        "manual_statuses": sorted(MANUAL_ALLOWED_STATUSES)}, user=user)
