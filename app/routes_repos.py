"""Repo listesi + elle tetikleme + tarama dahil/haric politikasi + panelden
GitHub token ile repo ekleme (hibrit model, 2026-11-10 kullanici karari).
`app` servisi orchestrator'a HTTP/import ile BAGLI DEGIL -- elle tetikleme,
orchestrator'in kendisinin de yaptigi (orchestrator/triggers.py
record_trigger) tek satirlik INSERT'in BIREBIR AYNISI (core.models.ScanTrigger);
orchestrator'in claim loop'u bunu kendi debounce/consume mantigiyla bir
sonraki dongude isler. Repo ekleme de AYNI desen: panel sadece admin'in
girdigi owner/repo+PAT'i SIFRELEYIP `repo_onboarding_requests`'e yazar --
token'i gercekten kullanip GitHub'a dogrulama atan taraf orchestrator'dir
(app servisi GitHub'a hic cikmaz, bkz. deploy/Dockerfile.app).

RBAC: tarama dahil/haric + repo ekleme/token kaldirma SADECE admin (audit'li,
gerekceli). Elle tetikleme varsayilan admin-only; viewer'a ayarlardan (A10)
hiz-limitli izin verilebilir."""

from __future__ import annotations

import datetime as dt
import logging
from typing import Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import func, literal, select, union_all
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.i18n import N_, gettext as _, safe_next
from app.routes_asset_bulk import bulk_context
from app.asset_deletion import remove_repo
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import clamp_page, get_db, render_page, require_admin, require_user
from app.list_filters import SCA_FIX_VALUES, apply_filters, fix_sort_expr, parse_filters
from app.list_sort import resolve_sort
from app.pagination import Page
from app.scan_history import list_runs
from app.time_display import utc_hour_to_local
from core.backup_crypto import encrypt_bytes, load_fernet_key
from core.access import KIND_REPO, owner_names_by_key, scope_for_user
from core.config import load_settings
from core.finding_dedupe import grouped_counts
from core.github_connections import STATE_NOT_FOUND, STATE_VISIBLE, connection_busy, expires_soon
from core.image_usage import repo_digest_expr
from core.models import (
    ComponentSnapshot, Finding, GithubConnection, GithubConnectionRepo, Image, Job, ManifestDependency, RepoImageRef,
    Repository, RepoCredential, RepoOnboardingRequest, ScanRun, ScanTrigger, SecretFinding, SystemHeartbeat, User,
)
from core.repo_scan_policy import SCHEDULED_CHECK_BEAT, effective_repo_scan_policy, next_scheduled_check
from core.settings_store import DEFAULT_VIEWER_TRIGGER, VIEWER_TRIGGER_KEY, get_setting

LOG = logging.getLogger(__name__)
router = APIRouter()

_settings = load_settings()
_PENDING_REQUEST_LIMIT = 20
_OPEN = ("OPEN", "IN_PROGRESS", "REOPENED")
_FINDINGS_PAGE_SIZE = 100
_SECTION_PAGE_SIZE = 50
_HISTORY_LIMIT = 15
_DETAIL_SORT_COLUMNS = {
    "package": Finding.package_name, "file": Finding.lockfile_path, "cve": Finding.canonical_vulnerability_id,
    "severity": Finding.severity_cvss_score, "fix": fix_sort_expr(Finding), "first_seen": Finding.first_seen_at,
}


def _trigger_status_by_repo(db: DbSession, repo_ids: list[int]) -> dict[int, dict]:
    """Her repo icin "Simdi tara" butonunun ve otomatik kontrolun SONUCUNU gorunur kilar.
    En son ScanTrigger (tuketilmemisse "sirada") + bekleyen/calisan Job ("taraniyor")
    + son extraction kosusu. Elle istek (source='manual') her zaman tarar; otomatik yoklamada tetikleme
    tuketildikten sonra yeni bir extraction baslamadiysa orchestrator HEAD'i degismemis bulmustur ("yeni commit
    yok, sonuc guncel"). Son repo_check isi tum denemelerde basarisizsa (ör. token iptal edilmis) bu da gosterilir
    -- yoksa buton "calismiyor gibi" gorunur. Ayrica son tarama zamani/durumu ve acik bulgu sayisi."""
    if not repo_ids:
        return {}
    status: dict[int, dict] = {}
    recent_triggers = (
        select(ScanTrigger.repo_id, ScanTrigger.created_at, ScanTrigger.consumed_at, ScanTrigger.source)
        .where(ScanTrigger.repo_id.in_(repo_ids)).distinct(ScanTrigger.repo_id)
        .order_by(ScanTrigger.repo_id, ScanTrigger.created_at.desc(), ScanTrigger.id.desc())
    )
    for trig in db.execute(recent_triggers):
        status[trig.repo_id] = {
            "last_trigger_at": trig.created_at,
            "queued": trig.consumed_at is None,
            "manual": trig.source == "manual",
        }
    active_jobs = db.execute(
        select(Job.repo_id).where(Job.repo_id.in_(repo_ids), Job.status.in_(["pending", "running"]))
    ).scalars().all()
    for repo_id in active_jobs:
        status.setdefault(repo_id, {})["scanning"] = True
    latest_check_ids = (
        select(func.max(Job.id)).where(Job.repo_id.in_(repo_ids), Job.job_type == "repo_check").group_by(Job.repo_id)
    )
    for job in db.execute(select(Job.repo_id, Job.status, Job.attempts, Job.max_attempts)
                          .where(Job.id.in_(latest_check_ids))):
        if job.status == "failed" and job.attempts >= job.max_attempts:
            status.setdefault(job.repo_id, {})["failed"] = True
    latest_run_ids = (
        select(func.max(ScanRun.id)).where(ScanRun.repo_id.in_(repo_ids), ScanRun.run_type == "extraction")
        .group_by(ScanRun.repo_id)
    )
    for run in db.execute(select(ScanRun.id, ScanRun.repo_id, ScanRun.started_at, ScanRun.status)
                          .where(ScanRun.id.in_(latest_run_ids))):
        entry = status.setdefault(run.repo_id, {})
        entry["last_run"] = run
        trig_at = entry.get("last_trigger_at")
        entry["rescanned"] = bool(trig_at and run.started_at and run.started_at >= trig_at)
    for repo_id, count in grouped_counts(db, Finding, Finding.repo_id, {"open": None}, Finding.repo_id.in_(repo_ids),
                                         Finding.lifecycle_status.in_(_OPEN)).items():
        status.setdefault(repo_id, {})["open_findings"] = count["open"]
    return status


def _repo_token_fernet_key() -> Optional[bytes]:
    if not _settings.repo_token_encryption_key_path:
        return None
    try:
        return load_fernet_key(_settings.repo_token_encryption_key_path)
    except OSError:
        LOG.error("REPO_TOKEN_ENCRYPTION_KEY_PATH okunamadi: %s", _settings.repo_token_encryption_key_path)
        return None


def _parse_owner_repo(raw: str) -> Optional[tuple[str, str]]:
    """"owner/repo" veya tam bir GitHub URL'si kabul eder. Gecersizse None."""
    raw = raw.strip().rstrip("/")
    if not raw:
        return None
    if raw.startswith("http://") or raw.startswith("https://"):
        path = urlsplit(raw).path.strip("/")
    else:
        path = raw
    parts = [p for p in path.split("/") if p]
    if len(parts) != 2:
        return None
    owner, repo_name = parts
    if repo_name.endswith(".git"):
        repo_name = repo_name[: -len(".git")]
    if not owner or not repo_name:
        return None
    return owner, repo_name


def _connection_summaries(db: DbSession, now: dt.datetime) -> list[dict]:
    """Repolar sayfasindaki "GitHub baglantilari" karti: baglanti basina taranan / secilebilir / erisilemeyen repo
    sayisi ve token suresi uyarisi."""
    conns = db.execute(select(GithubConnection).order_by(GithubConnection.name, GithubConnection.id)).scalars().all()
    if not conns:
        return []
    ids = [c.id for c in conns]
    active = dict(db.execute(
        select(Repository.connection_id, func.count()).where(
            Repository.connection_id.in_(ids), Repository.discovered_via == "connection",
            Repository.is_active.is_(True)).group_by(Repository.connection_id)
    ).all())
    state_counts: dict[tuple[int, str], int] = {
        (conn_id, state): count for conn_id, state, count in db.execute(
            select(GithubConnectionRepo.connection_id, GithubConnectionRepo.state, func.count())
            .where(GithubConnectionRepo.connection_id.in_(ids))
            .group_by(GithubConnectionRepo.connection_id, GithubConnectionRepo.state)
        ).all()
    }
    return [{
        "conn": c,
        "active": active.get(c.id, 0),
        "visible": state_counts.get((c.id, STATE_VISIBLE), 0),
        "problems": state_counts.get((c.id, STATE_NOT_FOUND), 0),
        "expired": c.token_expires_at is not None and c.token_expires_at <= now,
        "expiring": expires_soon(c.token_expires_at, now),
    } for c in conns]


def _scan_policy_summary(db: DbSession, now: dt.datetime) -> dict:
    """Repo listesinin ustundeki tek satir: yeni commit'ler ne zaman taranir (core/repo_scan_policy.py)."""
    policy = effective_repo_scan_policy(db)
    beat = db.get(SystemHeartbeat, SCHEDULED_CHECK_BEAT)
    last = beat.last_success_at if beat is not None else None
    return {
        "interval": policy["interval_hours"],
        "hour_local": f"{utc_hour_to_local(policy['hour_utc']):02d}:00",
        "next": next_scheduled_check(policy, last, now),
    }


def _can_trigger(db: DbSession, user: User) -> bool:
    if user.role == "admin":
        return True
    return bool({**DEFAULT_VIEWER_TRIGGER, **(get_setting(db, VIEWER_TRIGGER_KEY) or {})}.get("enabled", False))


def _repositories_context(db: DbSession, user: User, params=None) -> dict:
    scope = scope_for_user(db, user)
    now = dt.datetime.now(dt.timezone.utc)
    params = params or {}
    q = params.get("q", "").strip()
    size = {"50": 50, "100": 100}.get(params.get("size"), 25)
    filters = [scope.clause(Repository)]
    if q:
        filters.append(Repository.full_name.icontains(q, autoescape=True))
    total = db.scalar(select(func.count()).select_from(Repository).where(*filters))
    page = Page.from_params(params, "page", total, size=size)
    repos = db.scalars(page.apply(select(Repository).where(*filters)
                                  .order_by(Repository.full_name, Repository.github_repo_id))).all()
    trigger_status = _trigger_status_by_repo(db, [r.github_repo_id for r in repos])
    pending_requests = []
    connections = []
    if user.role == "admin":
        pending_requests = db.execute(
            select(RepoOnboardingRequest).where(RepoOnboardingRequest.status.in_(["pending", "failed"]))
            .order_by(RepoOnboardingRequest.created_at.desc()).limit(_PENDING_REQUEST_LIMIT)
        ).scalars().all()
        connections = _connection_summaries(db, now)
    manual_repo_ids = {r.github_repo_id for r in repos if r.discovered_via == "manual_pat"}
    connection_ids = {r.connection_id for r in repos if r.connection_id is not None}
    connection_names = dict(db.execute(
        select(GithubConnection.id, GithubConnection.name).where(GithubConnection.id.in_(connection_ids))
    ).all()) if connection_ids else {}
    connection_pending = any(connection_busy(s["conn"]) for s in connections)
    return {
        **bulk_context(db, user, params),
        "repo_page": page, "q": q,
        "repos": repos, "owners": owner_names_by_key(db, KIND_REPO, (r.github_repo_id for r in repos)),
        "can_trigger": _can_trigger(db, user), "trigger_status": trigger_status,
        "pending_requests": pending_requests, "manual_repo_ids": manual_repo_ids,
        "connections": connections, "connection_names": connection_names,
        "scan_policy": _scan_policy_summary(db, now),
        # Yalniz yolun tanimli olmasi yetmez: dosya okunamiyorsa uyari formu doldurmadan ONCE gorunsun.
        "repo_token_crypto_ready": _repo_token_fernet_key() is not None,
        # Kontrol kuyruktayken/taranirken ya da baglanti dogrulanirken sayfa birkac saniyede bir kendini yeniler
        # (app/static/nav.js).
        "auto_refresh": connection_pending or any(t.get("queued") or t.get("scanning") for t in trigger_status.values()),
    }


@router.get("/repositories")
def list_repositories(
    request: Request, checked: Optional[int] = None, db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    context = _repositories_context(db, user, request.query_params)
    if request.query_params.get("delete_busy"):
        context["flash_error"] = _("Tarama sürüyor. Silmek için taramanın bitmesini bekleyin.")
    if checked is not None:
        repo = db.get(Repository, checked)
        if repo is not None and scope_for_user(db, user).can_repo(repo.github_repo_id):
            context["flash_ok"] = _(
                "{repo} taranmak üzere sıraya alındı: bağımlılıklar en güncel açık verisiyle yeniden eşleştirilir ve "
                "secret taraması yapılır. Sonuç aşağıdaki \"Tarama durumu\" sütununda görünür."
            ).format(repo=repo.full_name)
    return render_page(request, "repositories.html", context, user=user)


def _open_secrets(db: DbSession, repo_id: int, params) -> tuple[Page, list]:
    """Acik secret bulgulari. Yalniz gosterilen kolonlar okunur: hash ve fingerprint sayfaya hic tasinmaz."""
    where = (SecretFinding.repo_id == repo_id, SecretFinding.lifecycle_status == "OPEN")
    page = Page.from_params(params, "secret_page", db.scalar(select(func.count(SecretFinding.id)).where(*where)),
                            size=_SECTION_PAGE_SIZE)
    query = select(SecretFinding.id, SecretFinding.rule_id, SecretFinding.file_path, SecretFinding.line_number,
                   SecretFinding.present_in_current_code, SecretFinding.lifecycle_status).where(*where)
    return page, db.execute(page.apply(query.order_by(
        SecretFinding.present_in_current_code.desc(), SecretFinding.first_seen_at.desc(), SecretFinding.id))).all()


def _dependency_files(db: DbSession, repo_id: int, params) -> tuple[Page, list]:
    """Guncel envanter, dosya + ref basina bir satir. `locked` False: lockfile'i olmayan manifest (surum kisiti)."""
    def part(model, path, locked):
        return (select(path.label("path"), model.ref.label("ref"),
                       func.string_agg(model.ecosystem.distinct(), literal(", ")).label("ecosystems"),
                       func.count().label("components"), literal(locked).label("locked"))
                .where(model.repo_id == repo_id, model.is_current.is_(True)).group_by(path, model.ref))

    files = union_all(part(ComponentSnapshot, ComponentSnapshot.lockfile_path, True),
                      part(ManifestDependency, ManifestDependency.manifest_path, False)).subquery()
    page = Page.from_params(params, "file_page", db.scalar(select(func.count()).select_from(files)),
                            size=_SECTION_PAGE_SIZE)
    return page, db.execute(page.apply(select(files).order_by(files.c.path, files.c.ref, files.c.locked))).all()


def _image_refs(db: DbSession, scope, repo_id: int, params) -> tuple[Page, list, set]:
    """Guncel Dockerfile/compose referanslari + panelde kaydi olan ve kullanicinin kapsamindaki digest'ler."""
    where = (RepoImageRef.repo_id == repo_id, RepoImageRef.is_current.is_(True))
    page = Page.from_params(params, "image_page", db.scalar(select(func.count(RepoImageRef.id)).where(*where)),
                            size=_SECTION_PAGE_SIZE)
    refs = db.execute(page.apply(select(RepoImageRef, repo_digest_expr().label("digest")).where(*where).order_by(
        RepoImageRef.path, RepoImageRef.line_no, RepoImageRef.id))).all()
    digests = {digest for _ref, digest in refs if digest}
    known = set(db.scalars(select(Image.digest).where(Image.digest.in_(digests), scope.clause(Image)))) if digests else set()
    return page, refs, known


@router.get("/repositories/{repo_id}")
def repository_detail(
    request: Request, repo_id: int, checked: str = "", view: str = "", show: str = "", q: str = "", page: int = 1,
    sev: str = "", fix: str = "", kev: str = "", cvss: str = "", sort: str = "", dir: str = "desc",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    scope = scope_for_user(db, user)
    # Bilinmeyen, kapsam disi ve BigInteger'a sigmayan kimlik ayni yaniti verir.
    repo = db.get(Repository, repo_id) if repo_id < 2**63 and scope.can_repo(repo_id) else None
    if repo is None:
        raise HTTPException(status_code=404, detail="repo bulunamadi")
    params = request.query_params

    base = select(Finding).where(Finding.repo_id == repo_id, Finding.lifecycle_status.in_(_OPEN))
    filters = parse_filters(view, show, sev, fix, kev, q, SCA_FIX_VALUES, cvss=cvss)
    base = apply_filters(db, base, Finding, filters)
    total = filters.counts[filters.view]
    page = clamp_page(page, _FINDINGS_PAGE_SIZE, total)
    sort, dir, order_expr = resolve_sort(_DETAIL_SORT_COLUMNS, sort, dir)
    order_by = (order_expr, Finding.id) if order_expr is not None else (
        Finding.kev.desc(), Finding.severity_cvss_score.desc().nullslast(), Finding.first_seen_at.desc(), Finding.id)
    findings = db.scalars(
        base.order_by(*order_by).offset((page - 1) * _FINDINGS_PAGE_SIZE).limit(_FINDINGS_PAGE_SIZE)).all()

    status = _trigger_status_by_repo(db, [repo_id]).get(repo_id, {})
    busy = bool(status.get("queued") or status.get("scanning"))
    history, _total, _page = list_runs(db, "repo", 1, _HISTORY_LIMIT, scope=scope, repo_id=repo_id)
    last = status.get("last_run")
    # Gecmis satiri butun adimlari ozetler (ör. secret taramasi basarisizsa "Kismi"): iki kart ayni sonucu gostersin.
    last_status = next((row["run"].status for row in history if last and row["run"].id == last.id),
                       last.status if last else None)
    secret_page, secrets = _open_secrets(db, repo_id, params)
    file_page, files = _dependency_files(db, repo_id, params)
    image_page, image_refs, known_images = _image_refs(db, scope, repo_id, params)
    connection_names = dict(db.execute(select(GithubConnection.id, GithubConnection.name).where(
        GithubConnection.id == repo.connection_id)).all()) if repo.connection_id is not None else {}
    context = {
        "repo": repo, "owners": owner_names_by_key(db, KIND_REPO, [repo_id]).get(str(repo_id), []),
        "can_trigger": _can_trigger(db, user), "state": status, "auto_refresh": busy,
        "last_run": last, "last_status": last_status, "connection_names": connection_names,
        "has_credential": user.role == "admin" and repo.discovered_via == "manual_pat" and db.scalar(
            select(RepoCredential.github_repo_id).where(RepoCredential.github_repo_id == repo_id)) is not None,
        "scan_policy": _scan_policy_summary(db, dt.datetime.now(dt.timezone.utc)),
        "findings": findings, "filters": filters, "page": page, "page_size": _FINDINGS_PAGE_SIZE, "total": total,
        "sort": sort, "dir": dir, "secret_page": secret_page, "secrets": secrets, "file_page": file_page, "files": files,
        "image_page": image_page, "image_refs": image_refs, "known_images": known_images, "history": history,
    }
    # Tarama bitince sayfa ayni adresle yenilenir: bildirim yalniz is kuyruktayken / surerken gosterilir.
    if busy and checked == str(repo_id):
        context["flash_ok"] = _("{repo} taranmak üzere sıraya alındı. Tarama bitince bu sayfa kendiliğinden güncellenir."
                                ).format(repo=repo.full_name)
    return render_page(request, "repository_detail.html", context, user=user)


@router.post("/repositories/add")
def add_repository(
    request: Request,
    repo: str = Form(""),
    token: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Admin panelden "owner/repo + PAT" girer; panel token'i SADECE
    sifreleyip kuyruga yazar -- GitHub'a karsi gercek dogrulama/kesif
    orchestrator'in bir sonraki poll dongusunde yapilir (bkz.
    orchestrator/main.py, Faz 1 "pending onboarding istekleri" adimi)."""
    parsed = _parse_owner_repo(repo)
    token = token.strip()
    error: Optional[str] = None
    if parsed is None:
        error = _("Repo 'owner/repo' biçiminde olmalı (ör. octocat/hello-world) veya tam bir GitHub URL'si olmalı.")
    elif not token:
        error = _("GitHub token zorunlu.")
    key = _repo_token_fernet_key()
    if error is None and key is None:
        error = _("Sunucuda REPO_TOKEN_ENCRYPTION_KEY_PATH yapılandırılmamış -- deploy/secrets/README.md'ye bakın.")
    if error:
        return render_page(
            request, "repositories.html", {**_repositories_context(db, user), "error": error}, user=user, status_code=400,
        )

    owner, repo_name = parsed
    encrypted_token = encrypt_bytes(token.encode("utf-8"), key).decode("ascii")
    db.add(
        RepoOnboardingRequest(
            owner=owner, repo_name=repo_name, encrypted_token=encrypted_token,
            requested_by_user_id=user.id, status="pending",
        )
    )
    # Token DEGERI audit log'a YAZILMAZ -- sadece hangi repo icin istek
    # yapildigi (bkz. docs/THREAT_MODEL.md yeni madde "panelden PAT ile repo ekleme").
    record_audit(db, user, "repo_onboarding_requested", "repository", f"{owner}/{repo_name}")
    return RedirectResponse("/repositories", status_code=303)


@router.post("/repositories/onboarding-requests/{request_id}/dismiss")
def dismiss_onboarding_request(
    request_id: int,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    req = db.get(RepoOnboardingRequest, request_id)
    if req is None:
        raise HTTPException(status_code=404, detail="istek bulunamadi")
    record_audit(db, user, "repo_onboarding_request_dismissed", "repo_onboarding_request", str(request_id), {"owner": req.owner, "repo_name": req.repo_name})
    db.delete(req)
    return RedirectResponse("/repositories", status_code=303)


@router.post("/repositories/{repo_id}/delete")
def delete_repository(repo_id: int, db: DbSession = Depends(get_db), user: User = Depends(require_admin),
                      _csrf: None = Depends(require_csrf)):
    repo = db.get(Repository, repo_id, with_for_update=True)
    if repo is None:
        raise HTTPException(404, detail="repo bulunamadi")
    detail = remove_repo(db, repo)
    if detail is None:
        return RedirectResponse("/repositories?delete_busy=1", status_code=303)
    record_audit(db, user, "repository_deleted", "repository", str(repo_id), detail)
    return RedirectResponse("/repositories", status_code=303)


@router.post("/repositories/{repo_id}/remove-credential")
def remove_repository_credential(
    repo_id: int,
    next: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Panelden eklenmis (manual_pat) bir repo icin saklanan token'i siler.
    Token olmadan taranamayacagi icin repo otomatik hariç tutulur (mevcut
    scan_excluded mekanizmasi, exclude_repository ile ayni alanlar)."""
    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="repo bulunamadi")
    cred = db.get(RepoCredential, repo_id)
    if cred is not None:
        db.delete(cred)
    if repo.discovered_via == "manual_pat" and not repo.scan_excluded:
        repo.scan_excluded = True
        repo.scan_exclude_reason = _("Manuel eklenen token kaldırıldı -- bu repo artık taranamıyor.")
    record_audit(db, user, "repo_credential_removed", "repository", str(repo_id))
    return RedirectResponse(safe_next(next) if next else "/repositories", status_code=303)


@router.post("/repositories/{repo_id}/trigger")
def trigger_repository(
    repo_id: int,
    next: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_user),
    _csrf: None = Depends(require_csrf),
):
    repo = db.get(Repository, repo_id)
    if repo is None or not scope_for_user(db, user).can_repo(repo_id):
        raise HTTPException(status_code=404, detail="repo bulunamadi")
    if repo.scan_excluded:
        raise HTTPException(status_code=400, detail="bu repo tarama politikasiyla haric tutulmus")
    if not repo.is_active:
        raise HTTPException(status_code=400, detail="bu repo pasif (kaynaginda artik gorunmuyor ya da secimden cikarildi)")

    if user.role != "admin":
        viewer_trigger = {**DEFAULT_VIEWER_TRIGGER, **(get_setting(db, VIEWER_TRIGGER_KEY) or {})}
        if not viewer_trigger.get("enabled", False):
            raise HTTPException(status_code=403, detail="viewer icin elle tetikleme kapali")
        window_start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
        recent_count = db.execute(
            select(func.count()).select_from(ScanTrigger).where(
                ScanTrigger.note == f"panel:{user.username}", ScanTrigger.created_at >= window_start,
            )
        ).scalar_one()
        if recent_count >= viewer_trigger.get("max_per_hour", DEFAULT_VIEWER_TRIGGER["max_per_hour"]):
            raise HTTPException(status_code=429, detail="saatlik elle tetikleme limitine ulasildi")

    db.add(ScanTrigger(repo_id=repo_id, source="manual", note=f"panel:{user.username}"))
    record_audit(db, user, "repo_manual_trigger", "repository", str(repo_id))
    return RedirectResponse(safe_next(next) if next else f"/repositories?checked={repo_id}", status_code=303)


@router.post("/repositories/{repo_id}/exclude")
def exclude_repository(
    repo_id: int,
    reason: str = Form(""),
    next: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="repo bulunamadi")
    if not reason.strip():
        raise HTTPException(status_code=400, detail="gerekce zorunlu")
    repo.scan_excluded = True
    repo.scan_exclude_reason = reason.strip()
    record_audit(db, user, "repo_scan_excluded", "repository", str(repo_id), {"reason": reason.strip()})
    return RedirectResponse(safe_next(next) if next else "/repositories", status_code=303)


@router.post("/repositories/{repo_id}/unexclude")
def unexclude_repository(
    repo_id: int,
    next: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="repo bulunamadi")
    repo.scan_excluded = False
    repo.scan_exclude_reason = None
    record_audit(db, user, "repo_scan_included", "repository", str(repo_id))
    return RedirectResponse(safe_next(next) if next else "/repositories", status_code=303)
