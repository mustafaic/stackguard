"""A3 Coverage ve saglik paneli (master_prompt.md 6): taranmayan/lockfile'siz
repolar, PARTIAL/basarisiz taramalar, gecikmis tetikleyiciler, "N gundur
dogrulanmadi" repolar, arsiv/fork bilgisi, bilinen kor noktalar.

NOT (bilinen sinirlama, LIMITATIONS.md'ye tasinacak): "lockfile'siz repo"
sinyali, en son extraction scan_run'inin `details.files` listesinin BOS
olmasidir (orchestrator/extraction.py) -- bu, "repo'da hic lockfile yok"
ile "repo'nun hic bagimliligi yok" durumlarini AYIRT ETMEZ."""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from sqlalchemy.orm import defer

from app.i18n import N_, gettext as _
from app.deps import get_db, get_repo_names, render_page, require_user
from app.finding_sources import image_names_in_scope
from app.infra_queries import SCAN_STALE_HOURS, host_coverage, image_coverage
from core.access import scope_for_user
from core.config import load_settings
from core.models import DEFAULT_REF, Image, Repository, ScanRun, ScanTrigger, User

router = APIRouter()
_settings = load_settings()

STALE_DAYS_THRESHOLD = 7
STALE_TRIGGER_MINUTES = 30
UNMATCHED_LOOKBACK_DAYS = 7

BLIND_SPOT_LABELS = {
    "vendored": N_("Vendored/commit'lenmiş kütüphane dizinleri (taranmaz)"),
    "minified": N_("Minified JS/CSS (gömülü kütüphane olabilir, taranmaz)"),
    "submodule": N_("Git submodule'ler (içeriği bu repoda taranmaz)"),
    "unrecognized_manifest": N_("Tanınmayan manifest/lockfile türleri"),
    "manifest_without_lockfile": N_("Lockfile'ı olmayan manifest'ler"),
    "git_url_dependency": N_("Git/URL/yerel bağımlılıklar (advisory eşleşmesi yapılamaz)"),
    "unpinned_requirement": N_("requirements.txt'te sürümü sabitlenmemiş satırlar"),
    "manifest_spec_unparsed": N_("package.json'da sürüm aralığı olmayan şartnameler (dist-tag/git/URL/workspace) — aralık eşleşmesi yapılamaz"),
}


def _row(kind, name, href, last, tone, status, hint=""):
    return {"kind": kind, "name": name, "href": href, "last": last, "tone": tone, "status": status, "hint": hint}


def viewer_rows(db, scope, repos, latest_by_repo, stale_days, hcov, now):
    """Goruntuleyicinin sade kapsam tablosu (2026-12-25, kullanici: "cok sade gosterelim"): sorumlu oldugu her
    kaynak icin TEK satir ve TEK durum. Oncelik: tarama sorunu > bilgi > guncel. Sorunlu satirlar uste."""
    rows = []
    for repo in repos:
        run = latest_by_repo.get(repo.github_repo_id)
        last = (run.finished_at or run.started_at) if run else None
        href = f"/repositories/{repo.github_repo_id}"
        if repo.scan_excluded or not repo.is_active:
            row = _row("repo", repo.full_name, href, last, "neutral", _("Taranmıyor"), _("Yönetici bu repoyu taramadan çıkardı."))
        elif run is None:
            row = _row("repo", repo.full_name, href, None, "warning", _("Henüz taranmadı"), _("İlk tarama bekleniyor."))
        elif run.status in ("partial", "failed", "needs_review"):
            row = _row("repo", repo.full_name, href, last, "warning", _("Son tarama tamamlanamadı"), _("Bulgular eksik olabilir."))
        elif repo.archived:
            row = _row("repo", repo.full_name, href, last, "neutral", _("Arşivlenmiş repo"))
        elif repo.github_repo_id in stale_days:
            row = _row("repo", repo.full_name, href, last, "warning", _("%(n)d gündür taranmadı") % {"n": stale_days[repo.github_repo_id]})
        elif not (run.details or {}).get("files"):
            row = _row("repo", repo.full_name, href, last, "neutral", _("Bağımlılık dosyası yok"), _("Taranacak bağımlılık bulunamadı."))
        else:
            row = _row("repo", repo.full_name, href, last, "success", _("Güncel"))
        rows.append(row)

    # Imajlar "Bana atananlar" ile ayni kural: ad basina tek satir, durum o adin en son taranan surumunden.
    names = image_names_in_scope(db, scope)
    by_digest = {i.digest: i for i in db.scalars(select(Image).options(defer(Image.sbom_gz)).where(
        Image.digest.in_(sorted({d for ds in names.values() for d in ds})))).all()} if names else {}
    epoch = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    for name, digests in names.items():
        image = max((by_digest[d] for d in digests if d in by_digest), key=lambda i: i.last_matched_at or epoch, default=None)
        if image is None:
            continue
        href, last = f"/infra/images/{image.digest}", image.last_matched_at
        if image.status in ("not_assessed", "failed"):
            row = _row("image", name, href, last, "warning", _("Taranamadı"), _("İmaj indirilemedi ya da içeriği okunamadı."))
        elif image.status != "ready" or last is None:
            row = _row("image", name, href, last, "warning", _("Henüz taranmadı"), _("İlk tarama bekleniyor."))
        elif image.last_match_status != "success":
            row = _row("image", name, href, last, "warning", _("Son tarama tamamlanamadı"), _("Bulgular eksik olabilir."))
        elif (now - last).total_seconds() > SCAN_STALE_HOURS * 3600:
            row = _row("image", name, href, last, "warning", _("Tarama gecikti"))
        else:
            row = _row("image", name, href, last, "success", _("Güncel"))
        rows.append(row)

    failed, never, stale, partial = ({h.id for h in hcov[k]} for k in ("collect_failed", "never", "stale", "partial"))
    for host in hcov["hosts"]:
        href, last = f"/infra/servers/{host.id}", host.last_success_scan_at
        if not host.enabled:
            row = _row("host", host.hostname, href, last, "neutral", _("Taranmıyor"), _("Yönetici bu sunucunun taramasını kapattı."))
        elif host.id in failed:
            hint = (_("Sunucunun SSH anahtarı değişmiş; yönetici onaylayana kadar toplama durur.")
                    if host.last_collect_error == "host_key_mismatch" else _("Sunucuya bağlanılamadı ya da bilgi toplanamadı."))
            row = _row("host", host.hostname, href, last, "warning", _("Son tarama başarısız"), hint)
        elif host.id in never:
            row = _row("host", host.hostname, href, None, "warning", _("Henüz taranmadı"), _("İlk tarama bekleniyor."))
        elif host.id in partial:
            row = _row("host", host.hostname, href, last, "warning", _("Son tarama tamamlanamadı"), _("Bulgular eksik olabilir."))
        elif host.id in stale:
            row = _row("host", host.hostname, href, last, "warning", _("Tarama gecikti"))
        else:
            row = _row("host", host.hostname, href, last, "success", _("Güncel"))
        rows.append(row)
    order = {"warning": 0, "neutral": 1, "success": 2}
    return sorted(rows, key=lambda r: (order[r["tone"]], r["kind"], r["name"].lower()))


@router.get("/coverage")
def coverage(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    scope = scope_for_user(db, user)
    latest_ids_subq = (
        select(ScanRun.repo_id, func.max(ScanRun.id).label("max_id"))
        .where(ScanRun.run_type == "extraction", ScanRun.repo_id.is_not(None), ScanRun.ref == DEFAULT_REF,
               scope.repo_clause(ScanRun.repo_id))
        .group_by(ScanRun.repo_id)
        .subquery()
    )
    latest_runs = db.execute(
        select(ScanRun).join(latest_ids_subq, ScanRun.id == latest_ids_subq.c.max_id)
    ).scalars().all()

    repos = db.execute(select(Repository).where(scope.clause(Repository))).scalars().all()
    repo_by_id = {r.github_repo_id: r for r in repos}
    latest_by_repo = {r.repo_id: r for r in latest_runs}

    now = dt.datetime.now(dt.timezone.utc)

    lockfile_less = []
    partial_or_failed = []
    stale = []
    for run in latest_runs:
        files = (run.details or {}).get("files") or []
        if not files:
            lockfile_less.append(run)
        if run.status in ("partial", "failed", "needs_review"):
            partial_or_failed.append(run)
        reference_time = run.finished_at or run.started_at
        if reference_time and (now - reference_time).days >= STALE_DAYS_THRESHOLD:
            stale.append((run, (now - reference_time).days))

    never_scanned = [r for r in repos if r.is_active and r.github_repo_id not in latest_by_repo]

    stale_trigger_cutoff = now - dt.timedelta(minutes=STALE_TRIGGER_MINUTES)
    lagging_triggers = db.execute(
        select(ScanTrigger)
        .where(ScanTrigger.consumed_at.is_(None), ScanTrigger.created_at < stale_trigger_cutoff,
               scope.repo_clause(ScanTrigger.repo_id))
        .order_by(ScanTrigger.created_at)
        .limit(200)
    ).scalars().all()

    if user.role != "admin":
        # Goruntuleyici: tek sade tablo; yoneticinin ayrintili kapsam bolumleri hesaplanmaz.
        rows = viewer_rows(db, scope, repos, latest_by_repo, {run.repo_id: days for run, days in stale},
                           host_coverage(db, _settings.rhel_validated, scope=scope), now)
        return render_page(request, "coverage.html", {"rows": rows}, user=user)

    archived_or_fork = [r for r in repos if r.archived or r.fork]

    repo_ids = {run.repo_id for run in (lockfile_less + partial_or_failed)} | {r.github_repo_id for r in never_scanned}
    repo_ids |= {t.repo_id for t in lagging_triggers} | {r.github_repo_id for r in archived_or_fork}
    # R5 kor nokta envanteri (son extraction'lardan): kategori -> toplam + repo bazli.
    blind_spots = {}
    for run in latest_runs:
        for category, info in ((run.details or {}).get("blind_spots") or {}).items():
            bucket = blind_spots.setdefault(category, {"total": 0, "repos": []})
            bucket["total"] += int(info.get("count", 0))
            bucket["repos"].append({"repo_id": run.repo_id, "count": int(info.get("count", 0)), "samples": info.get("samples", [])})
    for bucket in blind_spots.values():
        bucket["repos"].sort(key=lambda r: -r["count"])
    repo_ids |= {r["repo_id"] for b in blind_spots.values() for r in b["repos"]}

    # B2 guvenlik agi: OSV'nin zafiyetli bildirdigi ama envanterde karsiligi bulunamayan paketler.
    unmatched_cutoff = now - dt.timedelta(days=UNMATCHED_LOOKBACK_DAYS)
    unmatched_runs = [
        r for r in db.execute(
            select(ScanRun).where(ScanRun.run_type.in_(["immediate_match", "daily_match"]), ScanRun.started_at >= unmatched_cutoff,
                                  scope.repo_clause(ScanRun.repo_id))
            .order_by(ScanRun.id.desc()).limit(500)
        ).scalars().all()
        if (r.details or {}).get("unmatched_vulnerable_packages")
    ][:50]
    repo_ids |= {r.repo_id for r in unmatched_runs if r.repo_id is not None}

    # B3 (advisory kaynagi tazeligi) KALDIRILDI: health.html'deki "Advisory verisi
    # tazeligi" tablosuyla BIREBIR AYNI veriyi iki ayri yerde gosteriyordu
    # (kullanici geri bildirimi). Artik tek yer: /health (bkz. health_nav makrosu).
    repo_names = get_repo_names(db, list(repo_ids))

    return render_page(
        request, "coverage.html",
        {
            "lockfile_less": lockfile_less, "partial_or_failed": partial_or_failed,
            "stale": stale, "never_scanned": never_scanned, "lagging_triggers": lagging_triggers,
            "archived_or_fork": archived_or_fork, "repo_names": repo_names,
            "stale_days_threshold": STALE_DAYS_THRESHOLD, "stale_trigger_minutes": STALE_TRIGGER_MINUTES,
            "blind_spots": blind_spots, "blind_spot_labels": BLIND_SPOT_LABELS, "unmatched_runs": unmatched_runs,
            "img": image_coverage(db, _settings.host_image_scan_enabled, scope=scope),
            "hcov": host_coverage(db, _settings.rhel_validated, scope=scope),
        },
        user=user,
    )
