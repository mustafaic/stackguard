"""Repo, imaj ve sunucu taramalarının zaman çizelgesi ve özetleri.
Bulgu bazındaki değişiklikler için bkz. app/scan_changes.py.
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy import String, case, func, literal, or_, select, true, union_all
from sqlalchemy.orm import Session as DbSession

from app.deps import clamp_page, filter_local_date
from core.access import image_name_index
from core.digest import image_labels
from app.i18n import N_, gettext as _
from core.access import AccessScope, FULL_ACCESS
from core.repo_cycle import cycle_summary, engine_result
from core.models import CollectionJob, FindingEvent, Host, Image, Job, Repository, ScanRun, ScanTrigger

CATEGORY_RUN_TYPES: dict[str, tuple[str, ...]] = {
    "repo": ("extraction", "immediate_match", "daily_match", "secret_scan"),
    "image": ("image_scan",),
    "host": ("host_scan",),
}
_RUN_TYPE_CATEGORY = {rt: cat for cat, types in CATEGORY_RUN_TYPES.items() for rt in types}
CATEGORY_LABELS: dict[str, str] = {"repo": N_("Repo"), "image": N_("İmaj"), "host": N_("Sunucu")}


TRIGGERS = {
    "scheduled": N_("Zamanlanmış"), "manual": N_("Manuel"), "initial": N_("İlk tarama"),
    "database_update": N_("Veritabanı güncellemesi"), "legacy": N_("Eski kayıt"),
}


def trigger_code(value):
    return value if isinstance(value, str) and value in TRIGGERS else "legacy"


def legacy_pairs():
    """Old engines shared PostgreSQL's transaction timestamp. Only pair unambiguous global runs."""
    engine = ScanRun.scanner_name
    failed = func.count().filter(ScanRun.status == "failed")
    status = case(
        (failed == 2, "failed"),
        ((failed > 0) | (func.count().filter(ScanRun.status == "partial") > 0), "partial"),
        (func.count().filter(ScanRun.status == "needs_review") > 0, "needs_review"),
        else_="success",
    )
    return (select(func.min(ScanRun.id).filter(engine == "osv-scanner").label("primary_id"),
                   func.min(ScanRun.id).filter(engine == "manifest-range").label("partner_id"),
                   status.label("status"))
            .where(ScanRun.run_type == "daily_match", ScanRun.repo_id.is_(None),
                   engine.in_(("osv-scanner", "manifest-range")))
            .group_by(ScanRun.started_at)
            .having(func.count() == 2, func.count(func.distinct(engine)) == 2).subquery())


def grouped_runs(query, status="", *, include_status=False):
    pairs = legacy_pairs()
    if status or include_status:
        query = query.outerjoin(pairs, ScanRun.id == pairs.c.primary_id)
        combined_status = func.coalesce(pairs.c.status, ScanRun.status)
        if status:
            query = query.where(combined_status == status)
        if include_status:
            query = query.add_columns(combined_status)
    return query.where(ScanRun.id.not_in(select(pairs.c.partner_id)))


def _combine_legacy(db, runs):
    ids = [r.id for r in runs if r.run_type == "daily_match" and r.repo_id is None
           and r.scanner_name in ("osv-scanner", "manifest-range")]
    if not ids:
        return {}
    pairs = legacy_pairs().c
    rows = db.execute(select(pairs).where(or_(pairs.primary_id.in_(ids), pairs.partner_id.in_(ids)))).all()
    if not rows:
        return {}
    all_ids = [i for a, b, _ in rows for i in (a, b)]
    records = {r.id: r for r in db.scalars(select(ScanRun).where(ScanRun.id.in_(all_ids)))}
    changes = {}
    for rid, kind, fid in db.execute(select(FindingEvent.scan_run_id, FindingEvent.event_type, FindingEvent.finding_id)
                                    .where(FindingEvent.scan_run_id.in_(all_ids),
                                           FindingEvent.event_type.in_(("RESOLVED", "REOPENED")))):
        changes.setdefault((rid, kind), set()).add(fid)
    combined = {}
    for a, b, status in rows:
        primary, partner = records[a], records[b]
        engines = [engine_result(primary), engine_result(partner)]
        for e, r in zip(engines, (primary, partner)):
            for key in ("resolved", "reopened"):
                e[key] = max(e[key], len(changes.get((r.id, key.upper()), ())))
        cancelled = ((changes.get((a, "RESOLVED"), set()) & changes.get((b, "REOPENED"), set())) |
                     (changes.get((a, "REOPENED"), set()) & changes.get((b, "RESOLVED"), set())))
        # Detached projection keeps both audit records intact, including old direct links.
        view = ScanRun(**{c.name: getattr(primary, c.name) for c in ScanRun.__table__.columns})
        view.status, view.scanner_name = status, "repo-cycle"
        view.finished_at = max((r.finished_at for r in (primary, partner) if r.finished_at), default=None)
        view.details = {**(primary.details or {}), **cycle_summary(engines, len(cancelled)), "legacy_ids": [a, b]}
        view.error = primary.error or partner.error
        view.source_ids, view.cancelled_ids = (a, b), cancelled
        combined[a] = combined[b] = view
    return combined


def run_category(run_type: str) -> str:
    return _RUN_TYPE_CATEGORY.get(run_type, run_type)


def _target_label(run: ScanRun, repo_names: dict, host_names: dict) -> str:
    category = run_category(run.run_type)
    details = run.details or {}
    if category == "repo":
        if run.repo_id is None:
            if run.run_type == "daily_match" and details.get("trigger_reason") == "scheduled":
                return _("Planlı repo kontrolü") if details.get("interval_hours", 24) != 24 else _("Günlük repo kontrolü")
            # Hat B: tek bir repo degil, tum repolarin envanteri yeni yayimlanan aciklarla yeniden eslestirilir.
            return _("Tüm repolar (yeni açık eşleştirmesi)") if run.run_type == "daily_match" else "-"
        return repo_names.get(run.repo_id, f"repo #{run.repo_id}")
    if category == "host":
        host_id = details.get("host_id")
        return host_names.get(host_id, f"sunucu #{host_id}") if host_id else "-"
    if category == "image":
        digest = details.get("digest")
        return digest[7:19] if digest else "-"
    return "-"


def annotate(db: DbSession, runs: list[ScanRun]) -> list[dict]:
    """Her run'a kategori, hedef adi ve ozet bulgu sayilarini (varsa) ekler."""
    combined = _combine_legacy(db, runs)
    runs = [combined.get(r.id, r) for r in runs]
    repo_ids = {r.repo_id for r in runs if r.repo_id is not None}
    host_ids = {(r.details or {}).get("host_id") for r in runs if run_category(r.run_type) == "host"}
    host_ids.discard(None)
    repo_names: dict = {}
    if repo_ids:
        rows = db.execute(select(Repository.github_repo_id, Repository.full_name).where(Repository.github_repo_id.in_(repo_ids))).all()
        repo_names = dict(rows)
    host_names: dict = {}
    if host_ids:
        rows = db.execute(select(Host.id, Host.hostname).where(Host.id.in_(host_ids))).all()
        host_names = dict(rows)
    digests = {(run.details or {}).get("digest") for run in runs if run.run_type == "image_scan"}
    labels = image_labels(db, sorted(d for d in digests if isinstance(d, str) and d)) if digests else {}
    legacy = [r.id for r in runs if r.scanner_name == "manifest-range" and "reopened" not in (r.details or {})]
    reopened = {}
    if legacy:
        reopened = dict(db.execute(
            select(FindingEvent.scan_run_id, func.count())
            .where(FindingEvent.scan_run_id.in_(legacy), FindingEvent.event_type == "REOPENED")
            .group_by(FindingEvent.scan_run_id)
        ).all())
    out = []
    for run in runs:
        details = run.details or {}
        out.append({
            "trigger": TRIGGERS[trigger_code(details.get("trigger_reason"))],
            "run": run, "category": run_category(run.run_type), "target": _target_label(run, repo_names, host_names),
            "image_name": labels.get(details.get("digest")) if run.run_type == "image_scan" else None,
            "created": details.get("created"), "resolved": details.get("resolved"),
            "reopened": details.get("reopened", reopened.get(run.id)),
            "findings": details.get("findings"),
        })
    return out


def run_scope_clause(scope: AccessScope):
    """Goruntuleyici yalniz kendi kaynaklarinin taramalarini gorur: repo kosulari `repo_id`, sunucu ve imaj
    kosulari `details.host_id` / `details.digest` uzerinden. Kaynagi olmayan (toplu) kosular yalniz yoneticiye."""
    if scope.unrestricted:
        return true()
    host_id = ScanRun.details["host_id"].astext
    digest = ScanRun.details["digest"].astext
    return or_(
        scope.repo_clause(ScanRun.repo_id),
        ScanRun.run_type.in_(CATEGORY_RUN_TYPES["host"]) & host_id.in_([str(h) for h in sorted(scope.host_ids)] or [""]),
        ScanRun.run_type.in_(CATEGORY_RUN_TYPES["image"]) & digest.in_(sorted(scope.image_digests) or [""]),
    )


def run_allowed(run: ScanRun, scope: AccessScope) -> bool:
    if scope.unrestricted:
        return True
    category = run_category(run.run_type)
    details = run.details or {}
    if category == "repo":
        return run.repo_id is not None and scope.can_repo(run.repo_id)
    if category == "host":
        return scope.can_host(details.get("host_id"))
    if category == "image":
        return scope.can_image(details.get("digest"))
    return False


def list_runs(db: DbSession, category: str = "", page: int = 1, page_size: int = 50,
              scope: AccessScope = FULL_ACCESS, *, status="", q="", date="") -> tuple[list[dict], int, int]:
    run_types = CATEGORY_RUN_TYPES.get(category)
    query = select(ScanRun).where(run_scope_clause(scope))
    if run_types:
        query = query.where(ScanRun.run_type.in_(run_types))
    query = filter_local_date(query, ScanRun.started_at, date)
    if scope.unrestricted and category in ("", "repo") and not q.strip():
        query = grouped_runs(query, status)
    elif status:
        query = query.where(ScanRun.status == status)
    if q.strip():
        term = q.strip()
        repos = select(Repository.github_repo_id).where(Repository.full_name.icontains(term, autoescape=True))
        hosts = select(Host.id.cast(String)).where(Host.hostname.icontains(term, autoescape=True))
        digests = {d for name, versions in image_name_index(db).items() if term.casefold() in name.casefold() for d in versions}
        digest = ScanRun.details["digest"].astext
        query = query.where(or_(
            ScanRun.repo_id.in_(repos),
            (ScanRun.run_type == "host_scan") & ScanRun.details["host_id"].astext.in_(hosts),
            (ScanRun.run_type == "image_scan") & (digest.icontains(term, autoescape=True) | digest.in_(digests)),
        ))
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    page = clamp_page(page, page_size, total)
    runs = db.execute(
        query.order_by(ScanRun.started_at.desc(), ScanRun.id.desc()).offset((page - 1) * page_size).limit(page_size)
    ).scalars().all()
    return annotate(db, runs), total, page


def last_run(db: DbSession, category: str, scope: AccessScope = FULL_ACCESS) -> Optional[ScanRun]:
    run_types = CATEGORY_RUN_TYPES[category]
    run = db.scalar(select(ScanRun).where(ScanRun.run_type.in_(run_types), run_scope_clause(scope))
                    .order_by(ScanRun.started_at.desc(), ScanRun.id.desc()).limit(1))
    return _combine_legacy(db, [run]).get(run.id, run) if run else None


def active_scans(db: DbSession, category: str, scope: AccessScope, *, include_images: bool) -> tuple[list, int]:
    """Show queued requests and active jobs without exposing worker payloads or host credentials."""
    queries = []
    if category in ("", "repo"):
        active_repo_ids = select(Job.repo_id).where(
            Job.repo_id.is_not(None), Job.status.in_(("pending", "running")),
        )
        queries.extend([
            select(literal("repo"), Repository.full_name, Job.status, Job.created_at)
            .join(Repository, Repository.github_repo_id == Job.repo_id)
            .where(Job.status.in_(("pending", "running")), scope.clause(Repository)),
            select(literal("repo"), Repository.full_name, literal("pending"), func.min(ScanTrigger.created_at))
            .join(Repository, Repository.github_repo_id == ScanTrigger.repo_id)
            .where(ScanTrigger.consumed_at.is_(None), ScanTrigger.repo_id.not_in(active_repo_ids), scope.clause(Repository))
            .group_by(Repository.github_repo_id),
        ])
    if category in ("", "host"):
        active_host_ids = select(CollectionJob.host_id).where(CollectionJob.status.in_(("pending", "running")))
        queries.extend([
            select(literal("host"), Host.hostname, CollectionJob.status, CollectionJob.created_at)
            .join(Host, Host.id == CollectionJob.host_id)
            .where(CollectionJob.status.in_(("pending", "running")), scope.clause(Host)),
            select(literal("host"), Host.hostname, literal("pending"), Host.collect_requested_at)
            .where(Host.enabled.is_(True), Host.collect_requested_at.is_not(None),
                   or_(Host.last_collect_at.is_(None), Host.collect_requested_at > Host.last_collect_at),
                   Host.id.not_in(active_host_ids), scope.clause(Host)),
        ])
    if include_images and category in ("", "image"):
        queries.append(
            select(literal("image"), Image.digest, literal("pending"), Image.created_at)
            .where(Image.status == "pending", Image.scan_excluded.is_(False), scope.clause(Image)),
        )
    if not queries:
        return [], 0
    pending = union_all(*queries).subquery()
    category_col, target, status, since = tuple(pending.c)
    projection = select(category_col.label("category"), target.label("target"), status.label("status"),
                        since.label("since"), func.count().over().label("total"))
    rows = db.execute(projection.order_by(since.desc(), target).limit(50)).mappings().all()
    return rows, rows[0]["total"] if rows else 0
