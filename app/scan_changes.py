"""Finding changes recorded by a scan, independent of the current finding status."""
from sqlalchemy import func, select

from app.pagination import Page
from core.finding_model import MANIFEST_REASON_PREFIX
from core.models import (
    Finding, FindingEvent, FindingSource, HostFinding, HostFindingEvent, ImageFinding, ImageFindingEvent,
    Repository, SecretFinding, SecretFindingEvent,
)

_TYPES = ("created", "resolved", "reopened")


def _source(run):
    details = run.details or {}
    if run.run_type == "host_scan":
        return HostFinding, HostFindingEvent, HostFinding.host_id == details.get("host_id"), "/infra/host-findings/"
    if run.run_type == "image_scan":
        return ImageFinding, ImageFindingEvent, ImageFinding.image_digest == details.get("digest"), "/infra/findings/"
    if run.run_type == "secret_scan":
        return SecretFinding, SecretFindingEvent, SecretFinding.repo_id == run.repo_id, "/secrets/"
    target = Finding.repo_id == run.repo_id if run.repo_id is not None else run.run_type == "daily_match"
    return Finding, FindingEvent, target, "/findings/"


def _run_ids(run):
    return getattr(run, "source_ids", (run.id,))


def _linked(model, run):
    if model is Finding:
        return model.id.in_(select(FindingSource.finding_id).where(FindingSource.scan_run_id.in_(_run_ids(run))))
    return model.last_scan_run_id == run.id


def _legacy(model, run, kind):
    """Additional evidence for old runs if the event link could not be recovered."""
    if kind == "resolved" and model is Finding:
        return Finding.resolved_scan_run_id.in_(_run_ids(run))
    if kind == "created" and model is Finding:
        # The first source is inserted with the finding, later scans append sources.
        first = (select(FindingSource.scan_run_id).where(FindingSource.finding_id == Finding.id)
                 .order_by(FindingSource.id).limit(1).scalar_subquery())
        return _linked(model, run) & first.in_(_run_ids(run))
    if kind == "created" and run.finished_at:
        return model.first_seen_at.between(run.started_at, run.finished_at)
    if kind == "resolved" and model in (HostFinding, ImageFinding):
        return _linked(model, run) & (model.resolved_reason == "not_present_in_latest_successful_scan")
    return None


def _change_query(db, run, model, event, base, kind, expected):
    key = event.secret_finding_id if model is SecretFinding else event.finding_id
    events = select(key).where(event.scan_run_id.in_(_run_ids(run)), event.event_type == kind.upper())
    if kind in ("resolved", "reopened") and getattr(run, "cancelled_ids", None):
        base = base.where(model.id.not_in(run.cancelled_ids))
    query = base.where(model.id.in_(events))
    count = db.scalar(query.with_only_columns(func.count(model.id)))
    if count >= expected:
        return query, count
    condition = _legacy(model, run, kind)
    if condition is None:
        return query, count
    candidates = base.where(model.id.in_(events) | condition)
    found = db.scalar(candidates.with_only_columns(func.count(model.id)))
    # Time ranges alone are ambiguous if more than one scan contributed
    # findings. Never silently add a larger batch than the recorded total.
    if found > expected or (kind == "created" and model is not Finding and found != expected):
        return query, count
    return candidates, found


def scan_findings(db, row, scope, params):
    """Each group has its own page so new findings never crowd out closures."""
    run = row["run"]
    # A repository check has a dependency part and a secret part; every other scan is a single part.
    parts = [(prefix, part, {kind: (part.details or {}).get(kind) for kind in _TYPES})
             for prefix, part in getattr(run, "parts", ())] or [("", run, {kind: row[kind] for kind in _TYPES})]
    counts, available = [], {}
    for prefix, part, reported in parts:
        secret = part.run_type == "secret_scan"
        for kind in _TYPES:
            if reported[kind]:
                available[prefix + kind] = (kind, part, reported)
            if any(n is not None for n in reported.values()) and (
                    reported[kind] or kind == "created" or (kind == "resolved" and not secret)):
                counts.append(dict(key=prefix + kind, kind=kind, secret_part=bool(prefix), count=reported[kind] or 0))
    change = params.get("change")
    if change == "linked" and parts[0][1].run_type != "secret_scan":
        selected = {"linked": ("linked", *parts[0][1:])}
    elif change in available:
        selected = {change: available[change]}
    else:
        change = "all"
        selected = available
    groups = []
    for key, (kind, part, expected) in selected.items():
        model, event, target, href = _source(part)
        base = select(model).where(scope.clause(model), target)
        if kind == "linked":
            query = base.where(_linked(model, part))
            total = db.scalar(query.with_only_columns(func.count(model.id)))
        else:
            query, total = _change_query(db, part, model, event, base, kind, expected[kind])
        page_key = f"{key}_page" if change == "all" else "page"
        page = Page.from_params(params, page_key, total)
        items = db.scalars(page.apply(query.order_by(model.id))).all()
        # Earlier matchers sometimes closed one another's findings for the same file.
        cross_match = (kind == "resolved" and model is Finding and part.scanner_name in ("manifest-range", "osv-scanner")
                       and any((f.needs_review_reason or "").startswith(MANIFEST_REASON_PREFIX)
                               != (part.scanner_name == "manifest-range") for f in items))
        groups.append(dict(key=key, kind=kind, secret=model is SecretFinding, secret_part=key.startswith("secret_"),
                           href=href, findings=items, page=page, cross_match=cross_match,
                           reported=total if kind == "linked" else expected[kind]))
    repos = {}
    if run.run_type == "daily_match" and run.repo_id is None and groups:
        repo_ids = {f.repo_id for group in groups for f in group["findings"]}
        repos = dict(db.execute(select(Repository.github_repo_id, Repository.full_name)
                                .where(Repository.github_repo_id.in_(repo_ids))).all())
    return dict(groups=groups, counts=counts, change=change, repo_names=repos)
