"""Summary shared by daily checks and the read-only view of older two-engine runs."""

from sqlalchemy import select

from core.models import Repository

CHANGE_KEYS = ("created", "resolved", "reopened")


def in_daily_scope(model):
    """The two engines and their freshness checks must respect disabled repositories."""
    disabled = select(Repository.github_repo_id).where(
        Repository.scan_excluded.is_(True) | Repository.is_active.is_(False)
    )
    return model.repo_id.not_in(disabled)


def engine_result(run):
    details = run.details or {}
    return {"name": run.scanner_name, "status": run.status,
            **{k: details.get(k) or 0 for k in CHANGE_KEYS}}


def cycle_status(statuses):
    statuses = set(statuses)
    if statuses == {"failed"}:
        return "failed"
    if statuses.intersection({"failed", "partial"}):
        return "partial"
    return "needs_review" if "needs_review" in statuses else "success"


def cycle_summary(engines, cancelled=0):
    totals = {k: sum(e[k] for e in engines) for k in CHANGE_KEYS}
    for key in ("resolved", "reopened"):
        totals[key] -= cancelled
    return {**totals, "engines": engines, "cancelled": cancelled}
