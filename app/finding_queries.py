"""Queries shared by the panel’s finding lists and downloads."""

from sqlalchemy import select

from app.finding_export import ALL_STATUSES, OPEN_STATUSES
from app.finding_sources import host_source, image_source, repo_source, source_clause
from app.list_filters import INFRA_FIX_VALUES, SCA_FIX_VALUES, apply_filters, fix_sort_expr, parse_filters
from app.list_sort import resolve_sort
from core.finding_dedupe import distinct_only
from core.models import Finding, HostFinding, ImageFinding, SecretFinding

_FILTER_KEYS = ("view", "show", "q", "sev", "fix", "kev", "cvss", "sla", "sort", "dir", "repo", "image", "host")


def finding_query(db, model, scope, params, *, export=False):
    status = params.get("status", "")
    if model is not Finding and status not in (*ALL_STATUSES, "all"):
        status = ""
    query = select(model).where(scope.clause(model))
    if status != "all":
        query = query.where(model.lifecycle_status == status if status else model.lifecycle_status.in_(OPEN_STATUSES))

    # The panel's unfiltered download includes all open findings.
    if export and "filtered" not in params and not any(key in params for key in _FILTER_KEYS):
        query = query.where(distinct_only(db, model, query.whereclause))
        return query.order_by(model.first_seen_at.desc(), model.id), None, status, "", "desc"

    digests = None
    if model is ImageFinding:
        source, digests = image_source(db, scope, params.get("image", ""))
        source_column = model.image_digest
    elif model is HostFinding:
        source = host_source(db, scope, params.get("host", ""))
        source_column = model.host_id
    else:
        source = repo_source(db, scope, params.get("repo", ""))
        source_column = model.repo_id

    view = params.get("view") or ("all" if status else "")
    filters = parse_filters(
        view, params.get("show", ""), params.get("sev", ""), params.get("fix", ""),
        params.get("kev", ""), params.get("q", ""), SCA_FIX_VALUES if model is Finding else INFRA_FIX_VALUES,
        cvss=params.get("cvss", ""), source=source, sla=params.get("sla", ""),
    )
    chosen = source_clause(source, source_column, digests=digests)
    if chosen is not None:
        query = query.where(chosen)
    query = apply_filters(db, query, model, filters, count_views=not export)
    columns = {
        "package": model.package_name, "cve": model.canonical_vulnerability_id,
        "severity": model.severity_cvss_score, "status": model.lifecycle_status,
        "fix": fix_sort_expr(model), "first_seen": model.first_seen_at,
    }
    sort, direction, order = resolve_sort(columns, params.get("sort", ""), params.get("dir", "desc"))
    if order is not None:
        query = query.order_by(order, model.id)
    else:
        query = query.order_by(model.kev.desc(), model.severity_cvss_score.desc().nullslast(),
                               model.first_seen_at.desc(), model.id)
    return query, filters, status, sort, direction


def secret_query(db, scope, status, repo, q=""):
    source = repo_source(db, scope, repo)
    if source.value not in {value for value, _ in source.options}:
        source.value = ""
    query = select(SecretFinding).where(scope.clause(SecretFinding))
    if q.strip():
        query = query.where(SecretFinding.rule_id.icontains(q.strip(), autoescape=True)
                            | SecretFinding.file_path.icontains(q.strip(), autoescape=True))
    chosen = source_clause(source, SecretFinding.repo_id)
    if chosen is not None:
        query = query.where(chosen)
    if status != "all":
        query = query.where(SecretFinding.lifecycle_status == (status or "OPEN"))
    return query, source
