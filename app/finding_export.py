"""A4: imaj/sunucu/birlesik bulgularin disa aktarma satirlari -- panel indirmeleri ve API AYNI fonksiyonlar.

Varsayilan: acik durumlar (OPEN/IN_PROGRESS/REOPENED); `status` verilirse yalniz o durum. Satir limiti vardir."""

from __future__ import annotations

from typing import Any, Dict, List

from sqlalchemy import Select, select, text
from sqlalchemy.orm import Session

from app.infra_queries import referenced_by_digest, running_by_digest
from app.deps import get_repo_names
from core.access import AccessScope, FULL_ACCESS
from core.finding_dedupe import repeats, shared_id_rows
from core.models import Finding, Host, HostFinding, ImageFinding

OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
ALL_STATUSES = (*OPEN_STATUSES, "RESOLVED", "FALSE_POSITIVE", "NOT_AFFECTED", "ACCEPTED_RISK")
SOURCE_TYPES = ("repo", "image", "host")
EXPORT_LIMIT = 20_000

_COMMON_FIELDS = [
    "package_name", "version", "canonical_vulnerability_id", "aliases", "severity_cvss_score", "kev", "epss_score",
    "fix_status", "fix_version", "fix_note", "engines", "engine_conflict", "lifecycle_status", "first_seen_at",
    "last_seen_at", "resolved_at", "resolved_reason",
]
HOST_FIELDS = ["id", "source_type", "host", "environment", "owner", "source_package", "binary_packages", *_COMMON_FIELDS]
IMAGE_FIELDS = ["id", "source_type", "image_digest", "running_on", "repo_references", "pkg_class", *_COMMON_FIELDS]
UNIFIED_FIELDS = [
    "source_type", "finding_id", "asset", "context", "package_name", "version", "vulnerability_id", "aliases",
    "severity_cvss_score", "kev", "epss_score", "fix_status", "fix_version", "lifecycle_status", "baseline",
    "first_seen_at", "last_seen_at", "resolved_at",
]


def _number(value: Any):
    return float(value) if value is not None else None


def _stamp(value: Any):
    return value.isoformat() if value is not None else None


def _common(f: Any) -> Dict[str, Any]:
    return {
        "package_name": f.package_name, "version": f.version, "canonical_vulnerability_id": f.canonical_vulnerability_id,
        "aliases": list(f.aliases or []), "severity_cvss_score": _number(f.severity_cvss_score), "kev": f.kev,
        "epss_score": _number(f.epss_score), "fix_status": f.fix_status, "fix_version": f.fix_version, "fix_note": f.fix_note,
        "engines": list(f.engines or []), "engine_conflict": f.engine_conflict, "lifecycle_status": f.lifecycle_status,
        "first_seen_at": _stamp(f.first_seen_at), "last_seen_at": _stamp(f.last_seen_at),
        "resolved_at": _stamp(f.resolved_at), "resolved_reason": f.resolved_reason,
    }


def _select(model: Any, status: str, scope: AccessScope):
    query = select(model).where(scope.clause(model))
    if status in ALL_STATUSES:
        query = query.where(model.lifecycle_status == status)
    else:
        query = query.where(model.lifecycle_status.in_(OPEN_STATUSES))
    return query.order_by(model.first_seen_at.desc(), model.id)


def host_rows(db: Session, status: str = "", limit: int = EXPORT_LIMIT,
              scope: AccessScope = FULL_ACCESS, *, query: Select | None = None) -> List[Dict[str, Any]]:
    if query is None:
        query = _select(HostFinding, status, scope)
    findings = db.execute(query.limit(limit)).scalars().all()
    ids = {f.host_id for f in findings}
    hosts = {h.id: h for h in db.execute(select(Host).where(Host.id.in_(ids))).scalars()} if ids else {}
    out = []
    for f in findings:
        host = hosts.get(f.host_id)
        out.append({
            "id": f.id, "source_type": "host", "host": host.hostname if host else str(f.host_id),
            "environment": host.environment if host else None, "owner": host.owner if host else None,
            "source_package": f.source_package,
            "binary_packages": [f"{p.get('name')}@{p.get('version')}" for p in f.binary_packages or []], **_common(f),
        })
    return out


def image_rows(db: Session, status: str = "", limit: int = EXPORT_LIMIT,
               scope: AccessScope = FULL_ACCESS, *, query: Select | None = None) -> List[Dict[str, Any]]:
    if query is None:
        query = _select(ImageFinding, status, scope)
    findings = db.execute(query.limit(limit)).scalars().all()
    digests = list({f.image_digest for f in findings})
    running = running_by_digest(db, digests, scope)
    refs = referenced_by_digest(db, digests, scope)
    names = get_repo_names(db, list({r.repo_id for rows in refs.values() for r in rows}))
    return [{
        "id": f.id, "source_type": "image", "image_digest": f.image_digest,
        "running_on": [f"{h.hostname}/{c.container_name}" for c, h in running.get(f.image_digest, [])],
        "repo_references": [f"{names.get(r.repo_id, r.repo_id)}:{r.path}" for r in refs.get(f.image_digest, [])],
        "pkg_class": f.pkg_class, **_common(f),
    } for f in findings]


# Goruntuleyici kapsami: her kaynak turu kendi bulgu tablosundaki kaynak kolonuyla suzulur (parametreli).
_SCOPED_SQL = (
    " AND ((source_type = 'repo' AND finding_id IN (SELECT id FROM findings WHERE repo_id = ANY(:repo_ids)))"
    " OR (source_type = 'image' AND finding_id IN (SELECT id FROM image_findings WHERE image_digest = ANY(:digests)))"
    " OR (source_type = 'host' AND finding_id IN (SELECT id FROM host_findings WHERE host_id = ANY(:host_ids))))"
)


def unified_rows(db: Session, status: str = "", source_type: str = "", limit: int = EXPORT_LIMIT,
                 scope: AccessScope = FULL_ACCESS, *, dedupe: bool = False) -> List[Dict[str, Any]]:
    """Read the unified view. The machine API uses the original stored rows."""
    statuses = [status] if status in ALL_STATUSES else list(ALL_STATUSES if dedupe and status == "all" else OPEN_STATUSES)
    sources = [source_type] if source_type in SOURCE_TYPES else list(SOURCE_TYPES)
    params: Dict[str, Any] = {"statuses": statuses, "sources": sources, "limit": limit}
    scoped = ""
    if not scope.unrestricted:
        scoped = _SCOPED_SQL
        params.update(repo_ids=sorted(scope.repo_ids), digests=sorted(scope.image_digests),
                      host_ids=sorted(scope.host_ids))
    if dedupe:
        models = {"repo": Finding, "image": ImageFinding, "host": HostFinding}
        for index, source in enumerate(sources):
            model = models[source]
            candidates = shared_id_rows(db, model, scope.clause(model), model.lifecycle_status.in_(statuses))
            hidden = [r.id for r in repeats(model, candidates)]
            if hidden:
                scoped += f" AND (source_type <> :kind_{index} OR finding_id <> ALL(CAST(:hidden_{index} AS bigint[])))"
                params.update({f"kind_{index}": source, f"hidden_{index}": hidden})
    rows = db.execute(text(
        "SELECT * FROM all_findings WHERE lifecycle_status = ANY(:statuses) AND source_type = ANY(:sources)"
        + scoped + " ORDER BY first_seen_at DESC, source_type, finding_id LIMIT :limit"), params).mappings().all()
    out = []
    for r in rows:
        row = {k: r[k] for k in UNIFIED_FIELDS}
        row["severity_cvss_score"], row["epss_score"] = _number(row["severity_cvss_score"]), _number(row["epss_score"])
        for key in ("first_seen_at", "last_seen_at", "resolved_at"):
            row[key] = _stamp(row[key])
        out.append(row)
    return out
