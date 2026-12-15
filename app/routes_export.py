"""A9 Export ve API (master_prompt.md 6): "bulgu listesi/audit icin CSV ve
JSON export (denetim kaniti)". Ayni filtre/erisim kurallari liste
sayfalariyla BIREBIR: findings/secrets viewer+admin, audit-log SADECE admin
(panelde zaten gordugu veriyle ayni -- A2 Blast Radius paragrafiyla ayni
RBAC mantigi)."""

from __future__ import annotations

import csv
import io
import re
from typing import Any, Iterable

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session as DbSession

from app import remediation_brief
from app.auth_service import record_audit
from app.routes_audit import audit_query
from app.finding_queries import finding_query, secret_query
from app.health_queries import build_health
from app.deps import get_db, get_repo_names, require_admin, require_user
from core.access import scope_for_user
from core.branding import FILE_PREFIX
from core.config import load_settings
from core.models import AuditLog, Finding, Host, SecretFinding, User

router = APIRouter()
_settings = load_settings()

_FINDING_FIELDS = [
    "id", "repo", "lockfile_path", "ecosystem", "purl", "package_name", "version",
    "canonical_vulnerability_id", "aliases", "severity_cvss_score", "kev", "epss_score",
    "fix_status", "fix_version", "verification_status", "lifecycle_status",
    "first_seen_at", "last_seen_at", "resolved_at",
]

_SECRET_FIELDS = [
    "id", "repo", "rule_id", "file_path", "present_in_current_code", "lifecycle_status",
    "tags", "first_seen_at", "last_seen_at", "rotated_at", "rotation_note",
]

_AUDIT_FIELDS = ["id", "created_at", "actor_username", "action", "target_type", "target_id", "detail"]


# Elektronik tablo programlari bu karakterlerle baslayan hucreyi FORMUL sayar. Paket adi, dosya yolu,
# sunucu/container adi ve gerekce metinleri GUVENILMEYEN oldugundan basa tek tirnak eklenir.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = "; ".join(str(v) for v in value)
    elif isinstance(value, dict):
        value = str(value)
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _attachment(filename: str) -> dict[str, str]:
    """Tum CSV / JSON indirmelerinin adi uygulama onekiyle baslar (ör. stackguard-findings.csv)."""
    return {"Content-Disposition": f'attachment; filename="{FILE_PREFIX}-{filename}"'}


def csv_response(fieldnames: list[str], rows: Iterable[dict[str, Any]], filename: str) -> Response:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: csv_cell(v) for k, v in row.items()})
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers=_attachment(filename))


def json_response(rows: list[dict[str, Any]], filename: str) -> JSONResponse:
    return JSONResponse(rows, headers=_attachment(filename))


def _finding_row(f: Finding, repo_names: dict[int, str]) -> dict[str, Any]:
    return {
        "id": f.id, "repo": repo_names.get(f.repo_id, f.repo_id), "lockfile_path": f.lockfile_path,
        "ecosystem": f.ecosystem, "purl": f.purl, "package_name": f.package_name, "version": f.version,
        "canonical_vulnerability_id": f.canonical_vulnerability_id, "aliases": ",".join(f.aliases or []),
        "severity_cvss_score": f.severity_cvss_score, "kev": f.kev, "epss_score": f.epss_score,
        "fix_status": f.fix_status, "fix_version": f.fix_version,
        "verification_status": f.verification_status, "lifecycle_status": f.lifecycle_status,
        "first_seen_at": f.first_seen_at, "last_seen_at": f.last_seen_at, "resolved_at": f.resolved_at,
    }


def _secret_row(s: SecretFinding, repo_names: dict[int, str]) -> dict[str, Any]:
    return {
        "id": s.id, "repo": repo_names.get(s.repo_id, s.repo_id), "rule_id": s.rule_id, "file_path": s.file_path,
        "present_in_current_code": s.present_in_current_code, "lifecycle_status": s.lifecycle_status,
        "tags": ",".join(s.tags or []), "first_seen_at": s.first_seen_at, "last_seen_at": s.last_seen_at,
        "rotated_at": s.rotated_at, "rotation_note": s.rotation_note,
    }


def _audit_row(a: AuditLog) -> dict[str, Any]:
    return {
        "id": a.id, "created_at": a.created_at, "actor_username": a.actor_username, "action": a.action,
        "target_type": a.target_type, "target_id": a.target_id, "detail": a.detail,
    }


def _finding_rows(request: Request, db: DbSession, user: User):
    query, *_ = finding_query(db, Finding, scope_for_user(db, user), request.query_params, export=True)
    findings = db.execute(query.limit(5000)).scalars().all()
    repo_names = get_repo_names(db, [f.repo_id for f in findings])
    return [_finding_row(f, repo_names) for f in findings]


def _secret_rows(request: Request, db: DbSession, user: User):
    params = request.query_params
    query, _ = secret_query(db, scope_for_user(db, user), params.get("status", ""), params.get("repo", ""), params.get("q", ""))
    order = [SecretFinding.first_seen_at.desc(), SecretFinding.id]
    if "filtered" in params or "repo" in params:
        order.insert(0, SecretFinding.present_in_current_code.desc())
    findings = db.execute(query.order_by(*order).limit(5000)).scalars().all()
    repo_names = get_repo_names(db, [f.repo_id for f in findings])
    return [_secret_row(f, repo_names) for f in findings]


@router.get("/findings/export.csv")
def export_findings_csv(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    rows = _finding_rows(request, db, user)
    return csv_response(_FINDING_FIELDS, rows, "findings.csv")


@router.get("/findings/export.json")
def export_findings_json(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    rows = _finding_rows(request, db, user)
    return json_response([{k: str(v) if v is not None else None for k, v in row.items()} for row in rows], "findings.json")


@router.get("/secrets/export.csv")
def export_secrets_csv(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    rows = _secret_rows(request, db, user)
    return csv_response(_SECRET_FIELDS, rows, "secret_findings.csv")


@router.get("/secrets/export.json")
def export_secrets_json(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_user)):
    rows = _secret_rows(request, db, user)
    return json_response([{k: str(v) if v is not None else None for k, v in row.items()} for row in rows],
                         "secret_findings.json")


@router.get("/audit-log/export.csv")
def export_audit_log_csv(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    entries = db.execute(audit_query(request.query_params).limit(5000)).scalars().all()
    rows = [_audit_row(a) for a in entries]
    return csv_response(_AUDIT_FIELDS, rows, "audit_log.csv")


_ALL_LABEL = {"repo": "tüm repolar", "image": "tüm imajlar", "host": "tüm sunucular"}
_OWN_LABEL = {"repo": "sorumlu olduğunuz repolar", "image": "sorumlu olduğunuz imajlar",
              "host": "sorumlu olduğunuz sunucular"}


@router.get("/remediation-brief.md")
def export_remediation_brief(
    source: str = "repo", repo: int | None = None, host: int | None = None, image: str = "", mask: str = "",
    db: DbSession = Depends(get_db), user: User = Depends(require_user),
):
    """Yapay zeka icin giderme brifi (app/remediation_brief.py). Kapsam disi hedef -> 404 (varlik sizdirilmaz)."""
    if source not in remediation_brief.SOURCES:
        raise HTTPException(status_code=404, detail="bilinmeyen kaynak")
    scope = scope_for_user(db, user)
    masked = mask == "1"
    target: dict[str, Any] = {}
    label = _ALL_LABEL[source] if scope.unrestricted else _OWN_LABEL[source]
    suffix = ""
    if source == "repo" and repo is not None:
        if not scope.can_repo(repo):
            raise HTTPException(status_code=404, detail="repo bulunamadi")
        target["repo_id"] = repo
        label = "repo " + ("(gizli ad)" if masked else get_repo_names(db, [repo]).get(repo, str(repo)))
        suffix = f"-{repo}"
    elif source == "host" and host is not None:
        row = db.get(Host, host)
        if row is None or not scope.can_host(host):
            raise HTTPException(status_code=404, detail="sunucu bulunamadi")
        target["host_id"] = host
        label = "sunucu " + ("(gizli ad)" if masked else row.hostname)
        suffix = f"-{host}"
    elif source == "image" and image:
        if not scope.can_image(image):
            raise HTTPException(status_code=404, detail="imaj bulunamadi")
        target["digest"] = image
        label = "imaj " + ("(gizli ad)" if masked else image[:19])
        suffix = "-" + re.sub(r"[^0-9A-Za-z]", "", image.split(":")[-1])[:12]
    # Sistem sagligi sorunlari (bayat advisory verisi, canary, erisilemeyen sunucu...) brife uyari olarak girer.
    problems = build_health(db, _settings, scope=scope)["problems"]
    content, brief = remediation_brief.build(db, source, scope, scope_label=label, mask=masked,
                                             generated_by=user.username, system_problems=problems, **target)
    record_audit(db, user, "remediation_brief_exported", source, suffix.lstrip("-") or None,
                 {"masked": masked, "findings": brief.finding_count, "actions": len(brief.actions)})
    name = remediation_brief.filename(source, suffix=suffix)
    return Response(content, media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
