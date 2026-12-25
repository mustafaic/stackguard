"""Apply panel status decisions to the displayed finding and its open copies."""

from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import select

from app.auth_service import record_audit
from core.access import scope_for_user
from core.finding_actions import MANUAL_ALLOWED_STATUSES, StatusError, apply_manual_status
from core.finding_dedupe import GROUP_FIELDS, OPEN_STATUSES, clusters, package_clause
from core.models import AuditLog

_ACTION = "finding_status_changed"
# Kaynak sahipleri (goruntuleyici) kendi kaynaklarinin bulgu durumunu degistirebilir (2026-12-25); risk kabulu
# yalniz yoneticide: sahip bu durumu ne verebilir ne de yoneticinin verdigi risk kabulunu degistirebilir.
OWNER_BLOCKED_STATUSES = frozenset({"ACCEPTED_RISK"})


def statuses_for(user, statuses):
    """Durum seceneklerinden kullanicinin verebildikleri (siralı)."""
    return sorted(s for s in statuses if user.role == "admin" or s not in OWNER_BLOCKED_STATUSES)


def can_set_status(user, current_status) -> bool:
    return user.role == "admin" or current_status not in OWNER_BLOCKED_STATUSES


def check_owner_decision(user, current_status, new_status) -> None:
    """Goruntuleyici icin: risk kabulu verilemez ve yoneticinin verdigi risk kabulu degistirilemez (403)."""
    if user.role != "admin" and (new_status in OWNER_BLOCKED_STATUSES or current_status in OWNER_BLOCKED_STATUSES):
        raise HTTPException(status_code=403, detail="risk kabulunu yalniz yoneticiler verebilir")


def _previous_decisions(db, target_type, findings):
    target_ids = [str(f.id) for f in findings]
    rows = db.execute(
        select(AuditLog.target_id, AuditLog.detail)
        .where(AuditLog.action == _ACTION, AuditLog.target_type == target_type, AuditLog.target_id.in_(target_ids))
        .distinct(AuditLog.target_id).order_by(AuditLog.target_id, AuditLog.id.desc())
    ).all()
    return {target_id: (detail or {}).get("decision_id") for target_id, detail in rows}


def change_finding_status(db, model, event_model, target_type, finding_id, new_status, reason, user, *,
                          require_reason=True):
    """Return False for a missing/out-of-scope ID. Valid decisions share one transaction."""
    finding = db.get(model, finding_id)
    if finding is None:
        return False
    scope = scope_for_user(db, user)
    source = getattr(finding, GROUP_FIELDS[model][0])
    if not scope.allows({"finding": "repo", "image_finding": "image", "host_finding": "host"}[target_type], source):
        return False

    # Lock the package in ID order, even when two requests target different
    # copies. Reload lifecycle status after a concurrent decision commits.
    package = list(db.scalars(
        select(model).where(scope.clause(model), package_clause(model, finding))
        .order_by(model.id).with_for_update().execution_options(populate_existing=True)
    ))
    finding = next((f for f in package if f.id == finding_id), None)
    if finding is None:
        return False
    check_owner_decision(user, finding.lifecycle_status, new_status)
    if new_status not in MANUAL_ALLOWED_STATUSES:
        raise StatusError("bu durum panelden elle ayarlanamaz")

    eligible = [f for f in package if f.id == finding_id or f.lifecycle_status in OPEN_STATUSES]
    if finding.lifecycle_status not in OPEN_STATUSES:
        # Reopen members of the same recorded decision. A separately
        # suppressed copy in the same package keeps its own decision.
        closed = [f for f in package if f.lifecycle_status == finding.lifecycle_status]
        decisions = _previous_decisions(db, target_type, closed)
        prior = decisions.get(str(finding_id))
        if prior:
            eligible.extend(f for f in closed if f.id != finding_id and decisions.get(str(f.id)) == prior)

    members = next(group for group in clusters(eligible, GROUP_FIELDS[model]) if finding in group)
    changed = [member for member in members if member.lifecycle_status != new_status]
    if not changed:
        return True
    decision_id = uuid4().hex
    for member in changed:
        old, new, cleaned = apply_manual_status(db, member, event_model, new_status, user.username, reason,
                                                  require_reason=require_reason)
        record_audit(db, user, _ACTION, target_type, str(member.id),
                     {"from": old, "to": new, "reason": cleaned, "decision_id": decision_id})
    return True
