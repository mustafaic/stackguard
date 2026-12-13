"""Sistem sagligi (panel): heartbeat, advisory veri tazeligi, zafiyet DB yasi, is kuyrugu. SALT-OKUNUR."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.i18n import N_, gettext as _
from core.access import AccessScope, FULL_ACCESS
from core.health import STATUS_NEVER, STATUS_OK, STATUS_STALE, component_status, components
from core.models import AdvisoryMirrorSync, CollectionJob, Host, Job, SystemHeartbeat
from core.schedule import effective_digest_interval_hours, effective_scan_schedule
from core.settings_store import HOST_KILL_SWITCH_KEY, get_setting

_ORCHESTRATOR_LABEL = N_("Orchestrator (ana servis)")


def _age(now: dt.datetime, ts: Optional[dt.datetime]) -> Optional[int]:
    return None if ts is None else max(int((now - ts).total_seconds()), 0)


def build_health(db: DbSession, settings: Any, now: Optional[dt.datetime] = None,
                 scope: AccessScope = FULL_ACCESS) -> Dict[str, Any]:
    """`problems`: insan icin kisa sorun listesi; bos = bilinen sorun yok. Sunucu listesi kapsamla sinirli
    (goruntuleyici yalniz kendi sunucularini gorur); bilesen/kuyruk sagligi sistem geneli ve isimsizdir."""
    now = now or dt.datetime.now(dt.timezone.utc)
    heartbeats = {h.component: h for h in db.execute(select(SystemHeartbeat)).scalars()}
    issues: List[tuple[str, str]] = []

    orchestrator = heartbeats.get("orchestrator")
    age = _age(now, orchestrator.last_success_at if orchestrator else None)
    status = STATUS_NEVER if age is None else (
        STATUS_STALE if age > settings.heartbeat_stale_threshold_seconds else STATUS_OK)
    rows = [{"name": "orchestrator", "label": _ORCHESTRATOR_LABEL, "age": age, "status": status,
             "limit": settings.heartbeat_stale_threshold_seconds}]
    if status != STATUS_OK:
        issues.append((_("{label} yanıt vermiyor: taramalar işlenmiyor olabilir.").format(label=_(_ORCHESTRATOR_LABEL)), "#services"))
    schedule = effective_scan_schedule(db, settings)
    digest_hours, _source = effective_digest_interval_hours(db, settings)
    loop_components = components(settings, schedule, digest_hours)
    for component in loop_components:
        beat = heartbeats.get(component.name)
        age = _age(now, beat.last_success_at if beat else None)
        status = component_status(component, age)
        rows.append({"name": component.name, "label": component.label, "age": age, "status": status,
                     "limit": int(component.stale_after_seconds)})
        if status == STATUS_STALE:
            issues.append((_("{label} gecikmiş.").format(label=_(component.label)), "#services"))

    canary_failed = "canary_failed" in heartbeats
    if canary_failed:
        issues.insert(0, (_("Canary testi başarısız: hat yeni bulguları kaçırıyor olabilir."), "#canary-alert"))

    latest = func.max(AdvisoryMirrorSync.synced_at)
    syncs = db.execute(
        select(AdvisoryMirrorSync.source, latest, latest.filter(AdvisoryMirrorSync.succeeded.is_(True)))
        .group_by(AdvisoryMirrorSync.source)
    ).all()
    mirrors = []
    for source, last_sync, last_ok in sorted(syncs):
        age = _age(now, last_ok)
        failing = last_ok is None or last_sync > last_ok
        # Trivy / Grype icin gecerli yas olcutu DB'nin YAYIN yasidir (asagida).
        timed = source not in ("trivy-db", "grype-db")
        stale = timed and (age is None or age > settings.advisory_max_age_seconds)
        mirrors.append({"source": source, "age": age, "failing": failing, "stale": stale})
        if stale:
            issues.append((_("Advisory verisi bayat: {source} (bu veriyle bulgu kapanmaz).").format(source=source), "#advisory-freshness"))
        elif failing:
            issues.append((_("Son senkron başarısız: {source}.").format(source=source), "#advisory-freshness"))

    databases = []
    wanted = {"mirror_trivy": ("Trivy", settings.trivy_db_max_age_seconds),
              "mirror_grype": ("Grype", settings.grype_db_max_age_seconds)}
    enabled = {c.name: c.enabled for c in loop_components}
    for name, (label, limit) in wanted.items():
        beat = heartbeats.get(name)
        updated = (beat.detail or {}).get("updated_at") if beat else None
        age = _age(now, dt.datetime.fromisoformat(updated)) if updated else None
        stale = enabled.get(name, False) and (age is None or age > limit)
        databases.append({"label": label, "age": age, "limit": limit, "enabled": enabled.get(name, False), "stale": stale})
        if stale and age is not None:
            issues.append((_("{label} veritabanı bayat (bulgu kapanmaz).").format(label=label), "#db-updates"))

    kill = get_setting(db, HOST_KILL_SWITCH_KEY, default={}) or {}
    failed_hosts = db.execute(
        select(Host).where(Host.enabled.is_(True), Host.last_collect_status == "failed", scope.clause(Host))
        .order_by(Host.hostname)
    ).scalars().all()
    if kill.get("stopped"):
        issues.append((_("Kill-switch açık: sunucu taramaları durdurulmuş."), "/infra/servers"))
    mismatched = [h for h in failed_hosts if h.last_collect_error == "host_key_mismatch"]
    if mismatched:
        issues.append((_("{n} sunucuda host anahtarı uyuşmuyor.").format(n=len(mismatched)), "#collection"))
    if len(failed_hosts) > len(mismatched):
        issues.append((_("{n} sunucudan envanter alınamıyor.").format(n=len(failed_hosts) - len(mismatched)), "#collection"))

    day_ago = now - dt.timedelta(hours=24)

    def queue(model: Any, finished: Any) -> Dict[str, int]:
        pending, running, failed_recent = db.execute(select(
            func.count().filter(model.status == "pending"),
            func.count().filter(model.status == "running"),
            func.count().filter(model.status == "failed", finished >= day_ago),
        )).one()
        return {"pending": pending, "running": running, "failed_24h": failed_recent}

    return {
        "components": rows, "mirrors": mirrors, "databases": databases, "canary_failed": canary_failed,
        "problems": [message for message, _link in issues], "issues": issues, "kill_switch": bool(kill.get("stopped")), "failed_hosts": failed_hosts,
        "repo_jobs": queue(Job, Job.updated_at), "collect_jobs": queue(CollectionJob, CollectionJob.finished_at),
    }
