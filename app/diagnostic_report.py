"""Export a narrow selection of health fields. Never serialize the ORM or raw health context."""
import csv
import datetime as dt
import io
import json

from sqlalchemy import func, select

from app.deps import _display_tz
from app.scan_history import grouped_runs, trigger_code
from app.time_display import utc_hour_to_local
from core.models import ScanRun, SystemHeartbeat
from core.repo_scan_policy import SCHEDULED_CHECK_BEAT, effective_repo_scan_policy, next_scheduled_check

TYPES = {"json": "application/json", "txt": "text/plain", "csv": "text/csv"}


def health_summary(health):
    return {
        "database": "connected",
        "components": [{k: item[k] for k in ("name", "status", "age", "limit")} for item in health["components"]],
        "databases": health["databases"],
        "stale_mirrors": sum(bool(m["stale"]) for m in health["mirrors"]),
        "failed_mirrors": sum(bool(m["failing"]) for m in health["mirrors"]),
        "host_collection_failures": len(health["failed_hosts"]),
        "canary_failed": health["canary_failed"],
        "kill_switch": health["kill_switch"],
        "repo_jobs": health["repo_jobs"],
        "collect_jobs": health["collect_jobs"],
    }


def scan_summary(db, report):
    """Only timestamps, bounded codes and counts. Never include targets or raw details."""
    tz = _display_tz()
    now = dt.datetime.fromisoformat(report["generated_at"])
    policy = effective_repo_scan_policy(db)
    beat = db.get(SystemHeartbeat, SCHEDULED_CHECK_BEAT)
    last = beat.last_success_at if beat else None
    report["scan_schedule"] = {
        "timezone": str(tz), "daily_local": f"{utc_hour_to_local(policy['hour_utc']):02d}:00",
        "daily_utc": f"{policy['hour_utc']:02d}:00",
        "last_attempt": last.astimezone(tz).isoformat() if last else None,
        "next_check": next_scheduled_check(policy, last, now).astimezone(tz).isoformat(),
    }
    query = grouped_runs(select(
        ScanRun.id, ScanRun.started_at, ScanRun.finished_at, ScanRun.run_type,
        ScanRun.details["trigger_reason"].astext, ScanRun.details["queued"], func.count().over()
    ).where(ScanRun.started_at >= dt.datetime.fromisoformat(report["since"])), include_status=True)
    rows = db.execute(query.order_by(ScanRun.started_at.desc(), ScanRun.id.desc()).limit(2000)).all()
    report["scans"] = {"total": rows[0][-2] if rows else 0, "included": len(rows)}
    for rid, start, end, kind, reason, queued, _, status in rows:
        entry = {"started_utc": start.astimezone(dt.timezone.utc).isoformat(),
                 "started_local": start.astimezone(tz).isoformat(),
                 "finished_local": end.astimezone(tz).isoformat() if end else None,
                 "type": kind, "status": status, "trigger": trigger_code(reason)}
        if type(queued) is int:
            entry["queued"] = queued
        report["scans"][str(rid)] = entry


def render(report, fmt):
    if fmt == "json":
        return json.dumps(report, ensure_ascii=False, indent=2)
    out = io.StringIO()
    fields = ("at", "service", "level", "event", "location", "exception", "trace")
    metadata = {k: v for k, v in report.items() if k != "events"}
    if fmt == "csv":
        writer = csv.writer(out)
        writer.writerow(("section", *fields))
        for key, value in metadata.items():
            if key == "scans":
                for rid, scan in value.items():
                    writer.writerow(("scan", scan["started_utc"] if isinstance(scan, dict) else report["generated_at"],
                                     "", "", rid, json.dumps(scan), "", ""))
                continue
            writer.writerow(("summary", report["generated_at"], "", "", key, json.dumps(value), "", ""))
        for event in report["events"]:
            writer.writerow(("event", *(event[k] for k in fields)))
        return "\ufeff" + out.getvalue()
    out.write("Stackguard | UTC\n")
    for key, value in metadata.items():
        if isinstance(value, dict):
            out.write(f"\n[{key}]\n")
            for item, detail in value.items():
                out.write(f"{item} = {json.dumps(detail, ensure_ascii=False)}\n")
        else:
            out.write(f"{key} = {value}\n")
    out.write("\n[events]\n")
    for event in report["events"]:
        out.write(" | ".join(event[k] for k in fields if event[k]) + "\n")
    return out.getvalue()
