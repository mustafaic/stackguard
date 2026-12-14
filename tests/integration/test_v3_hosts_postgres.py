"""V3-3 + A1: executor (kisitli DB rolu, claim/pencere/kill-switch/yeniden deneme/audit), zamanlama, ham veri
isleme, sanity gate, kuru envanter, eslestirme lifecycle'i. Gercek Postgres; sahte SSH + sahte worker.
Gercek sshd/ssh-gate/Docker E2E: docs/VERIFIED_FACTS.md A1."""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import gzip
import json
import os
import struct
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    from core import db as core_db
    from core.config import Settings
    from core.db_roles import ROLE
    from core.models import (
        AuditLog, CollectionJob, Host, HostFinding, HostScan, ImageInstance, RawCollection, ScanRun, SystemHeartbeat,
    )
    from core.settings_store import HOST_KILL_SWITCH_KEY, set_setting
    from core.worker_protocol import WorkerResult
    from executor import main as exm
    from executor.ssh import CollectResult
    from orchestrator.hosts import (
        HostCfg, cancel_orphan_jobs, hosts_needing_rematch, match_host_scan, process_raw, purge_old_inventories,
        reap_stale_jobs, run_host_cycle, schedule_jobs,
    )
    from orchestrator.trivy_db import DbInfo
    from tools.provision_db_roles import provision, read_password

FX = Path(__file__).resolve().parents[1] / "fixtures"
UBU = (FX / "host_collector" / "ubuntu2004.txt").read_bytes()
UBI = (FX / "host_collector" / "ubi84.txt").read_bytes()
NOW = dt.datetime.now(dt.timezone.utc)
FRESH = DbInfo("v-1", NOW - dt.timedelta(hours=2), NOW + dt.timedelta(hours=22), NOW) if DATABASE_URL else None
STALE = DbInfo("v-0", NOW - dt.timedelta(days=10), None, None) if DATABASE_URL else None
EXECUTOR_PASSWORD = "test-executor-pw %s:'\"@/ 0123456789"  # surucu/SQL kacisini zorlar


def _key():
    name = b"ssh-ed25519"
    blob = struct.pack(">I", len(name)) + name + struct.pack(">I", 32) + b"x" * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def _report(os_family="ubuntu", os_name="20.04", vulns=None, results=True):
    doc = {"Metadata": {"OS": {"Family": os_family, "Name": os_name, "EOSL": True}}}
    doc["Results"] = [{"Class": "os-pkgs", "Type": os_family, "Vulnerabilities": vulns or []}] if results else None
    return json.dumps(doc).encode()


def _vuln(i, pkg="openssl", ver="1.1.1f-1ubuntu2", status="fixed", fixed="1.1.1f-1ubuntu2.20", score=7.5):
    return {"VulnerabilityID": f"CVE-2099-{i:04d}", "PkgName": pkg, "InstalledVersion": ver, "FixedVersion": fixed, "Status": status,
            "Severity": "HIGH", "PkgIdentifier": {"PURL": f"pkg:deb/ubuntu/{pkg}@{ver}"}, "CVSS": {"nvd": {"V3Score": score}}}


def _v2(base=UBU, containers="status=ok\n", pkg_status=0, runtime="docker"):
    body = base.replace(b"SCANNER-COLLECT 1", b"SCANNER-COLLECT 2").replace(b"[end]\n", b"")
    return body + (f"[status]\npackages={pkg_status}\n[runtime]\nkind={runtime}\nversion=Docker 26\n[containers]\n{containers}[end]\n").encode()


def _collapsed(raw=UBU, count=10):
    lines = raw.decode().split("\n")
    head = lines[: lines.index("[packages-dpkg]") + 1]
    packages = [line for line in lines if line.count("\t") >= 6][:count]
    return "\n".join(head + packages + ["[end]"]).encode() + b"\n"


@pytest.fixture(autouse=True)
def _db(tmp_path):
    core_db.init_engine(DATABASE_URL)
    eng = create_engine(DATABASE_URL, future=True)
    with eng.begin() as conn:
        for t in ("host_finding_events", "host_findings", "host_scans", "raw_collections", "collection_jobs", "image_instances",
                  "hosts", "audit_log", "system_heartbeats", "settings"):
            conn.execute(text(f"DELETE FROM {t}"))
        conn.execute(text("DELETE FROM scan_runs WHERE run_type = 'host_scan'"))
    eng.dispose()
    yield


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.close()
    eng.dispose()


@pytest.fixture()
def executor_url(tmp_path):
    pw_file = tmp_path / "password"
    pw_file.write_text(EXECUTOR_PASSWORD + "\n", encoding="utf-8")
    assert provision(DATABASE_URL, read_password(str(pw_file))) == "login"
    admin = make_url(DATABASE_URL)
    # compose'taki gibi: parolasiz URL (URL.set(password=None) parolayi SILMEZ).
    bare = URL.create(admin.drivername, username=ROLE, host=admin.host, port=admin.port, database=admin.database)
    cfg = Settings(database_url=bare.render_as_string(hide_password=False), executor_db_password_file=str(pw_file))
    return exm.database_url(cfg)


@pytest.fixture()
def restricted(executor_url):
    """Executor kodu GERCEK kisitli rolle calisir."""
    engine = core_db.init_engine(executor_url)
    yield engine
    engine.dispose()
    core_db.init_engine(DATABASE_URL)


def _host(session, name="web-1", env="prod", **kw):
    h = Host(hostname=name, ip="10.0.0.5", ssh_port=22, ssh_user="secscanner", credential_ref=f"{env}-web", host_key=_key(),
             host_key_fingerprint="SHA256:x", environment=env, **kw)
    session.add(h)
    session.commit()
    return h


def _cfg(tmp_path, **kw):
    kw.setdefault("dry_inventory", False)
    kw.setdefault("jitter_seconds", 0)
    return HostCfg(staging_dir=tmp_path / "stg", db_root=tmp_path / "db", **kw)


class FakeWorker:
    def __init__(self, out=None):
        self.out = out or WorkerResult(0, _report(vulns=[_vuln(i) for i in range(3)]), "")
        self.calls = 0
        self.last_sbom = b""
        self.runtime_sbom = b""

    def __call__(self, staging_dir, job, input_content=None, timeout_seconds=120):
        if job.job_kind == "osv_scan":  # S5: ucuncu parti runtime paketleri
            self.runtime_sbom = input_content or b""
            return WorkerResult(0, b'{"results": []}', "")
        self.calls += 1
        self.last_sbom = input_content or b""
        if isinstance(self.out, Exception):
            raise self.out
        return self.out


def _submit(session, host, raw=UBU, outcome="ok", executed=True) -> int:
    """Executor'in yapacagi yazimlar (job + ham sonuc)."""
    job = CollectionJob(host_id=host.id, status="done" if outcome == "ok" else "failed", hostname=host.hostname, ip=host.ip,
                        ssh_port=22, ssh_user="secscanner", credential_ref=host.credential_ref, host_key=host.host_key,
                        environment=host.environment)
    session.add(job)
    session.flush()
    row = RawCollection(job_id=job.id, outcome=outcome, executed=executed, payload=raw if outcome == "ok" else None,
                        payload_bytes=len(raw), duration_ms=5)
    session.add(row)
    session.commit()
    return row.id


def _latest_scan(session, host):
    session.expire_all()
    return session.execute(select(HostScan).where(HostScan.host_id == host.id).order_by(HostScan.id.desc()).limit(1)).scalar_one()


def _scan(session, host, tmp_path, raw=UBU, worker=None, db=None, **cfg):
    cfg_obj = _cfg(tmp_path, **cfg)
    scan = process_raw(session, cfg_obj, _submit(session, host, raw))
    session.commit()
    if scan is None:
        return _latest_scan(session, host), "parse_failed"
    status = scan.status
    if not cfg_obj.dry_inventory:
        status = match_host_scan(session, cfg_obj, scan, host, db or FRESH, worker or FakeWorker())
        session.commit()
    return scan, status


def _states(session, host):
    session.expire_all()
    return [f.lifecycle_status for f in session.execute(select(HostFinding).where(HostFinding.host_id == host.id)).scalars()]


def _job(session, host, **kw):
    kw.setdefault("not_before", NOW - dt.timedelta(minutes=1))
    job = CollectionJob(host_id=host.id, hostname=host.hostname, ip=host.ip, ssh_port=22, ssh_user="secscanner",
                        credential_ref=host.credential_ref, host_key=host.host_key, environment=host.environment, **kw)
    session.add(job)
    session.commit()
    return job


def _settings(**kw):
    kw.setdefault("executor_retry_delay_seconds", 0)
    return Settings(database_url=DATABASE_URL, host_scan_enabled=True, **kw)


def _fake(result):
    async def collect_fn(target, key_dir, timeout, **kw):
        return result

    return collect_fn


OK = CollectResult(True, stdout=UBU, executed=True) if DATABASE_URL else None


async def _no_sleep(_seconds):
    return None


def _run_one(job_id_filter=None, collect_fn=None, **settings):
    [job] = exm.claim_jobs(1)
    return asyncio.run(exm.run_job(job, _settings(**settings), collect_fn or _fake(OK), sleeper=_no_sleep, kill_poll=0.05))


# --- kisitli DB rolu --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM hosts", "SELECT * FROM host_findings", "SELECT * FROM findings", "SELECT * FROM users",
        "SELECT * FROM settings", "SELECT * FROM audit_log", "SELECT * FROM raw_collections", "SELECT * FROM image_instances",
        "INSERT INTO audit_log (actor_username, action) VALUES ('admin', 'x')",
        "INSERT INTO collection_jobs (host_id, hostname, ip, ssh_port, ssh_user, credential_ref, host_key, environment) "
        "VALUES (1,'a','1.1.1.1',22,'u','prod-a','k','prod')",
        "UPDATE collection_jobs SET ip = '6.6.6.6'", "UPDATE collection_jobs SET host_id = 2",
        "UPDATE collection_jobs SET not_before = now()", "DELETE FROM collection_jobs",
        "UPDATE raw_collections SET outcome = 'ok'", "DELETE FROM raw_collections", "UPDATE settings SET value = '{}'",
        "CREATE TABLE loot (x int)",
    ],
)
def test_executor_role_is_denied_everything_else(restricted, sql):
    with pytest.raises(ProgrammingError, match="permission denied"):
        with restricted.begin() as conn:
            conn.execute(text(sql))


def test_database_rejects_oversized_raw_payload_even_from_executor(session, restricted):
    job = _job(session, _host(session))
    with pytest.raises(Exception, match="raw_collections_payload_size_check"):
        exm.finish_job(job.id, CollectResult(True, stdout=b"x" * (10 * 1024 * 1024 + 1), executed=True), 1)
    assert session.execute(select(func.count()).select_from(RawCollection)).scalar_one() == 0


def test_executor_role_is_not_privileged_and_cannot_forge_audit(session, restricted):
    row = session.execute(text(
        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = :r"), {"r": ROLE}).one()
    assert tuple(row) == (False, False, False, False)
    h = _host(session)
    job = _job(session, h)
    with pytest.raises(Exception, match="action not allowed"):
        exm.audit(job.id, "user_created", {})
    with pytest.raises(Exception, match="unknown job"):
        exm.audit(job.id + 999, "host_ssh_collect_start", {})
    with pytest.raises(Exception, match="invalid detail"):
        exm.audit(job.id, "host_ssh_collect_start", {"x": "y" * 5000})
    exm.audit(job.id, "host_ssh_collect_start", {"hostname": "sahte", "port": 22})
    entry = session.execute(select(AuditLog)).scalar_one()
    assert (entry.actor_username, entry.target_id, entry.detail["hostname"]) == ("executor", str(h.id), "web-1")


def test_provision_without_password_leaves_role_without_login(session, tmp_path):
    assert read_password(str(tmp_path / "yok")) == ""
    (tmp_path / "kisa").write_text("abc")
    with pytest.raises(ValueError):
        read_password(str(tmp_path / "kisa"))
    session.execute(text(f"ALTER ROLE {ROLE} NOLOGIN"))
    session.commit()
    assert provision(DATABASE_URL, "") == "nologin"
    assert session.execute(text("SELECT rolcanlogin FROM pg_roles WHERE rolname = :r"), {"r": ROLE}).scalar_one() is False


# --- executor ---------------------------------------------------------------------------------------


def test_success_writes_raw_job_status_and_audit_with_restricted_role(session, restricted):
    h = _host(session)
    _job(session, h)
    assert _run_one() == "ok"
    raw = session.execute(select(RawCollection)).scalar_one()
    job = session.execute(select(CollectionJob)).scalar_one()
    assert raw.payload == UBU and raw.executed and raw.outcome == "ok" and raw.processed_at is None
    assert job.status == "done" and job.claimed_at and job.finished_at
    audit = [(a.action, a.actor_username, a.detail.get("result"), a.detail["job_id"]) for a in
             session.execute(select(AuditLog).order_by(AuditLog.id)).scalars()]
    assert audit == [("host_ssh_collect_start", "executor", None, job.id), ("host_ssh_collect_result", "executor", "ok", job.id)]


def test_nul_output_is_stored_processed_as_failed_and_does_not_hammer_the_host(session, restricted, tmp_path):
    """D3 regresyonu: NUL bayt eskiden DB hatasi verip host'u surekli 'vadesi gelmis' birakiyordu."""
    h = _host(session)
    _job(session, h)
    poisoned = CollectResult(True, stdout=UBU + b"\x00\xff", executed=True, detail="bad\x00detail")
    assert _run_one(collect_fn=_fake(poisoned)) == "ok"
    core_db.init_engine(DATABASE_URL)
    summary = run_host_cycle(_cfg(tmp_path, dry_inventory=True), FakeWorker())
    session.expire_all()
    assert summary["failed"] == 1 and summary["scheduled"] == 0
    assert session.get(Host, h.id).last_collect_error.startswith("collector_output_invalid")
    assert session.execute(select(RawCollection.payload)).scalar_one() is None


def test_claim_respects_not_before_window_and_is_exclusive(session, restricted):
    hosts = [_host(session, f"h{i}") for i in range(4)]
    due = _job(session, hosts[0])
    _job(session, hosts[1], not_before=NOW + dt.timedelta(hours=1))
    minute = dt.datetime.now(dt.timezone.utc)
    closed = f"{(minute.hour + 2) % 24:02d}:00-{(minute.hour + 3) % 24:02d}:00"
    _job(session, hosts[2], maintenance_window=closed)
    _job(session, hosts[3], status="cancelled")
    assert [j.id for j in exm.claim_jobs(10)] == [due.id]
    assert exm.claim_jobs(10) == [] and exm.claim_jobs(0) == []


def test_transient_connect_failure_retries_once_permanent_and_executed_do_not(session, restricted):
    for name, result, expected_calls in (
        ("t", CollectResult(False, error="connect_failed"), 2), ("p", CollectResult(False, error="host_key_mismatch"), 1),
        ("e", CollectResult(False, error="timeout", executed=True), 1),
    ):
        h = _host(session, name)
        _job(session, h)
        calls = []

        async def collect_fn(*a, _r=result, **kw):
            calls.append(kw)
            return _r

        assert _run_one(collect_fn=collect_fn) == result.error and len(calls) == expected_calls, name
    assert {r.outcome for r in session.execute(select(RawCollection)).scalars()} == {"connect_failed", "host_key_mismatch", "timeout"}


def test_executor_passes_limits_and_proxy_to_ssh_layer(session, restricted):
    _job(session, _host(session))
    seen = {}

    async def collect_fn(target, key_dir, timeout, **kw):
        seen.update(kw, key_dir=key_dir, timeout=timeout)
        return OK

    _run_one(collect_fn=collect_fn, executor_ssh_proxy="ssh-gate:3128", executor_max_output_bytes=1234, executor_ssh_timeout_seconds=7)
    assert (seen["proxy"], seen["max_bytes"], seen["timeout"]) == ("ssh-gate:3128", 1234, 7) and isinstance(seen["stop"], asyncio.Event)


def test_kill_switch_blocks_claims_cancels_claimed_and_stops_running_session(session, restricted):
    h = _host(session)
    job = _job(session, h)
    [claimed] = exm.claim_jobs(1)
    set_setting(session, HOST_KILL_SWITCH_KEY, {"stopped": True})
    session.commit()
    runner = exm.Runner(_settings(), lambda *a, **k: pytest.fail("SSH kurulmamali"))
    assert asyncio.run(runner.tick()) == 0
    assert asyncio.run(exm.run_job(claimed, _settings(), lambda *a, **k: pytest.fail("SSH kurulmamali"))) == "cancelled"
    session.expire_all()
    assert session.get(CollectionJob, job.id).status == "cancelled"
    assert session.execute(select(func.count()).select_from(AuditLog)).scalar_one() == 0
    # oturum SURERKEN acilirsa stop olayi tetiklenir
    set_setting(session, HOST_KILL_SWITCH_KEY, {"stopped": False})
    session.commit()
    _job(session, _host(session, "h2"))

    async def long_session(target, key_dir, timeout, stop=None, **kw):
        set_setting(session, HOST_KILL_SWITCH_KEY, {"stopped": True})
        session.commit()
        await asyncio.wait_for(stop.wait(), 5)
        return CollectResult(False, error="killed_by_kill_switch", executed=True)

    assert _run_one(collect_fn=long_session) == "killed_by_kill_switch"


def test_unexpected_error_in_one_job_is_recorded_and_isolated(session, restricted):
    _job(session, _host(session, "boom"))
    _job(session, _host(session, "fine"))

    async def collect_fn(target, *a, **k):
        if target.host_id == boom_id:
            raise RuntimeError("patladi")
        return OK

    boom_id = session.execute(text("SELECT min(host_id) FROM collection_jobs")).scalar_one()

    async def scenario():
        runner = exm.Runner(_settings(executor_max_concurrency=2), collect_fn, kill_poll=0.05)
        assert await runner.tick() == 2
        await runner.drain()

    asyncio.run(scenario())
    got = {r.outcome: r.executed for r in session.execute(select(RawCollection)).scalars()}
    assert got == {"executor_error": True, "ok": True}


def test_runner_respects_concurrency_limit_and_writes_heartbeat(session, restricted):
    for i in range(6):
        _job(session, _host(session, f"h{i}"))
    state = {"active": 0, "peak": 0}

    async def slow(*a, **k):
        state["active"] += 1
        state["peak"] = max(state["peak"], state["active"])
        await asyncio.sleep(0.2)
        state["active"] -= 1
        return OK

    async def scenario():
        runner = exm.Runner(_settings(executor_max_concurrency=2), slow, kill_poll=0.05)
        started = 0
        for _ in range(60):
            started += await runner.tick()
            if started == 6:
                break
            await asyncio.sleep(0.1)
        await runner.drain()
        return started

    assert asyncio.run(scenario()) == 6 and state["peak"] == 2
    assert session.get(SystemHeartbeat, "executor") is not None


def test_disabled_executor_never_touches_database_or_ssh(monkeypatch):
    calls = []
    monkeypatch.setattr(exm, "load_settings", lambda: Settings(database_url=DATABASE_URL, host_scan_enabled=False))
    monkeypatch.setattr(exm, "init_engine", lambda *a: calls.append("db"))

    class Stop(Exception):
        pass

    def sleep(_s):
        raise Stop

    monkeypatch.setattr(exm.time, "sleep", sleep)
    with pytest.raises(Stop):
        exm.main()
    assert calls == []


# --- zamanlama --------------------------------------------------------------------------------------


def _jobs(session):
    session.expire_all()
    return session.execute(select(CollectionJob).order_by(CollectionJob.id)).scalars().all()


def test_schedule_creates_one_job_per_due_host_with_jitter_and_connection_snapshot(session, tmp_path):
    h = _host(session, maintenance_window="22:00-04:00")
    _host(session, "disabled", enabled=False)
    cfg = _cfg(tmp_path, jitter_seconds=600)
    assert schedule_jobs(session, cfg, NOW, rng=lambda: 0.5) == 1
    assert schedule_jobs(session, cfg, NOW) == 0  # aktif job varken ikincisi yok
    session.commit()
    [job] = _jobs(session)
    assert (job.host_id, job.status, job.reason, job.maintenance_window, job.ip, job.credential_ref) == (
        h.id, "pending", "scheduled", "22:00-04:00", "10.0.0.5", "prod-web")
    assert abs((job.not_before - NOW).total_seconds() - 300) < 1


def test_schedule_daily_limit_manual_request_kill_switch_and_unprocessed_raw(session, tmp_path):
    cfg = _cfg(tmp_path)
    limited = _host(session, "limited", last_collect_at=NOW - dt.timedelta(hours=1), last_collect_status="ok",
                    last_executed_at=NOW - dt.timedelta(hours=1), collect_requested_at=NOW)
    manual = _host(session, "manual", last_collect_at=NOW - dt.timedelta(minutes=5), last_collect_status="failed",
                   last_collect_error="auth_failed", collect_requested_at=NOW)
    waiting = _host(session, "waiting")
    _submit(session, waiting)  # ham sonuc henuz islenmedi
    set_setting(session, HOST_KILL_SWITCH_KEY, {"stopped": True})
    session.commit()
    assert schedule_jobs(session, cfg, NOW) == 0
    set_setting(session, HOST_KILL_SWITCH_KEY, {"stopped": False})
    session.commit()
    assert schedule_jobs(session, _cfg(tmp_path, jitter_seconds=600), NOW) == 1
    session.commit()
    new = [j for j in _jobs(session) if j.status == "pending"]
    assert [(j.host_id, j.reason, j.not_before) for j in new] == [(manual.id, "manual", NOW)] and limited.id != manual.id


def test_stale_running_job_is_reaped_and_counts_against_daily_limit(session, tmp_path):
    h = _host(session)
    fresh = _host(session, "fresh")
    _job(session, h, status="running", claimed_at=NOW - dt.timedelta(hours=1))
    _job(session, fresh, status="running", claimed_at=NOW - dt.timedelta(seconds=30))
    assert reap_stale_jobs(session, _cfg(tmp_path), NOW) == 1
    session.commit()
    session.refresh(h)
    assert (h.last_collect_error, h.last_collect_status) == ("executor_lost", "failed") and h.last_executed_at is not None
    assert _latest_scan(session, h).status == "collect_failed"
    assert schedule_jobs(session, _cfg(tmp_path), NOW) == 0


def test_pending_jobs_of_disabled_or_deleted_hosts_are_cancelled(session, tmp_path):
    a, b = _host(session, "a"), _host(session, "b")
    _job(session, a)
    _job(session, b)
    a.enabled = False
    session.commit()
    assert cancel_orphan_jobs(session, NOW) == 1
    session.commit()
    assert sorted(j.status for j in _jobs(session)) == ["cancelled", "pending"]


def test_failed_collection_updates_host_and_keeps_findings(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    assert process_raw(session, _cfg(tmp_path), _submit(session, h, outcome="host_key_mismatch", executed=False)) is None
    session.commit()
    session.refresh(h)
    assert h.last_collect_error == "host_key_mismatch" and _states(session, h) == ["OPEN"] * 3
    assert _latest_scan(session, h).status == "collect_failed"


def test_raw_of_deleted_host_is_discarded(session, tmp_path):
    h = _host(session)
    raw_id = _submit(session, h)
    session.delete(h)
    session.commit()
    assert process_raw(session, _cfg(tmp_path), raw_id) is None
    session.commit()
    row = session.get(RawCollection, raw_id)
    assert row.payload is None and row.processed_at is not None


# --- orchestrator hatti: bulgu uretimi + lifecycle --------------------------------------------------


def test_scan_creates_host_findings_with_os_eol_and_clears_raw(session, tmp_path):
    h = _host(session)
    sc, status = _scan(session, h, tmp_path)
    assert status == "success" and _states(session, h) == ["OPEN"] * 3
    session.refresh(h)
    assert (h.os_id, h.os_version_id) == ("ubuntu", "20.04") and h.eosl is True and h.last_success_scan_at is not None
    assert sc.sbom_gz and sc.package_count > 50 and sc.status == "success" and h.collector_version == 1
    assert session.execute(select(RawCollection.payload)).scalar_one() is None
    run = session.execute(select(ScanRun).where(ScanRun.run_type == "host_scan")).scalar_one()
    assert run.repo_id is None and run.details["host_id"] == h.id
    assert all(f.baseline for f in session.execute(select(HostFinding)).scalars())
    audit = session.execute(select(AuditLog).where(AuditLog.action == "host_inventory_processed")).scalar_one()
    assert audit.actor_username == "orchestrator" and audit.detail["image_status"] == "not_collected"


def test_same_cve_on_two_hosts_are_separate_findings(session, tmp_path):
    h1, h2 = _host(session, "a"), _host(session, "b")
    _scan(session, h1, tmp_path)
    _scan(session, h2, tmp_path)
    assert session.execute(select(func.count()).select_from(HostFinding)).scalar_one() == 6


@pytest.mark.parametrize(
    "bad_raw,reason",
    [
        (b"", "bad_header"), (b"garbage", "bad_header"), (UBU[:-6], "truncated_no_end"), (UBU + b"x\n", "data_after_end"),
        (UBU.replace(b"ID=ubuntu", b"ID=Bad Id"), "os_not_detected"), (b"\xff\xfe" + UBU, "not_utf8"), (UBU + b"\x00", "nul_byte"),
        (_v2(pkg_status=124), "package_query_failed:124"),
    ],
)
def test_poisoned_collector_output_never_resolves_findings(session, tmp_path, bad_raw, reason):
    h = _host(session)
    _scan(session, h, tmp_path)
    empty = FakeWorker(WorkerResult(0, _report(vulns=[]), ""))
    for _ in range(3):  # tekrarlansa da kapanis yok
        sc, status = _scan(session, h, tmp_path, raw=bad_raw, worker=empty)
        assert status == "parse_failed" and sc.status == "failed" and reason in sc.error
    assert _states(session, h) == ["OPEN"] * 3 and empty.calls == 0


def test_unsupported_os_is_not_assessed_and_changes_nothing(session, tmp_path):
    h = _host(session)
    raw = UBU.replace(b"ID=ubuntu", b"ID=arch").replace(b"ID_LIKE=debian", b"ID_LIKE=x")
    sc, status = _scan(session, h, tmp_path, raw=raw)
    assert status == "parse_failed" and sc.error == "os_unsupported" and sc.details["os_id"] == "arch" and sc.package_count > 50
    assert _states(session, h) == []


@pytest.mark.parametrize(
    "worker_out,expected",
    [
        (WorkerResult(1, b"", "boom"), "failed"), (WorkerResult(0, b"", ""), "failed"), (WorkerResult(0, b"junk", ""), "failed"),
        (WorkerResult(0, b"[]", ""), "failed"), (RuntimeError("timeout"), "failed"),
        (WorkerResult(0, _report(results=False), ""), "partial"),  # bos sonuc + dolu envanter
        (WorkerResult(0, _report(os_family="debian", os_name="12"), ""), "partial"),  # OS ailesi uyusmuyor
    ],
)
def test_bad_match_output_never_resolves(session, tmp_path, worker_out, expected):
    h = _host(session)
    _scan(session, h, tmp_path)
    sc, status = _scan(session, h, tmp_path, worker=FakeWorker(worker_out))
    assert status == expected and _states(session, h) == ["OPEN"] * 3


def test_stale_db_is_partial_never_resolves_but_records_new(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    w = FakeWorker(WorkerResult(0, _report(vulns=[_vuln(i) for i in range(4)]), ""))  # 1 yeni
    sc, status = _scan(session, h, tmp_path, worker=w, db=STALE)
    assert status == "partial" and "trivy_db_stale" in sc.details["partial_reasons"] and len(_states(session, h)) == 4
    w.out = WorkerResult(0, _report(vulns=[]), "")
    _scan(session, h, tmp_path, worker=w, db=STALE)
    assert _states(session, h) == ["OPEN"] * 4


def test_repeated_package_collapse_never_becomes_the_baseline(session, tmp_path):
    """D1 regresyonu: ayni cokmus envanter ikinci kez gelince eskiden 'success' olup bulgulari kapatiyordu."""
    h = _host(session)
    _scan(session, h, tmp_path)
    w = FakeWorker(WorkerResult(0, _report(vulns=[]), ""))
    for _ in range(4):
        sc, status = _scan(session, h, tmp_path, raw=_collapsed(), worker=w)
        assert status == "partial" and sc.gate_reason == "package_count_out_of_range"
        assert _states(session, h) == ["OPEN"] * 3
    sc, status = _scan(session, h, tmp_path, worker=w)  # normal envanter geri geldi: tabana gore aralikta
    assert status == "success" and sc.gate_reason is None and _states(session, h) == ["RESOLVED"] * 3


def test_accepted_inventory_becomes_the_baseline(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    w = FakeWorker(WorkerResult(0, _report(vulns=[]), ""))
    sc, _ = _scan(session, h, tmp_path, raw=_collapsed(count=30), worker=w)
    assert sc.gate_reason == "package_count_out_of_range"
    sc.gate_reason = None  # admin onayi (route testi: test_v3_hosts_ui_postgres)
    session.commit()
    _, status = _scan(session, h, tmp_path, raw=_collapsed(count=30), worker=w)
    assert status == "success" and _states(session, h) == ["RESOLVED"] * 3


def test_repeated_os_family_change_never_becomes_the_baseline(session, tmp_path):
    """D2 regresyonu."""
    h = _host(session)
    _scan(session, h, tmp_path)
    w = FakeWorker(WorkerResult(0, _report(os_family="redhat", os_name="8.4", vulns=[]), ""))
    for _ in range(3):
        sc, status = _scan(session, h, tmp_path, raw=UBI, worker=w, rhel_validated=True)
        assert status == "partial" and sc.gate_reason == "os_family_changed"
        assert _states(session, h) == ["OPEN"] * 3
    session.refresh(h)
    assert h.os_id == "rhel"  # kayit yeni OS'u gosterir; ama bulgular kapanmaz


def test_gate_thresholds_are_configurable(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    sc, status = _scan(session, h, tmp_path, raw=_collapsed(count=60), min_ratio=0.9)
    assert status == "partial" and sc.gate_reason == "package_count_out_of_range"


def test_genuine_clean_scan_resolves_then_reopens(session, tmp_path):
    h = _host(session)
    _scan(session, h, tmp_path)
    clean = FakeWorker(WorkerResult(0, _report(vulns=[]), ""))
    _, status = _scan(session, h, tmp_path, worker=clean)
    assert status == "success" and _states(session, h) == ["RESOLVED"] * 3
    _scan(session, h, tmp_path)
    assert _states(session, h) == ["REOPENED"] * 3


def test_third_party_packages_are_excluded_and_listed_not_assessed(session, tmp_path):
    h = _host(session)
    extra = b"docker-ce\t5:26.1.3-1~ubuntu.20.04~focal\tamd64\tdocker-ce\t5:26.1.3-1~ubuntu.20.04~focal\tii \tDocker <d@docker.com>\n"
    raw = UBU.replace(b"[end]\n", extra + b"[end]\n")
    w = FakeWorker()
    sc, _ = _scan(session, h, tmp_path, raw=raw, worker=w)
    assert sc.third_party_count == 1 and sc.third_party_packages[0]["name"] == "docker-ce"
    assert b"docker-ce" not in gzip.decompress(sc.sbom_gz) and b"docker-ce" not in w.last_sbom
    # dagitim motoruna girmez; S5 ile ust surum modulu olarak ayrica eslestirilir
    assert b"pkg:golang/github.com/moby/moby@26.1.3" in w.runtime_sbom
    assert sc.details["runtime_components"][0]["upstream"] == "26.1.3"


def test_old_kernels_are_ignored_in_sbom(session, tmp_path):
    h = _host(session)
    base = UBU.replace(b"[end]\n", b"")
    k = (b"linux-image-5.4.0-100-generic\t5.4.0-100.113\tamd64\tlinux\t5.4.0-100.113\tii \tUbuntu Kernel Team <kernel@lists.ubuntu.com>\n"
         b"linux-image-5.4.0-200-generic\t5.4.0-200.220\tamd64\tlinux\t5.4.0-200.220\tii \tUbuntu Kernel Team <kernel@lists.ubuntu.com>\n")
    raw = base.replace(b"6.18.58.1-microsoft-standard-WSL2", b"5.4.0-200-generic") + k + b"[end]\n"
    sc, _ = _scan(session, h, tmp_path, raw=raw)
    sbom = gzip.decompress(sc.sbom_gz)
    assert sc.ignored_kernel_count == 1 and b"5.4.0-100-generic" not in sbom and b"5.4.0-200-generic" in sbom


def test_ubuntu_esm_only_fix_is_not_shown_as_patch_available(session, tmp_path):
    h = _host(session)
    w = FakeWorker(WorkerResult(0, _report(vulns=[_vuln(1, fixed="1.1.1f-1ubuntu2.20+esm1"), _vuln(2, pkg="zlib1g")]), ""))
    _scan(session, h, tmp_path, worker=w)
    f = {x.package_name: x for x in session.execute(select(HostFinding)).scalars()}
    assert (f["openssl"].fix_status, f["openssl"].fix_note, f["openssl"].fix_version) == ("NO_FIX_YET", "fix_requires_esm", None)
    assert (f["zlib1g"].fix_status, f["zlib1g"].fix_note) == ("PATCH_AVAILABLE", None)


def test_rhel_statuses_map_without_esm_rule(session, tmp_path):
    h = _host(session, "rh", env="nonprod")
    rep = json.dumps({"Metadata": {"OS": {"Family": "redhat", "Name": "8.4"}}, "Results": [{"Class": "os-pkgs", "Type": "redhat", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2099-1", "PkgName": "bash", "InstalledVersion": "4.4", "Status": "affected", "PkgIdentifier": {"PURL": "pkg:rpm/redhat/bash@4.4"}},
        {"VulnerabilityID": "CVE-2099-2", "PkgName": "bash", "InstalledVersion": "4.4", "Status": "will_not_fix", "PkgIdentifier": {"PURL": "pkg:rpm/redhat/bash@4.4"}},
        {"VulnerabilityID": "CVE-2099-3", "PkgName": "bash", "InstalledVersion": "4.4", "Status": "fixed", "FixedVersion": "4.5", "PkgIdentifier": {"PURL": "pkg:rpm/redhat/bash@4.4"}}]}]}).encode()
    _scan(session, h, tmp_path, raw=UBI, worker=FakeWorker(WorkerResult(0, rep, "")))
    got = {f.canonical_vulnerability_id: f.fix_status for f in session.execute(select(HostFinding)).scalars()}
    assert got == {"CVE-2099-1": "NO_FIX_YET", "CVE-2099-2": "WONT_FIX", "CVE-2099-3": "PATCH_AVAILABLE"}


# --- kuru envanter, yeniden esleme, temizlik, dongu --------------------------------------------------


def _db_root(tmp_path):
    root = tmp_path / "db"
    (root / "v-123456789" / "db").mkdir(parents=True)
    (root / "v-123456789" / "db" / "trivy.db").write_bytes(b"x")
    (root / "v-123456789" / "db" / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": NOW.isoformat().replace("+00:00", "Z")}))
    (root / "CURRENT").write_text("v-123456789")


def test_dry_inventory_collects_but_never_matches_or_creates_findings(session, tmp_path):
    _db_root(tmp_path)
    h = _host(session)
    _submit(session, h, _v2())
    worker = FakeWorker(AssertionError("kuru modda worker CAGRILMAZ"))
    summary = run_host_cycle(_cfg(tmp_path, dry_inventory=True), worker)
    sc = _latest_scan(session, h)
    assert summary["mode"] == "inventory" and summary["parsed"] == 1 and "match" not in summary and worker.calls == 0
    assert sc.status == "inventory" and sc.package_count > 50 and sc.sbom_gz and sc.finished_at
    assert _states(session, h) == [] and session.execute(select(func.count()).select_from(ScanRun).where(ScanRun.run_type == "host_scan")).scalar_one() == 0
    session.refresh(h)
    assert h.last_success_scan_at is None and h.image_inventory_status == "ok" and h.runtime == "docker" and h.collector_version == 2


def test_switching_from_dry_to_scan_matches_the_stored_inventory(session, tmp_path):
    _db_root(tmp_path)
    h = _host(session)
    _submit(session, h)
    run_host_cycle(_cfg(tmp_path, dry_inventory=True), FakeWorker())
    summary = run_host_cycle(_cfg(tmp_path), FakeWorker())
    assert summary["match"]["success"] == 1 and len(_states(session, h)) == 3


def test_rematch_uses_stored_inventory_without_ssh_when_db_changes(session, tmp_path):
    h = _host(session)
    sc, _ = _scan(session, h, tmp_path)
    assert hosts_needing_rematch(session, FRESH, 6) == []
    newer = DbInfo("v-2", NOW, None, None)
    assert hosts_needing_rematch(session, newer, 6) == [sc.id]
    w = FakeWorker(WorkerResult(0, _report(vulns=[_vuln(i) for i in range(5)]), ""))
    session.refresh(sc)
    assert match_host_scan(session, _cfg(tmp_path), sc, h, newer, w) == "success"
    session.commit()
    assert len(_states(session, h)) == 5 and w.last_sbom  # yeni advisory: baglanmadan 2 yeni bulgu
    new_ones = session.execute(select(HostFinding).where(HostFinding.baseline.is_(False))).scalars().all()
    assert len(new_ones) == 2


def test_purge_keeps_only_latest_inventories(session, tmp_path):
    h = _host(session)
    for _ in range(5):
        _scan(session, h, tmp_path)
    assert purge_old_inventories(session, keep=3) == 2
    session.commit()
    with_sbom = session.execute(select(func.count()).select_from(HostScan).where(HostScan.sbom_gz.is_not(None))).scalar_one()
    assert with_sbom == 3


def test_run_host_cycle_end_to_end_with_fake_worker(session, tmp_path):
    _db_root(tmp_path)
    h = _host(session)
    _submit(session, h)
    summary = run_host_cycle(_cfg(tmp_path), FakeWorker())
    assert summary["parsed"] == 1 and summary["match"]["success"] == 1 and summary["scheduled"] == 0
    assert len(_states(session, h)) == 3
    again = run_host_cycle(_cfg(tmp_path), FakeWorker())
    assert again["parsed"] == 0 and again["match"] == {"success": 0, "partial": 0, "failed": 0}


def test_run_host_cycle_without_trivy_db_parses_but_matches_nothing(session, tmp_path):
    h = _host(session)
    _submit(session, h)
    summary = run_host_cycle(_cfg(tmp_path), FakeWorker())
    assert summary["parsed"] == 1 and summary["match_skipped"] == "trivy_db_missing" and _states(session, h) == []


def test_unprocessable_row_is_discarded_instead_of_looping(session, tmp_path, monkeypatch):
    h = _host(session)
    _submit(session, h)
    import orchestrator.hosts as hosts_mod

    def boom(*a, **k):
        raise RuntimeError("beklenmeyen")

    monkeypatch.setattr(hosts_mod, "process_collected", boom)
    summary = run_host_cycle(_cfg(tmp_path, dry_inventory=True), FakeWorker())
    session.expire_all()
    assert summary["failed"] == 1 and session.get(Host, h.id).last_collect_error == "processing_error"
    assert run_host_cycle(_cfg(tmp_path, dry_inventory=True), FakeWorker())["failed"] == 0


def test_deploying_instances_rows_exist_after_processing(session, tmp_path):
    h = _host(session)
    a = "a" * 64
    block = f'C|web|nginx:1|sha256:{a}|\nI|sha256:{a}|[]|x|linux|amd64\nstatus=ok\n'
    _scan(session, h, tmp_path, raw=_v2(containers=block), dry_inventory=True)
    row = session.execute(select(ImageInstance)).scalar_one()
    assert (row.host_id, row.container_name, row.running, row.origin) == (h.id, "web", True, "pending")


def test_host_calendar_waits_for_slot_and_exact_limit_without_drift(session, tmp_path):
    from core.settings_store import HOST_SCHEDULE_KEY

    cfg = _cfg(tmp_path)
    now = dt.datetime(2026, 12, 14, 2, tzinfo=dt.timezone.utc)
    yesterday = now - dt.timedelta(hours=23, minutes=54)
    h = _host(session, last_collect_at=yesterday, last_executed_at=yesterday, last_collect_status="ok")
    set_setting(session, HOST_SCHEDULE_KEY, {"default_window": "01:00-04:00",
                                           "plan": {"hour_utc": 2, "interval_hours": 24}})
    session.commit()
    assert schedule_jobs(session, cfg, now - dt.timedelta(minutes=1)) == 0
    assert schedule_jobs(session, cfg, now) == 1
    session.commit()
    [job] = _jobs(session)
    assert job.not_before == now + dt.timedelta(minutes=6) and job.maintenance_window == "01:00-04:00"
    job.status = "done"
    session.commit()
    assert schedule_jobs(session, cfg, now + dt.timedelta(minutes=20)) == 0
    assert schedule_jobs(session, cfg, now + dt.timedelta(hours=12)) == 0
    set_setting(session, HOST_SCHEDULE_KEY, {"plan": {"enabled": False}, "min_interval_hours": 6})
    session.commit()
    assert schedule_jobs(session, cfg, now + dt.timedelta(days=1)) == 0
    h.collect_requested_at = now
    session.commit()
    assert schedule_jobs(session, cfg, now + dt.timedelta(days=1)) == 1
    assert _jobs(session)[-1].reason == "manual"
