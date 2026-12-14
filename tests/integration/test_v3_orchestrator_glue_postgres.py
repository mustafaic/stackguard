"""V3-2: orchestrator/main.py yapistirma kodu -- imaj DB mirror dongusu, imaj dongusu, 'image_ref_sync' isi
ve claim dongusu (gercek Postgres; ag/registry/Trivy yok)."""

from __future__ import annotations

import datetime as dt
import os
import stat
import sys
import textwrap
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select, text

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    from core import db as core_db
    from core.models import AdvisoryMirrorSync, Job, Repository, SystemHeartbeat
    from orchestrator import main as om
    from orchestrator.jobs import enqueue_job


@pytest.fixture(autouse=True)
def _db(tmp_path, monkeypatch):
    core_db.init_engine(DATABASE_URL)
    eng = create_engine(DATABASE_URL, future=True)
    with eng.begin() as conn:
        for t in ("advisory_mirror_syncs", "system_heartbeats", "jobs", "repo_image_refs", "image_findings", "images", "repositories"):
            conn.execute(text(f"DELETE FROM {t}"))
    eng.dispose()
    monkeypatch.setattr(om.settings, "trivy_db_dir", str(tmp_path / "trivy_db"))
    monkeypatch.setattr(om.settings, "image_store_dir", str(tmp_path / "images"))
    monkeypatch.setattr(om.settings, "staging_dir", str(tmp_path / "staging"))
    monkeypatch.setattr(om.settings, "image_scan_enabled", True)
    yield


def _fake_trivy(tmp_path, exit_code=0):
    now = dt.datetime.now(dt.timezone.utc)
    meta = '{"Version":2,"UpdatedAt":"%s","NextUpdate":"%s"}' % (
        (now - dt.timedelta(hours=1)).isoformat().replace("+00:00", "Z"), (now + dt.timedelta(hours=23)).isoformat().replace("+00:00", "Z"))
    p = tmp_path / "trivy"
    p.write_text(textwrap.dedent(f"""\
        #!/bin/sh
        while [ $# -gt 0 ]; do if [ "$1" = "--cache-dir" ]; then d="$2"; fi; shift; done
        [ {exit_code} -ne 0 ] && echo boom >&2 && exit {exit_code}
        mkdir -p "$d/db"; echo '{meta}' > "$d/db/metadata.json"; truncate -s 60M "$d/db/trivy.db"
    """))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def _hb(component):
    with core_db.session_scope() as s:
        return s.get(SystemHeartbeat, component)


def test_trivy_db_sync_writes_mirror_row_and_heartbeat_then_rate_limits_retries(tmp_path, monkeypatch):
    monkeypatch.setattr(om.settings, "trivy_binary", _fake_trivy(tmp_path))
    om._run_trivy_db_sync()
    hb = _hb("mirror_trivy")
    assert hb is not None and hb.detail["version"].startswith("v-") and hb.detail["skipped"] is False
    with core_db.session_scope() as s:
        rows = s.execute(select(AdvisoryMirrorSync).where(AdvisoryMirrorSync.source == "trivy-db")).scalars().all()
        assert len(rows) == 1 and rows[0].succeeded
    om._run_trivy_db_sync()  # son deneme < 1 saat: hicbir sey yapma
    with core_db.session_scope() as s:
        assert len(s.execute(select(AdvisoryMirrorSync).where(AdvisoryMirrorSync.source == "trivy-db")).scalars().all()) == 1


def test_failed_trivy_db_sync_records_failure_without_heartbeat(tmp_path, monkeypatch):
    monkeypatch.setattr(om.settings, "trivy_binary", _fake_trivy(tmp_path, exit_code=3))
    om._run_trivy_db_sync()
    assert _hb("mirror_trivy") is None
    with core_db.session_scope() as s:
        row = s.execute(select(AdvisoryMirrorSync).where(AdvisoryMirrorSync.source == "trivy-db")).scalar_one()
        assert row.succeeded is False and "trivy_exit_3" in row.error
    om._run_trivy_db_sync()  # hemen tekrar denenmez (1.8 GB indirme firtinasi yok)
    with core_db.session_scope() as s:
        assert len(s.execute(select(AdvisoryMirrorSync).where(AdvisoryMirrorSync.source == "trivy-db")).scalars().all()) == 1


def test_image_cycle_with_nothing_to_do_writes_heartbeat_and_does_not_touch_network():
    om._run_image_cycle()
    hb = _hb("image_scan")
    assert hb is not None and hb.detail["match_skipped"] == "trivy_db_missing"
    assert hb.detail["acquire"]["ready"] == 0 and hb.detail["resolve"]["names"] == 0


def test_image_ref_sync_job_is_claimed_and_processed(monkeypatch):
    calls = []
    monkeypatch.setattr(om, "sync_repo_image_refs_from_github", lambda session, base, auth, repo: calls.append(repo.github_repo_id) or {})
    monkeypatch.setattr(om, "resolve_auth_for_repo", lambda *a, **k: object())
    with core_db.session_scope() as s:
        s.add(Repository(github_repo_id=7, full_name="a/r", owner="a", name="r", default_branch="main", visibility="private",
                         archived=False, fork=False, is_active=True))
        s.flush()
        enqueue_job(s, "image_ref_sync", "image_ref_sync:7:test", repo_id=7)
    assert om._claim_loop_tick() is True
    assert calls == [7]
    with core_db.session_scope() as s:
        assert s.execute(select(Job).where(Job.job_type == "image_ref_sync")).scalar_one().status == "done"


def test_image_ref_sync_job_is_noop_when_feature_disabled(monkeypatch):
    monkeypatch.setattr(om.settings, "image_scan_enabled", False)
    monkeypatch.setattr(om, "sync_repo_image_refs_from_github", lambda *a, **k: pytest.fail("kapaliyken calismamali"))
    with core_db.session_scope() as s:
        s.add(Repository(github_repo_id=8, full_name="a/r8", owner="a", name="r8", default_branch="main", visibility="private",
                         archived=False, fork=False, is_active=True))
        s.flush()
        enqueue_job(s, "image_ref_sync", "image_ref_sync:8:test", repo_id=8)
    assert om._claim_loop_tick() is True
    with core_db.session_scope() as s:
        assert s.execute(select(Job).where(Job.job_type == "image_ref_sync")).scalar_one().status == "done"


def test_image_loops_are_only_started_when_feature_enabled():
    import inspect

    src = inspect.getsource(om.lifespan)
    assert "if settings.image_scan_enabled" in src and "_image_loop" in src and "_trivy_db_loop" in src


def test_image_calendar_honors_prerequisite_and_runs_once_per_slot(monkeypatch):
    from core.settings_store import SCAN_SCHEDULE_KEY, set_setting

    now = dt.datetime(2026, 12, 14, 1, tzinfo=dt.timezone.utc)
    calls = []
    monkeypatch.setattr(om, "_run_image_cycle", lambda **kwargs: calls.append(kwargs))
    monkeypatch.setattr(om, "_new_images", lambda *args: False)
    om._image_tick(now)
    assert not calls
    with core_db.session_scope() as s:
        om._write_heartbeat(s, "mirror_trivy")
        set_setting(s, SCAN_SCHEDULE_KEY, {"image_cycle_interval_hours": 6, "image_plan": {"hour_utc": 1}})
    om._image_tick(now - dt.timedelta(minutes=1))
    assert not calls
    om._image_tick(now + dt.timedelta(minutes=9))
    om._image_tick(now + dt.timedelta(minutes=49))
    om._image_tick(now + dt.timedelta(hours=6))
    assert calls == [{"slot": now}, {"slot": now + dt.timedelta(hours=6)}]
    with core_db.session_scope() as s:
        set_setting(s, SCAN_SCHEDULE_KEY, {"image_plan": {"enabled": False}})
    om._image_tick(now + dt.timedelta(hours=12))
    assert len(calls) == 2
    monkeypatch.setattr(om, "_new_images", lambda *args: True)
    om._image_tick(now + dt.timedelta(hours=13))
    assert calls[-1] == {"initial_only": True}
    with core_db.session_scope() as s:
        s.execute(text("DELETE FROM settings WHERE key='scan_schedule'"))
