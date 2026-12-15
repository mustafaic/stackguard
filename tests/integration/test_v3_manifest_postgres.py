"""R4 entegrasyon: manifest kisitlari -> POSSIBLY_AFFECTED (Needs Review), yasam dongusu, guvenlik kurallari."""

from __future__ import annotations

import base64
import io
import json
import os
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.models import DEFAULT_REF, Finding, ManifestDependency, Repository, ScanRun  # noqa: E402
from orchestrator.manifest_extract import sync_manifest_dependencies  # noqa: E402
from orchestrator.manifest_match import REASON_PREFIX, run_manifest_match  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")


def _advisory(adv_id, pkg, introduced, fixed, eco="npm", aliases=(), withdrawn=False):
    rec = {"id": adv_id, "aliases": list(aliases), "summary": "s",
           "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
           "affected": [{"package": {"ecosystem": eco, "name": pkg},
                         "ranges": [{"type": "SEMVER" if eco == "npm" else "ECOSYSTEM",
                                     "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}
    if withdrawn:
        rec["withdrawn"] = "2024-01-01T00:00:00Z"
    return rec


def _write_db(root: Path, eco: str, records) -> None:
    d = root / "osv-scalibr" / eco
    d.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for r in records:
            z.writestr(f"{r['id']}.json", json.dumps(r))
    (d / "all.zip").write_bytes(buf.getvalue())


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("finding_sources", "finding_events", "findings", "manifest_dependencies", "scan_runs", "repositories"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


def _dep(session, name, constraint, path="package.json", eco="npm", sha="b1", ref=DEFAULT_REF, repo_id=1, current=True):
    session.add(ManifestDependency(repo_id=repo_id, ref=ref, manifest_path=path, manifest_blob_sha=sha, scan_run_id=1,
                                   ecosystem=eco, name=name, version_constraint=constraint, scope="prod", is_current=current))


def test_overlap_and_undetermined_become_needs_review_never_verified_and_disjoint_is_silent(engine, tmp_path):
    _write_db(tmp_path, "npm", [
        _advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0", aliases=["CVE-2099-0001"]),
        _advisory("RUSTSEC-LIKE-1", "withdrawn-pkg", "0", "9.9.9", withdrawn=True),
    ])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")            # kesisir
        _dep(s, "other-pkg", "^1.0.0")           # advisory yok
        _dep(s, "withdrawn-pkg", "*")            # geri cekilmis advisory yok sayilir
        _dep(s, "left-pad", "latest", path="web/package.json")  # kisit degil ama (testte dogrudan yazildi) -> belirsiz
        s.commit()
        run, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
    assert (stats.overlap, stats.undetermined) == (1, 1)
    with sf() as s:
        rows = s.query(Finding).order_by(Finding.lockfile_path).all()
    assert len(rows) == 2
    for f in rows:
        assert f.verification_status == "NEEDS_REVIEW" and f.needs_review_reason.startswith(REASON_PREFIX)
        assert f.canonical_vulnerability_id == "GHSA-aaaa-bbbb-cccc" and f.fix_status == "FIX_UNKNOWN"
        assert f.ref == DEFAULT_REF and f.purl == "pkg:npm/left-pad"
    by_path = {f.lockfile_path: f for f in rows}
    assert by_path["package.json"].needs_review_reason.endswith("overlap") and by_path["package.json"].version == "^1.2.0"
    assert by_path["web/package.json"].needs_review_reason.endswith("undetermined")


def test_matchers_only_close_their_own_findings_on_a_shared_path(engine, tmp_path):
    from core.finding_model import ingest_lockfile_findings

    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    with sessionmaker(bind=engine)() as s:
        _dep(s, "left-pad", "^1.2.0")
        exact = Finding(repo_id=1, lockfile_path="package.json", ecosystem="npm", package_name="other",
                        purl="pkg:npm/other@1", version="1", canonical_vulnerability_id="CVE-2099-1234",
                        verification_status="VERIFIED", lifecycle_status="OPEN")
        s.add(exact)
        s.commit()
        _, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        assert stats.findings_created == 1 and stats.resolved == 0 and exact.lifecycle_status == "OPEN"
        run = ScanRun(run_type="daily_match", scanner_name="osv-scanner", status="success")
        s.add(run)
        s.flush()
        result, _ = ingest_lockfile_findings(s, 1, "package.json", run.id, "success", [], False)
        assert result["resolved"] == 1 and exact.lifecycle_status == "RESOLVED"
        _, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        assert stats.reopened == stats.resolved == 0


def test_lifecycle_resolves_only_when_safe(engine, tmp_path):
    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        # kisit guvenli surume yukseltildi AMA advisory DB bayat -> kapanmaz
        s.query(ManifestDependency).update({"is_current": False})
        _dep(s, "left-pad", "^2.1.0", sha="b2")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=False)
        s.commit()
        assert s.query(Finding).one().lifecycle_status == "OPEN"
        # taze DB -> kapanir
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        assert s.query(Finding).one().lifecycle_status == "RESOLVED"


def test_lockfile_added_closes_manifest_findings(engine, tmp_path):
    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        s.query(ManifestDependency).update({"is_current": False})   # extraction: artik aday degil (lockfile geldi)
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        assert s.query(Finding).one().lifecycle_status == "RESOLVED"


def test_missing_db_never_resolves_and_marks_run_needs_review(engine, tmp_path):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        empty = tmp_path / "empty"
        empty.mkdir()
        run, _ = run_manifest_match(s, empty, db_is_fresh=True)      # DB dosyasi YOK
        s.commit()
        assert run.status == "needs_review"
        assert s.query(Finding).one().lifecycle_status == "OPEN"


def test_pypi_name_normalization_in_manifest_match(engine, tmp_path):
    _write_db(tmp_path, "PyPI", [_advisory("PYSEC-2099-1", "django", "0", "2.2.4", eco="PyPI")])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "Django", ">=2.0,<3", path="requirements.txt", eco="PyPI")
        s.commit()
        _, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        f = s.query(Finding).one()
    assert stats.overlap == 1 and f.canonical_vulnerability_id == "PYSEC-2099-1" and f.package_name == "Django"


# --- extraction tarafi --------------------------------------------------------

class _Auth:
    def get_token(self):
        return "t"


def _client(blobs):
    def handler(req: httpx.Request):
        sha = req.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(blobs[sha]).decode()})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_sync_writes_rows_for_lockfileless_manifest_and_closes_them_when_lockfile_appears(engine):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    pj = json.dumps({"dependencies": {"left-pad": "^1.2.0", "tagdep": "latest"}}).encode()
    repo = Repository(github_repo_id=1, full_name="a/r", owner="a", name="r", default_branch="main", visibility="private")
    with sf() as s:
        s.add(repo)
        s.commit()
        run = ScanRun(run_type="extraction", repo_id=1, status="success")
        s.add(run)
        s.flush()
        tree = [{"type": "blob", "path": "package.json", "sha": "pj1"}]
        summary = sync_manifest_dependencies(s, "https://api.github.com", _Auth(), repo, DEFAULT_REF, run.id, tree, [], {}, False,
                                              _client({"pj1": pj}))
        s.commit()
        assert summary["manifests"] == 1 and summary["dependencies"] == 1 and any("tagdep" in x for x in summary["skipped_specs"])
        assert [(d.name, d.version_constraint) for d in s.query(ManifestDependency).filter_by(is_current=True)] == [("left-pad", "^1.2.0")]
        # ayni blob tekrar: yeniden indirme/yazma YOK
        before = s.query(ManifestDependency).count()
        sync_manifest_dependencies(s, "https://api.github.com", _Auth(), repo, DEFAULT_REF, run.id, tree, [], {}, False, _client({}))
        s.commit()
        assert s.query(ManifestDependency).count() == before
        # lockfile eklendi -> artik aday degil -> kapanir
        tree2 = tree + [{"type": "blob", "path": "package-lock.json", "sha": "pl1"}]
        sync_manifest_dependencies(s, "https://api.github.com", _Auth(), repo, DEFAULT_REF, run.id, tree2, ["package-lock.json"], {}, False, _client({}))
        s.commit()
        assert s.query(ManifestDependency).filter_by(is_current=True).count() == 0


def test_daily_cycle_one_slot_no_change_and_manual_update(engine, monkeypatch):
    import datetime as dt

    from core.db import init_engine
    from core.models import SystemHeartbeat
    from core.repo_scan_policy import SCHEDULED_CHECK_BEAT
    from orchestrator import main as scheduler

    init_engine(DATABASE_URL)
    slot = dt.datetime(2026, 12, 14, 0, tzinfo=dt.timezone.utc)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM system_heartbeats WHERE component IN ('repo_scan_cycle','hat_b','poll_loop')"))
        conn.execute(text("DELETE FROM settings WHERE key='repo_scan_policy'"))
        conn.execute(text("DELETE FROM component_snapshots"))
    calls = []
    monkeypatch.setattr(scheduler, "_process_onboarding_requests", lambda: None)
    monkeypatch.setattr(scheduler, "_auth", object())
    monkeypatch.setattr(scheduler, "_github_base_url", lambda session: "unused")
    monkeypatch.setattr(scheduler, "poll_head_shas", lambda url, auth, repos: calls.append(len(repos)) or {1: "same"})
    with sessionmaker(bind=engine)() as db:
        db.add(Repository(github_repo_id=1, full_name="sample/one", owner="sample", name="one",
                          default_branch="main", visibility="private", last_seen_sha="same"))
        db.commit()
        scheduler._poll_tick(slot - dt.timedelta(seconds=1))
        assert not calls and db.query(ScanRun).count() == 0
        scheduler._run_hat_b_full_match()
        assert db.query(ScanRun).one().details["trigger_reason"] == "database_update"
        assert db.get(SystemHeartbeat, SCHEDULED_CHECK_BEAT) is None
        scheduler._poll_tick(slot)
        scheduler._poll_tick(slot + dt.timedelta(minutes=55))
        scheduler._poll_tick(slot + dt.timedelta(hours=6))
        assert calls == [1] and db.query(ScanRun).count() == 2
        run = db.query(ScanRun).order_by(ScanRun.id.desc()).first()
        assert run.status == "success" and run.details["trigger_reason"] == "scheduled"
        assert run.details["queued"] == 0 and run.details["repos_eligible"] == 1 and run.details["empty_inventory"]
        assert run.details["unchanged_repo_ids"] == [1] and run.details["queued_repo_ids"] == []
        assert db.get(SystemHeartbeat, SCHEDULED_CHECK_BEAT).last_success_at == slot
        monkeypatch.setattr(scheduler, "_auth", None)
        scheduler._poll_tick(slot + dt.timedelta(days=1))
        scheduler._poll_tick(slot + dt.timedelta(days=1, minutes=1))
        assert db.query(ScanRun).count() == 3
        failed = db.query(ScanRun).order_by(ScanRun.id.desc()).first()
        assert failed.status == "partial" and failed.details["check_errors"] == ["github_app"]
        assert failed.details["unchanged_repo_ids"] == [], "kontrol edilemeyen repo kontrol edilmis sayilmaz"
        db.execute(text("DELETE FROM system_heartbeats WHERE component IN ('repo_scan_cycle','hat_b','poll_loop')"))
        db.commit()


def test_combined_cycle_links_manifest_events_and_survives_engine_failure(engine, tmp_path, monkeypatch):
    from core.models import FindingEvent
    from orchestrator import main as scheduler

    _write_db(tmp_path, "npm", [_advisory("GHSA-example", "fixture", "0", "2.0.0")])
    monkeypatch.setattr(scheduler.settings, "db_cache_dir", str(tmp_path))
    monkeypatch.setattr(scheduler, "is_advisory_data_fresh", lambda session, age, ecos: "npm" in ecos)
    with sessionmaker(bind=engine)() as db:
        db.execute(text("DELETE FROM component_snapshots"))
        _dep(db, "fixture", "^1.0.0")
        for idx, excluded, active in [(2, True, True), (3, False, False)]:
            db.add(Repository(github_repo_id=idx, full_name=f"sample/{idx}", owner="sample", name=str(idx),
                              default_branch="main", visibility="private", scan_excluded=excluded, is_active=active))
            _dep(db, "fixture", "^1.0.0", repo_id=idx)
        db.flush()
        info = {"trigger_reason": "scheduled"}
        run = scheduler._full_match(db, info)
        assert run.status == "success" and run.details["created"] == 1
        assert db.query(ScanRun).count() == 1 and db.query(FindingEvent).one().scan_run_id == run.id
        assert [e["created"] for e in run.details["engines"]] == [0, 1]
        repeated = scheduler._full_match(db, info)
        assert all(repeated.details[k] == 0 for k in ("created", "resolved", "reopened"))
        monkeypatch.setattr(scheduler, "is_advisory_data_fresh", lambda *args: False)
        stale = scheduler._full_match(db, info)
        assert stale.status == "needs_review" and stale.details["resolved"] == 0

        def fail(*args, **kwargs):
            raise RuntimeError("offline engine fault")

        monkeypatch.setattr(scheduler, "run_manifest_match", fail)
        partial = scheduler._full_match(db, info)
        assert partial.status == "partial" and partial.details["engines"][1]["status"] == "failed"
        assert db.query(ScanRun).count() == 4
