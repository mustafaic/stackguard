"""V3-1 UI entegrasyon testleri: R6 gizlenen sayi + tek tikla acma, Coverage kor nokta/eslesmeyen/tazelik bolumleri.
Gercek Postgres gerekir (bkz. test_app_panel_postgres.py'deki ayni kurallar)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    os.environ.setdefault("SESSION_COOKIE_SECURE", "false")
    from fastapi.testclient import TestClient

    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from core import auth
    from core.models import AdvisoryMirrorSync, Finding, FindingEvent, FindingSource, Repository, ScanRun, User

PASSWORD = "Str0ng!Passw0rd#2026"


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for table in ("finding_events", "finding_sources", "findings", "api_tokens", "audit_log", "sessions", "users",
                      "repositories", "scan_triggers", "scan_runs", "advisory_mirror_syncs"):
            conn.execute(text(f"DELETE FROM {table}"))
    yield


def _login_client(engine):
    Session = sessionmaker(bind=engine, future=True)
    with Session() as s:
        s.add(User(username="viewer1", password_hash=auth.hash_password(PASSWORD), role="admin", is_active=True))  # sahiplikten bagimsiz: tum veri
        s.commit()
    client = TestClient(app)
    client.get("/login")
    token = client.cookies.get(CSRF_COOKIE_NAME)
    resp = client.post("/login", data={"username": "viewer1", "password": PASSWORD, "csrf_token": token}, follow_redirects=False)
    assert resp.status_code in (302, 303), resp.text
    return client


def _finding(repo_id, vuln, score, kev=False):
    return Finding(repo_id=repo_id, lockfile_path="package-lock.json", ecosystem="npm", package_name=f"p-{vuln}",
                   version="1", purl=f"pkg:npm/p-{vuln}@1", canonical_vulnerability_id=vuln, verification_status="VERIFIED",
                   lifecycle_status="OPEN", severity_cvss_score=score, kev=kev)


def test_default_findings_view_hides_low_severity_but_shows_count_and_one_click_opens(engine):
    Session = sessionmaker(bind=engine, future=True)
    with Session() as s:
        s.add(Repository(github_repo_id=1, full_name="acme/r", owner="acme", name="r", default_branch="main", visibility="private"))
        s.add_all([_finding(1, "GHSA-high", 9.1), _finding(1, "GHSA-low1", 3.0), _finding(1, "GHSA-low2", 5.5),
                   _finding(1, "GHSA-kevlow", 2.0, kev=True), _finding(1, "GHSA-noscore", None)])
        s.commit()
    client = _login_client(engine)

    # Varsayilan gorunum "aksiyon alinabilir" (CVSS >= 7 VE yama var): bu tohumda yamali bulgu yok.
    default = client.get("/findings").text
    assert all(v not in default for v in ("GHSA-high", "GHSA-low1", "GHSA-kevlow", "GHSA-noscore"))
    assert 'id="hidden-findings-note"' in default and "<strong>5</strong>" in default and "view=all" in default
    # R6 "yuksek risk" gorunumu (CVSS >= 7 | KEV | skorsuz): dusuk skorlu ikisi gizli, sayisi ekranda.
    page = client.get("/findings?view=risk").text
    assert "GHSA-high" in page and "GHSA-kevlow" in page and "GHSA-noscore" in page
    assert "GHSA-low1" not in page and "GHSA-low2" not in page
    assert 'id="hidden-findings-note"' in page and "<strong>2</strong>" in page and "view=all" in page

    page_all = client.get("/findings?show=all").text
    assert "GHSA-low1" in page_all and "GHSA-low2" in page_all and "hidden-findings-note" not in page_all


def test_exports_still_contain_hidden_low_severity_findings(engine):
    """R6: her sey saklanir -- gorunum politikasi disa aktarimi DARALTMAZ."""
    Session = sessionmaker(bind=engine, future=True)
    with Session() as s:
        s.add(Repository(github_repo_id=1, full_name="acme/r", owner="acme", name="r", default_branch="main", visibility="private"))
        s.add(_finding(1, "GHSA-lowexport", 1.0))
        s.commit()
    client = _login_client(engine)
    assert "GHSA-lowexport" in client.get("/findings/export.csv").text


def test_coverage_shows_blind_spots_unmatched_and_stale_sources(engine):
    Session = sessionmaker(bind=engine, future=True)
    with Session() as s:
        s.add(Repository(github_repo_id=7, full_name="acme/blind", owner="acme", name="blind", default_branch="main", visibility="private"))
        s.add(ScanRun(run_type="extraction", repo_id=7, status="success", details={
            "files": [], "blind_spots": {"submodule": {"count": 1, "samples": ["ext/<script>alert(1)</script>"]},
                                          "vendored": {"count": 3, "samples": ["vendor/a.js"]}}}))
        s.add(ScanRun(run_type="immediate_match", repo_id=7, status="success", details={
            "unmatched_vulnerable_packages": 2, "unmatched_sample": ["PyPI:django@2.2.0"]}))
        s.add(AdvisoryMirrorSync(source="osv-npm", succeeded=True))
        s.add(AdvisoryMirrorSync(source="osv-PyPI", succeeded=True))
        s.commit()
        s.execute(text("UPDATE advisory_mirror_syncs SET synced_at = now() - interval '5 days' WHERE source = 'osv-PyPI'"))
        s.commit()
    client = _login_client(engine)
    page = client.get("/coverage").text
    assert 'id="blind-spots"' in page and "Git submodule" in page and "vendor/a.js" in page
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page  # repo icerigi ESCAPE edilir
    assert 'id="unmatched-packages"' in page and "PyPI:django@2.2.0" in page
    # Advisory kaynak tazeligi artik ayri bir sayfada degil, /health'te tek yerde
    # gosteriliyor (coverage.html'deki birebir ayni tekrar kaldirildi).
    health_page = client.get("/health").text
    assert 'id="advisory-freshness"' in health_page and "Bayat" in health_page


def test_scan_history_lists_runs_by_category_and_detail_shows_change_counts(engine):
    """Kullanici istegi: ana sayfa cok yogun, gecmise donuk tarama verisi yok -- yeni /scan-history."""
    Session = sessionmaker(bind=engine, future=True)
    with Session() as s:
        s.add(Repository(github_repo_id=9, full_name="acme/sh", owner="acme", name="sh", default_branch="main", visibility="private"))
        run = ScanRun(run_type="daily_match", repo_id=9, status="success", details={"created": 2, "resolved": 1, "findings": 5})
        s.add(run)
        s.commit()
        run_id = run.id
    client = _login_client(engine)
    listing = client.get("/scan-history").text
    assert "acme/sh" in listing and "2 yeni" in listing and "1 kapandı" in listing
    assert client.get("/scan-history?category=image").status_code == 200
    detail = client.get(f"/scan-history/{run_id}").text
    assert "acme/sh" in detail and "daily_match" in detail
    assert client.get("/scan-history/999999").status_code == 404
    home = client.get("/").text
    assert "Son taramalar" in home and "acme/sh" in home


def test_scan_details_filter_and_paginate_changes_and_recover_legacy_links(engine):
    with sessionmaker(bind=engine)() as db:
        old = ScanRun(run_type="immediate_match", repo_id=9, status="success")
        run = ScanRun(run_type="immediate_match", repo_id=9, status="success", details={"created": 201, "resolved": 1})
        db.add_all([old, run])
        db.flush()
        unchanged = _finding(9, "GHSA-unchanged", 6)
        legacy = _finding(9, "GHSA-legacy", 7)
        closed = _finding(9, "GHSA-closed", 8)
        closed.lifecycle_status, closed.resolved_scan_run_id = "RESOLVED", run.id
        created = [_finding(9, f"GHSA-new-{n:03d}", 7) for n in range(200)]
        db.add_all([*created, unchanged, legacy, closed])
        db.flush()
        db.add_all(FindingEvent(finding_id=f.id, scan_run_id=run.id, event_type="CREATED") for f in created)
        for f, source in [(unchanged, old), (unchanged, run), (legacy, run)]:
            db.add(FindingSource(finding_id=f.id, scan_run_id=source.id, raw_vulnerability_id=f.canonical_vulnerability_id))
        url = f"/scan-history/{run.id}"
        db.commit()
    client = _login_client(engine)
    combined = client.get(url).text
    assert 'created_page=2#created' in combined and 'id="resolved"' in combined
    assert "GHSA-closed" in combined and "GHSA-unchanged" not in combined
    assert "GHSA-closed" in client.get(url + "?created_page=3").text
    first = client.get(url + "?change=created").text
    assert "GHSA-new-000" in first and "GHSA-new-100" not in first and "GHSA-closed" not in first
    assert "change=created&amp;page=2#findings" in first
    last = client.get(url + "?change=created&page=3").text
    assert "GHSA-legacy" in last and "GHSA-unchanged" not in last
    resolved = client.get(url + "?change=resolved").text
    assert "GHSA-closed" in resolved and "GHSA-legacy" not in resolved
    assert "GHSA-unchanged" in client.get(url + "?change=linked").text


def test_new_findings_are_not_labelled_resolved_by_a_later_scan(engine):
    with sessionmaker(bind=engine)() as db:
        run = ScanRun(run_type="immediate_match", repo_id=9, status="success", details={"created": 18, "resolved": 0})
        later = ScanRun(run_type="daily_match", status="success", details={"created": 0, "resolved": 18})
        items = [_finding(9, f"CVE-2099-{i}", 7.5) for i in range(1000, 1018)]
        db.add_all([run, later, *items])
        db.flush()
        for item in items:
            item.lifecycle_status = "RESOLVED"
            item.resolved_scan_run_id = later.id
            db.add(FindingEvent(finding_id=item.id, scan_run_id=run.id, event_type="CREATED"))
            db.add(FindingEvent(finding_id=item.id, scan_run_id=later.id, event_type="RESOLVED"))
        urls = [f"/scan-history/{r.id}" for r in (run, later)]
        db.commit()
    client = _login_client(engine)
    first, last = (client.get(url).text for url in urls)
    assert "18 yeni" in first and "0 kapandı" in first and 'id="resolved"' not in first
    assert "18 kapandı" in last and 'id="created"' not in last
    for page in (first, last):
        assert page.count('class="row-link"') == 18
        assert "Çözüldü" not in page and "badge-RESOLVED" not in page


def test_actionable_default_view_and_column_filters(engine):
    """Varsayilan bulgu gorunumu 'aksiyon alinabilir' (CVSS >= 7 VE yama var); rozet/sutun
    filtreleri (fix, sev=ge7, kev) acik filtre olarak gorunumu genisletir."""
    Session = sessionmaker(bind=engine, future=True)
    with Session() as s:
        s.add(Repository(github_repo_id=1, full_name="acme/r", owner="acme", name="r", default_branch="main", visibility="private"))
        patched = _finding(1, "GHSA-patched", 9.1)
        patched.fix_status, patched.fix_version = "PATCH_AVAILABLE", "2.0.0"
        lowfix = _finding(1, "GHSA-lowfix", 5.0)
        lowfix.fix_status = "PATCH_AVAILABLE"
        s.add_all([patched, lowfix, _finding(1, "GHSA-nofix", 9.8, kev=True)])
        s.commit()
    client = _login_client(engine)
    page = client.get("/findings").text
    assert "GHSA-patched" in page and "GHSA-lowfix" not in page and "GHSA-nofix" not in page
    assert 'class="view-tab active"' in page and "sort=fix" in page and "Güncelle" in page
    assert 'class="filter-link"' not in page  # hucreler tiklanmaz (2026-12-06): yalniz satir -> detay
    fixed = client.get("/findings?fix=PATCH_AVAILABLE").text  # acik filtre -> tum siddetler
    assert "GHSA-patched" in fixed and "GHSA-lowfix" in fixed and "GHSA-nofix" not in fixed
    assert "GHSA-nofix" in client.get("/findings?kev=1").text
    ge7 = client.get("/findings?sev=ge7").text
    assert "GHSA-patched" in ge7 and "GHSA-nofix" in ge7 and "GHSA-lowfix" not in ge7


def test_language_switch_renders_english_and_turkish_stays_default(engine):
    client = _login_client(engine)
    assert "Bulgular" in client.get("/findings").text
    token = client.cookies.get(CSRF_COOKIE_NAME)
    resp = client.post("/lang", data={"lang": "en", "next": "/findings?view=all", "csrf_token": token}, follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/findings?view=all"
    assert client.cookies.get("lang") == "en"
    page = client.get("/findings").text
    assert '<html lang="en">' in page and "Findings" in page and "Actionable" in page
    # Acik yonlendirme yok: harici adres uygulama kokune duser.
    evil = client.post("/lang", data={"lang": "tr", "next": "https://evil.example/", "csrf_token": token}, follow_redirects=False)
    assert evil.headers["location"] == "/"
    assert '<html lang="tr">' in client.get("/findings").text


def test_old_pair_one_history_entry_and_only_net_events(engine):
    from app.scan_history import list_runs

    with sessionmaker(bind=engine)() as db:
        a = ScanRun(run_type="daily_match", scanner_name="osv-scanner", status="success",
                    details={"created": 0, "resolved": 2, "reopened": 0})
        b = ScanRun(run_type="daily_match", scanner_name="manifest-range", status="needs_review",
                    details={"created": 0, "resolved": 0})
        same, closed, reopened = [_finding(4, "GHSA-" + name, 7) for name in ("same", "closed", "reopened")]
        db.add_all([a, b, same, closed, reopened])
        db.flush()
        for item, run, kind in [(same, a, "RESOLVED"), (same, b, "REOPENED"),
                                (closed, a, "RESOLVED"), (reopened, b, "REOPENED")]:
            db.add(FindingEvent(finding_id=item.id, scan_run_id=run.id, event_type=kind))
        urls = [f"/scan-history/{run.id}" for run in (a, b)]
        db.commit()
        rows, total, page = list_runs(db, "repo", page=2, page_size=1, status="needs_review")
        assert total == 1 and page == 1 and rows[0]["resolved"] == rows[0]["reopened"] == 1
        assert list_runs(db, status="success")[1] == 0
        assert db.query(ScanRun).count() == 2 and a.status == "success"
    client = _login_client(engine)
    for url in urls:
        page = client.get(url).text
        assert "GHSA-closed" in page and "GHSA-reopened" in page and "GHSA-same" not in page
        assert "net değişime dahil edilmedi" in page


def test_scan_diagnostics_allowlist_and_local_time(engine):
    import datetime as dt

    from app.diagnostic_report import render, scan_summary

    with sessionmaker(bind=engine)() as db:
        start = dt.datetime(2026, 12, 14, tzinfo=dt.timezone.utc)
        run = ScanRun(run_type="daily_match", scanner_name="repo-cycle", status="success", started_at=start,
                      details={"trigger_reason": "scheduled", "queued": 3, "token": "PRIVATE_VALUE"})
        other = ScanRun(run_type="secret_scan", status="failed", started_at=start, error="PRIVATE_VALUE",
                        details={"trigger_reason": "PRIVATE_VALUE"})
        db.add_all([run, other])
        db.flush()
        report = {"generated_at": start.isoformat(), "since": start.isoformat(), "events": []}
        scan_summary(db, report)
        assert report["scans"]["total"] == 2
        assert report["scans"][str(run.id)]["started_local"].endswith("03:00:00+03:00")
        assert report["scans"][str(other.id)]["trigger"] == "legacy"
        for fmt in ("txt", "json", "csv"):
            exported = render(report, fmt)
            assert "scheduled" in exported and "PRIVATE_VALUE" not in exported


def _repo_check(db, repo_id, at, *, secret="success", match="success", ref="@default"):
    """Bir repo kontrolunun gercekte yazdigi kayitlar: envanter + dosya basina eslestirme (ayni an) + secret."""
    import datetime as dt

    def run(kind, offset=0, status="success", **kw):
        r = ScanRun(run_type=kind, repo_id=repo_id, ref=kw.pop("ref", ref), status=status,
                    started_at=at + dt.timedelta(seconds=offset), finished_at=at + dt.timedelta(seconds=offset + 2), **kw)
        db.add(r)
        db.flush()
        return r

    scheduled = {"trigger_reason": "scheduled"}
    runs = [run("extraction", details=dict(scheduled)),
            run("immediate_match", lockfile_path="a/package-lock.json", status=match, scanner_name="osv-scanner",
                details={**scheduled, "created": 1, "resolved": 2}),
            run("immediate_match", lockfile_path="b/requirements.txt", scanner_name="osv-scanner",
                details={**scheduled, "created": 2, "resolved": 0})]
    if ref == "@default":
        runs.append(run("secret_scan", 40, status=secret, scanner_name="gitleaks", details={**scheduled, "created": 1}))
    return runs


def test_one_repo_check_is_one_history_row_and_detail_lists_every_step(engine):
    import datetime as dt

    from app.scan_history import last_run, list_runs
    from core.models import SecretFinding, SecretFindingEvent

    day = dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc)
    with sessionmaker(bind=engine, expire_on_commit=False)() as db:
        db.execute(text("DELETE FROM secret_findings"))
        for i, name in ((1, "one"), (2, "two")):
            db.add(Repository(github_repo_id=i, full_name=f"acme/{name}", owner="acme", name=name, default_branch="main",
                              visibility="private"))
        old = _repo_check(db, 1, day - dt.timedelta(days=1))
        new = _repo_check(db, 1, day)
        other = _repo_check(db, 2, day, secret="failed")  # iki reponun kayitlari ayni ana denk gelse de karismaz
        branch = _repo_check(db, 1, day + dt.timedelta(minutes=5), ref="heads/release")
        finding = _finding(1, "GHSA-grouped", 8)
        secret = SecretFinding(repo_id=1, rule_id="grouped-rule", file_path="x.env", commit_sha="a" * 40,
                               secret_content_hash="h" * 64, custom_fingerprint="f" * 64, lifecycle_status="OPEN")
        db.add_all([finding, secret])
        db.flush()
        db.add(FindingEvent(finding_id=finding.id, scan_run_id=new[1].id, event_type="CREATED"))
        db.add(SecretFindingEvent(secret_finding_id=secret.id, scan_run_id=new[3].id, event_type="CREATED"))
        db.commit()

        rows, total, _page = list_runs(db, "repo")
        assert total == 4 and [r["run"].id for r in rows] == [branch[0].id, other[0].id, new[0].id, old[0].id]
        row = rows[2]
        assert (row["created"], row["resolved"], row["run"].status) == (4, 2, "success")
        assert row["run"].finished_at == new[3].finished_at
        # Birlesik durum: adimlardan biri basarisizsa kismi; suzgec de ayni sonucu verir (aramayla birlikte de).
        assert rows[1]["run"].status == "partial"
        for q in ("", "acme"):
            assert [r["run"].id for r in list_runs(db, "repo", status="partial", q=q)[0]] == [other[0].id]
            assert list_runs(db, status="success", q=q)[1] == 3 and list_runs(db, status="failed", q=q)[1] == 0
        assert list_runs(db, "repo", page=2, page_size=3)[0][0]["run"].id == old[0].id
        assert last_run(db, "repo").id == branch[0].id
        assert db.query(ScanRun).count() == 15, "denetim kayitlari silinmez"
        ids = [r.id for r in new]
    client = _login_client(engine)
    pages = [client.get(f"/scan-history/{i}").text for i in ids]
    for page in pages:  # eski dogrudan baglantilar da ayni ozeti acar
        assert f"Tarama #{ids[0]}" in page and "Bu taramada yapılan işlemler" in page
        assert "a/package-lock.json" in page and "b/requirements.txt" in page and "gitleaks" in page
        assert "GHSA-grouped" in page and 'id="created"' in page
        assert "grouped-rule" in page and 'id="secret_created"' in page and "1 yeni secret" in page
    only = client.get(f"/scan-history/{ids[0]}?change=secret_created").text
    assert "grouped-rule" in only and "GHSA-grouped" not in only
    only = client.get(f"/scan-history/{ids[0]}?change=created").text
    assert "grouped-rule" not in only and "GHSA-grouped" in only
    assert client.get("/scan-history").text.count('class="row-link"') == 4
    assert "release" in client.get("/scan-history").text


def test_daily_check_row_says_how_many_repos_were_checked_and_rescanned(engine):
    import datetime as dt

    from app.scan_history import list_runs
    from core.models import Job

    day = dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc)

    def cycle(at, **details):
        return ScanRun(run_type="daily_match", scanner_name="repo-cycle", status="success", started_at=at,
                       details={"trigger_reason": "scheduled", "repos_eligible": 45, "queued": 3, "created": 0,
                                "check_errors": [], **details})

    with sessionmaker(bind=engine)() as db:
        db.execute(text("DELETE FROM jobs"))
        db.add_all([cycle(day - dt.timedelta(days=2), check_errors=["connection"]), cycle(day - dt.timedelta(days=1)),
                    cycle(day, unchanged_repo_ids=list(range(10, 52)), queued_repo_ids=[1, 2, 3])])
        for i in (1, 2):
            _repo_check(db, i, day + dt.timedelta(minutes=i))
        for i, status in ((1, "done"), (2, "done"), (3, "failed"), (99, "done")):  # 99: o gun eklenen baska repo
            db.add(Job(job_type="repo_check", repo_id=i, idempotency_key=f"k{i}", status=status, payload={},
                       updated_at=day + dt.timedelta(minutes=i)))
        db.commit()
        found = [r["cycle"] for r in list_runs(db, "repo")[0] if r["cycle"]]
        assert found == [{"total": 45, "checked": 44, "rescanned": 2}, {"total": 45, "checked": 45, "rescanned": 0},
                         {"total": 45, "checked": None, "rescanned": 0}]
    page = _login_client(engine).get("/scan-history").text
    assert "45 repodan 44 tanesi kontrol edildi, 2 repo yeniden tarandı" in page
    assert "45 repo kontrol edildi, 0 repo yeniden tarandı" in page
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM jobs"))
