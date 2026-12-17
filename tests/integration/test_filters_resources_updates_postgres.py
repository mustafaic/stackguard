"""2026-12-11 kullanici istekleri (gercek Postgres):
  * bulgu listelerinde CVSS alt siniri (ör. 7.5), KEV var/yok, yama var/yok, kaynak (repo/imaj/sunucu) secimi ve
    "sutun:yon" siralamasi -- kapsam disi kaynak URL'den secilemez;
  * Kaynaklarim sayfasi: sorumlu olunan repo / imaj / sunucu basina acik bulgu ozeti;
  * Sistem sagligi > "Guncellemeleri denetle": panel istegi kaydeder, orchestrator calistirir, sonuc yazilir;
  * statik dosyalar surumlu adresle (eski CSS/JS onbellekten kullanilmasin) ve canli yenileme bolgeleri."""

from __future__ import annotations

import csv
import datetime as dt
import os
import re
from html import unescape
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    os.environ.setdefault("SESSION_COOKIE_SECURE", "false")
    from core import db as core_db
    from core.models import Host, ScanTrigger
    from core.update_check import request_update, save_state, update_state
    from orchestrator import main as om
    from orchestrator.mirror import MirrorSyncResult
    from tests.integration.test_resource_owners_postgres import (
        _assign, _csrf, _finding, _login, _seed, _user,
    )


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


_TABLES = ("notification_log", "resource_owners", "host_finding_events", "host_findings", "host_scans", "image_instances",
           "hosts", "image_finding_events", "image_findings", "images", "repo_image_refs", "secret_findings",
           "finding_events", "finding_sources", "findings", "scan_runs", "scan_triggers", "api_tokens", "audit_log",
           "sessions", "users", "repositories", "settings", "advisory_mirror_syncs", "system_heartbeats")


def _wipe(engine):
    with engine.begin() as conn:
        for t in _TABLES:
            conn.execute(text(f"DELETE FROM {t}"))


@pytest.fixture(autouse=True)
def _clean(engine):
    _wipe(engine)
    yield
    _wipe(engine)  # sonraki dosyalarin testleri (kendi tablolarini temizlemeyenler) bu veriyi gormesin


@pytest.fixture()
def db(engine):
    s = sessionmaker(bind=engine, future=True, expire_on_commit=False)()
    yield s
    s.close()


def _extra_findings(db):
    """Repo 1'e farkli skor / KEV / yama durumunda uc bulgu daha."""
    low = _finding(1, "CVE-2099-7400", score=7.4)
    low.package_name, low.purl = "pkg-low", "pkg:npm/low@1"
    kev = _finding(1, "CVE-2099-8100", score=8.1)
    kev.package_name, kev.purl, kev.kev = "pkg-kev", "pkg:npm/kev@1", True
    nofix = _finding(1, "CVE-2099-7600", score=7.6)
    nofix.package_name, nofix.purl, nofix.fix_status, nofix.fix_version = "pkg-nofix", "pkg:npm/nofix@1", "NO_FIX_YET", None
    db.add_all([low, kev, nofix])
    db.commit()


def _order(html, ids):
    return sorted(ids, key=lambda v: html.index(v))


def test_dashboard_patch_count_matches_the_linked_pages_for_a_viewer(db, monkeypatch):
    from app import routes_findings
    from core.models import Finding

    _seed(db)
    viewer = _user(db, "panel-dedupe-viewer")
    advisory_a, advisory_b = "TEST-PATCHED-A", "TEST-PATCHED-B"
    existing = db.scalar(select(Finding).where(Finding.repo_id == 1))
    existing.canonical_vulnerability_id = advisory_a
    patched = _finding(1, advisory_b)
    bridge = _finding(1, "TEST-ONLY-BRIDGE")
    bridge.aliases, bridge.fix_status = [advisory_a, advisory_b], "FIX_UNKNOWN"
    private = _finding(2, "TEST-PRIVATE-DUPLICATE")
    private.aliases, private.kev = [advisory_a, advisory_b], True
    db.add_all([patched, bridge, private])
    db.commit()
    # Assign the viewer only the first repo, so every KPI has a single source.
    from core.access import KIND_REPO, set_owned

    set_owned(db, viewer.id, KIND_REPO, ["1"])
    db.commit()
    monkeypatch.setattr(routes_findings, "FINDINGS_PAGE_SIZE", 1)

    with _login(viewer.username) as client:
        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert 'href="/findings?view=actionable">Repo 2</a>' in dashboard.text
        link = re.search(r'href="([^"]+)">2 bulgunun yaması hazır</a>', dashboard.text)
        assert link
        url = unescape(link.group(1))
        ids = []
        for page in (1, 2):
            findings = client.get(url + f"&sort=cve&dir=asc&page={page}")
            assert findings.status_code == 200
            ids.append({v for v in (advisory_a, advisory_b) if v in findings.text})
            assert "TEST-ONLY-BRIDGE" not in findings.text and "TEST-PRIVATE-DUPLICATE" not in findings.text
        assert ids == [{advisory_a}, {advisory_b}]


# --- bulgu listesi filtreleri ----------------------------------------------------------------------------------


def test_findings_filters_cvss_kev_patch_source_and_sort(db):
    _seed(db)
    _extra_findings(db)
    _user(db, "boss", role="admin")
    c = _login("boss")

    page = c.get("/findings?repo=1&cvss=7.5").text
    assert "CVE-2099-0101" in page and "CVE-2099-8100" in page and "CVE-2099-7600" in page
    assert "CVE-2099-7400" not in page, "7.4 < 7.5"
    assert "CVE-2099-0202" not in page, "repo secimi baska repoyu gostermez"
    assert 'name="cvss"' in page and 'value="7.5"' in page and "≥ 7.5" in page

    kev_only = c.get("/findings?repo=1&kev=1").text
    assert "CVE-2099-8100" in kev_only and "CVE-2099-0101" not in kev_only
    no_kev = c.get("/findings?repo=1&kev=0").text
    assert "CVE-2099-8100" not in no_kev and "CVE-2099-0101" in no_kev

    unpatched = c.get("/findings?repo=1&fix=UNPATCHED").text
    assert "CVE-2099-7600" in unpatched and "CVE-2099-0101" not in unpatched
    patched = c.get("/findings?repo=1&fix=PATCHED").text
    assert "CVE-2099-7600" not in patched and "CVE-2099-0101" in patched

    ids = ["CVE-2099-0101", "CVE-2099-8100", "CVE-2099-7600", "CVE-2099-7400"]
    asc = c.get("/findings?repo=1&view=all&sort=severity:asc").text
    assert _order(asc, ids) == ["CVE-2099-7400", "CVE-2099-7600", "CVE-2099-8100", "CVE-2099-0101"]
    desc = c.get("/findings?repo=1&view=all&sort=severity:desc").text
    assert _order(desc, ids) == ["CVE-2099-0101", "CVE-2099-8100", "CVE-2099-7600", "CVE-2099-7400"]
    assert '<option value="severity:asc" selected>' in asc


def test_viewer_cannot_pick_a_source_outside_their_scope(db):
    mine, theirs = _seed(db)
    viewer = _user(db, "ali")
    _assign(db, viewer, mine)
    c = _login("ali")
    forced = c.get("/findings?repo=2&view=all").text
    assert "CVE-2099-0202" not in forced and "acme/theirs" not in forced, "kapsam disi repo secilemez"
    own = c.get("/findings?repo=1&view=all").text
    assert "CVE-2099-0101" in own and '<option value="1" selected>acme/mine</option>' in own

    hosts = c.get(f"/infra/host-findings?host={theirs}&view=all").text
    assert "CVE-2099-0404" not in hosts
    assert "CVE-2099-0303" in c.get(f"/infra/host-findings?host={mine}&view=all").text

    images = c.get("/infra/findings?image=reg.corp/team/api&view=all").text
    assert "CVE-2099-0505" in images and "CVE-2099-0606" not in images
    assert "CVE-2099-0707" not in c.get("/infra/findings?image=reg.corp/x/other&view=all").text

    secrets = c.get("/secrets?repo=1").text
    assert "mine.env" in secrets and "theirs.env" not in secrets
    assert "theirs.env" not in c.get("/secrets?repo=2").text


def _href(page, pattern):
    match = re.search(f'href="({pattern})"', page.text)
    assert match
    return unescape(match.group(1))


def test_list_downloads_share_filters_and_scope(db):
    mine, _ = _seed(db)
    _extra_findings(db)
    _user(db, "boss", role="admin")
    viewer = _user(db, "ali")
    _assign(db, viewer, mine)
    client = _login("boss")
    for route, params, field, value in (
        ("/findings", "repo=1&cvss=7.5&kev=1&fix=PATCHED&view=all&sort=severity:asc&page=8",
         "canonical_vulnerability_id", "CVE-2099-8100"),
        ("/secrets", "repo=1&status=all", "file_path", "mine.env"),
        ("/infra/findings", "image=reg.corp%2Fteam%2Fapi&q=openssl&cvss=9",
         "canonical_vulnerability_id", "CVE-2099-0505"),
        ("/infra/host-findings", f"host={mine}&sev=critical&fix=PATCHED",
         "canonical_vulnerability_id", "CVE-2099-0303"),
    ):
        page = client.get(f"{route}?{params}")
        assert page.status_code == 200 and value in page.text
        json_href = _href(page, rf"{route}/export[.]json[?][^\"]+")
        csv_href = _href(page, rf"{route}/export[.]csv[?][^\"]+")
        assert "page=" not in json_href
        assert [row[field] for row in client.get(json_href).json()] == [value]
        download = client.get(csv_href).text.lstrip("\ufeff")
        assert [row[field] for row in csv.DictReader(download.splitlines())] == [value]

    own = _login("ali").get("/findings/export.json?repo=2&view=all").json()
    assert {row["repo"] for row in own} == {"acme/mine"}


def test_status_and_overdue_filters_drive_dashboard_destinations(db):
    _seed(db)
    stale = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=365)
    expired = _finding(1, "CVE-2099-0888")
    expired.first_seen_at = stale
    closed = _finding(1, "CVE-2099-0999")
    closed.first_seen_at = stale
    closed.lifecycle_status = "RESOLVED"
    db.add_all([expired, closed])
    db.commit()
    _user(db, "boss", role="admin")
    client = _login("boss")
    assert "CVE-2099-0999" not in client.get("/findings?repo=1&view=all").text
    assert "CVE-2099-0999" in client.get("/findings?repo=1&status=all").text

    link = _href(client.get("/"), r"/findings[?][^\"]+sla=overdue")
    page = client.get(link)
    assert "CVE-2099-0888" in page.text and "CVE-2099-0999" not in page.text


def test_login_and_detail_keep_the_filtered_list_and_browser_errors_are_readable(db):
    from fastapi.testclient import TestClient
    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from tests.integration.test_resource_owners_postgres import PASSWORD

    _seed(db)
    _user(db, "boss", role="admin")
    target = "/findings?repo=1&cvss=7.5&view=all&sort=severity%3Aasc&page=9"
    client = TestClient(app)
    login = client.get(target)
    assert login.url.params["next"] == target
    response = client.post("/login", data={
        "username": "boss", "password": PASSWORD, "next": target,
        "csrf_token": client.cookies[CSRF_COOKIE_NAME],
    })
    assert str(response.url).endswith(target)
    assert "1 sonuçtan 1-1" in re.sub(r"<[^>]+>", "", response.text)
    detail = client.get(_href(response, r"/findings/[0-9]+[?][^\"]+"))
    assert target in unescape(detail.text)
    missing = client.get("/findings/999999", headers={"Accept": "text/html"})
    assert missing.status_code == 404 and "Sayfa bulunamadı" in missing.text
    assert client.get("/findings/999999").json()["detail"]

    _user(db, "viewer")
    denied = _login("viewer").get("/settings", headers={"Accept": "text/html"})
    assert denied.status_code == 403 and "Bu sayfaya erişim yetkiniz yok" in denied.text


def test_scan_history_queue_shows_only_authorized_and_unfinished_jobs(db):
    mine, theirs = _seed(db)
    user = _user(db, "ali")
    _assign(db, user, mine)
    now = dt.datetime.now(dt.timezone.utc)
    own_host = db.get(Host, mine)
    own_host.collect_requested_at = now - dt.timedelta(hours=2)
    own_host.last_collect_at = now - dt.timedelta(hours=1)
    db.get(Host, theirs).collect_requested_at = now
    db.add_all([ScanTrigger(repo_id=1, source="manual"), ScanTrigger(repo_id=2, source="manual")])
    db.commit()
    client = _login("ali")
    assert "acme/mine" in client.get("/scan-history?category=repo").text
    assert "acme/theirs" not in client.get("/scan-history?category=repo").text
    page = client.get("/scan-history?category=host&page=100")
    assert "Bekleyen veya süren iş yok." in page.text
    assert "web-mine" in page.text and "web-theirs" not in page.text


# --- Kaynaklarim -----------------------------------------------------------------------------------------------


def test_my_resources_lists_owned_resources_with_counts_and_links(db):
    mine, theirs = _seed(db)
    _extra_findings(db)
    viewer = _user(db, "ali")
    _assign(db, viewer, mine)
    page = _login("ali").get("/my-resources")
    assert page.status_code == 200
    html = page.text
    assert "acme/mine" in html and "acme/theirs" not in html
    assert "/findings?repo=1&amp;view=all" in html and "/secrets?repo=1" in html
    assert "web-mine" in html and "web-theirs" not in html and f"/infra/host-findings?host={mine}&amp;view=all" in html
    assert "reg.corp/team/api" in html and "reg.corp/infra/redis" in html and "reg.corp/x/other" not in html
    assert "repo/sunucu üzerinden" in html, "sunucuda calisan imaj devralinmis olarak isaretlenir"
    assert 'href="/my-resources"' in html

    _user(db, "boss", role="admin")
    admin = _login("boss").get("/my-resources").text
    assert "acme/mine" in admin and "acme/theirs" in admin and "web-theirs" in admin, "atamasiz yonetici: her sey"

    _user(db, "empty")
    assert "Size henüz kaynak atanmadı" in _login("empty").get("/my-resources").text


# --- Guncellemeleri denetle ------------------------------------------------------------------------------------


def test_health_update_check_request_is_admin_only_and_not_duplicated(db):
    _user(db, "boss", role="admin")
    _user(db, "ali")
    viewer = _login("ali")
    assert viewer.post("/health/check-updates", data={"csrf_token": _csrf(viewer)}).status_code == 403
    assert "Güncellemeleri denetle" not in viewer.get("/health").text

    admin = _login("boss")
    r = admin.post("/health/check-updates", data={"csrf_token": _csrf(admin)}, follow_redirects=False)
    assert r.status_code == 303 and "update=requested" in r.headers["location"]
    db.expire_all()
    assert update_state(db)["status"] == "pending" and update_state(db)["requested_by"] == "boss"
    again = admin.post("/health/check-updates", data={"csrf_token": _csrf(admin)}, follow_redirects=False)
    assert "update=busy" in again.headers["location"]
    page = admin.get("/health?update=requested").text
    assert "Denetleniyor" in page and "data-auto-refresh" in page and 'data-live="db-update-state"' in page
    assert db.execute(text("SELECT count(*) FROM audit_log WHERE action = 'advisory_update_requested'")).scalar() == 1


def test_orchestrator_runs_the_update_check_and_reports_updated_then_current(db, monkeypatch):
    core_db.init_engine(DATABASE_URL)
    payload = {"osv": "aaa"}

    def osv(_dir, ecosystem):
        return MirrorSyncResult(f"osv-{ecosystem}", True, item_count=1, checksum=payload["osv"])

    monkeypatch.setattr(om, "sync_osv_ecosystem_db", osv)
    monkeypatch.setattr(om, "sync_kev", lambda: MirrorSyncResult("kev", True, item_count=0, checksum="k1", payload=[]))
    monkeypatch.setattr(om, "sync_epss", lambda: MirrorSyncResult("epss", False, error="HTTP 503"))
    monkeypatch.setattr(om, "enrich_findings", lambda session: {})
    monkeypatch.setattr(om, "_TRIVY_DB_ENABLED", False)
    rematch = []
    monkeypatch.setattr(om, "_run_hat_b_full_match", lambda: rematch.append(1))

    assert om._process_update_request() is False, "istek yokken bir sey yapmaz"
    request_update(db, "boss")
    db.commit()
    assert om._process_update_request() is True
    db.expire_all()
    state = update_state(db)
    by_source = {r["source"]: r["result"] for r in state["results"]}
    assert state["status"] == "done" and state["finished_at"] is not None
    assert by_source["osv-npm"] == "updated" and by_source["kev"] == "updated" and by_source["epss"] == "failed"
    assert state["rematched"] is True and rematch == [1]

    # Ayni icerik ikinci kez: "zaten guncel", yeniden eslestirme yok.
    request_update(db, "boss")
    db.commit()
    om._process_update_request()
    db.expire_all()
    state = update_state(db)
    assert {r["source"]: r["result"] for r in state["results"]}["osv-npm"] == "current"
    assert state["rematched"] is False and rematch == [1]

    _user(db, "boss", role="admin")
    page = _login("boss").get("/health").text
    assert "1 kaynak indirilemedi" in page and "Zaten güncel" in page and 'data-toast-result="warning"' in page


def test_interrupted_update_check_is_resumed_after_restart(db, monkeypatch):
    core_db.init_engine(DATABASE_URL)
    monkeypatch.setattr(om, "_run_mirror_sync", lambda collect=None: collect.append(
        {"source": "kev", "result": "current", "error": None}))
    monkeypatch.setattr(om, "_TRIVY_DB_ENABLED", False)
    request_update(db, "boss")
    state = update_state(db)
    state.update(status="running", started_at=state["requested_at"])
    save_state(db, state)  # orchestrator calisirken yeniden basladi
    db.commit()
    assert om._process_update_request() is False, "calisiyor gorunen istek normal dongude yeniden alinmaz"
    assert om._process_update_request(resume_running=True) is True
    db.expire_all()
    assert update_state(db)["status"] == "done"


# --- statik dosyalar ve canli yenileme -------------------------------------------------------------------------


def test_static_assets_are_versioned_and_live_regions_are_marked(db):
    _seed(db)
    _user(db, "boss", role="admin")
    c = _login("boss")
    html = c.get("/repositories").text
    assert "/static/menus.js?v=" in html and "/static/toast.js?v=" in html and "/static/css/components.css?v=" in html
    assert 'data-live="repo-status-1"' in html and 'data-live="repo-open-1"' in html
    assert "Bildirim ayarları" in html and "Atanan kaynaklar" in html
    versioned = c.get("/static/menus.js?v=abc")
    assert versioned.status_code == 200 and "immutable" in versioned.headers["cache-control"]
    assert c.get("/static/menus.js").headers["cache-control"] == "no-cache"
