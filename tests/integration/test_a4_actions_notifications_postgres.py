"""A4: imaj/sunucu bulgularinda elle durum, bildirim olaylari, disa aktarma/API ve panel entegrasyonu."""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import io
import json
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

from adapters.trivy_image import ParsedVuln  # noqa: E402
from core import auth, infra_notifications  # noqa: E402
from core.image_model import host_fix_fn, ingest_host_findings, ingest_image_findings, resolve_unreferenced  # noqa: E402
from core.digest import build_digest, digest_counts  # noqa: E402
from core.infra_notifications import notify_infra  # noqa: E402
from core.models import (  # noqa: E402
    ApiToken, AuditLog, Finding, Host, HostFinding, HostFindingEvent, HostScan, Image, ImageFinding, ImageFindingEvent, ImageInstance,
    NotificationLog, Repository, ScanRun, User,
)
from core.notifications import SmtpSettings, TeamsSettings  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402
from tests.integration.ownership import grant_everything  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)
DIGEST = "sha256:" + "d" * 64
EVIL = "=cmd|'/c calc'!A1"
SMTP = SmtpSettings("smtp.corp.example", 25, False, "scanner@corp.example")
TEAMS = TeamsSettings("https://teams.example/webhook", {"critical_infra_finding": True, "host_key_mismatch": True})
PASSWORD = "Sifre-123456!"


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)
    with eng.begin() as conn:
        for t in ("notification_log", "host_finding_events", "host_findings", "host_scans", "image_instances", "hosts",
                  "image_finding_events", "image_findings", "images", "repo_image_refs", "finding_sources", "finding_events",
                  "findings", "repositories", "sessions", "api_tokens", "collection_jobs"):
            conn.execute(text(f"DELETE FROM {t}"))
        conn.execute(text("DELETE FROM users WHERE username LIKE 'a4-%'"))
        conn.execute(text("DELETE FROM audit_log WHERE action IN ('finding_status_changed', 'settings_teams_updated')"))
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.close()
    eng.dispose()


def _vuln(vuln_id, score=9.8, name="openssl", engines=("trivy",), source=None):
    return ParsedVuln("os-pkgs", "debian", name, "3.0.1-1", f"pkg:deb/debian/{name}@3.0.1-1", f"pkg:deb/debian/{name}@3.0.1-1",
                      vuln_id, [], "HIGH", score, None, None, "debian", "affected", None, engines=engines, source_package=source or name,
                      binaries=((name, "3.0.1-1"),))


def _host(session, name="web-01", **kw):
    h = Host(hostname=name, ip="10.0.0.7", ssh_port=22, ssh_user="secscanner", credential_ref="prod-web", host_key="k",
             host_key_fingerprint="SHA256:x", environment="prod", **kw)
    session.add(h)
    session.commit()
    return h


def _host_findings(session, host, vulns, baseline=False, ok=True):
    ingest_host_findings(session, host.id, 1, ok, vulns, baseline, fix_fn=host_fix_fn("debian"), engines_ok={"trivy"})
    session.commit()


def _image_findings(session, vulns, baseline=False, host=None):
    if session.get(Image, DIGEST) is None:
        session.add(Image(digest=DIGEST, status="ready"))
    if host is not None:
        session.add(ImageInstance(host_id=host.id, container_name="web", runtime="docker", image_ref="r/web:1", image_id=DIGEST,
                                  platform_digest=DIGEST, origin="registry_verified", repo_digests=[], running=True))
    ingest_image_findings(session, DIGEST, 1, True, vulns, baseline)
    session.commit()


def _client(session, role="admin"):
    name = f"a4-{role}"
    if session.execute(select(User).where(User.username == name)).scalar_one_or_none() is None:
        session.add(User(username=name, password_hash=auth.hash_password(PASSWORD), role=role, is_active=True))
        session.commit()
    from app.main import app

    client = TestClient(app, base_url="https://testserver")
    client.__enter__()
    token = client.get("/login").text.split('name="csrf_token" value="')[1].split('"')[0]
    r = client.post("/login", data={"username": name, "password": PASSWORD, "csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return client


def _csrf(client, path="/"):
    return client.get(path).text.split('name="csrf_token" value="')[1].split('"')[0]


@pytest.mark.parametrize("asset", ["host", "image"])
def test_scan_changes_survive_later_scans(session, asset):
    if asset == "host":
        host = _host(session)
        target = {"host_id": host.id}
    else:
        session.add(Image(digest=DIGEST, status="ready"))
        target = {"digest": DIGEST}

    def scan(*ids):
        run = ScanRun(run_type=asset + "_scan", status="success", details=target)
        session.add(run)
        session.flush()
        vulns = [_vuln(f"CVE-2099-{i}") for i in ids]
        if asset == "host":
            stats, _ = ingest_host_findings(session, host.id, run.id, True, vulns, False,
                                             fix_fn=host_fix_fn("debian"), engines_ok={"trivy"})
        else:
            stats, _ = ingest_image_findings(session, DIGEST, run.id, True, vulns, False)
        run.details = {**target, **vars(stats)}
        session.commit()
        return f"/scan-history/{run.id}"

    scan(1001, 1002)
    changed = scan(1002, 1003)
    reopened = scan(1001, 1002, 1003)
    client = _client(session)
    page = client.get(changed).text
    assert "CVE-2099-1002" not in page and "CVE-2099-1001" in page and "CVE-2099-1003" in page
    assert "1 yeni" in page and "1 kapandı" in page
    assert 'href="#created"' in page and 'href="#resolved"' in page
    created, closed = page.split('id="created"')[1].split('id="resolved"')
    assert "CVE-2099-1003" in created and "CVE-2099-1001" not in created
    assert "CVE-2099-1001" in closed and "CVE-2099-1003" not in closed
    assert ">Güncel durum<" not in page and "Çözüldü" not in page and "badge-REOPENED" not in page
    for url, kind, expected in [(changed, "created", 1003), (changed, "resolved", 1001), (reopened, "reopened", 1001)]:
        filtered = client.get(url + "?change=" + kind).text
        assert f"CVE-2099-{expected}" in filtered and filtered.count("CVE-2099-") == 1
    assert "CVE-2099-1002" in client.get(reopened + "?change=linked").text


# --- elle durum -------------------------------------------------------------------------------------


@pytest.fixture(params=["image", "host"])
def kind(request, session):
    host = _host(session)
    if request.param == "image":
        _image_findings(session, [_vuln("CVE-2099-1")], host=host)
        return "/infra/findings", ImageFinding, ImageFindingEvent, session.execute(select(ImageFinding)).scalar_one()
    _host_findings(session, host, [_vuln("CVE-2099-1")])
    return "/infra/host-findings", HostFinding, HostFindingEvent, session.execute(select(HostFinding)).scalar_one()


def _post(client, base, finding_id, **data):
    if "csrf_token" not in data:
        data["csrf_token"] = _csrf(client, f"{base}/{finding_id}")
    return client.post(f"{base}/{finding_id}/status", data=data, follow_redirects=False)


def test_admin_changes_status_with_audit_and_actor(session, kind):
    base, model, event_model, f = kind
    client = _client(session)
    r = _post(client, base, f.id, new_status="ACCEPTED_RISK", reason="  telafi edici kontrol\n var ")
    assert r.status_code == 303
    session.expire_all()
    assert session.get(model, f.id).lifecycle_status == "ACCEPTED_RISK"
    event = session.execute(select(event_model).where(event_model.event_type == "status_changed_manual")).scalar_one()
    assert (event.actor, event.reason, event.from_status, event.to_status) == (
        "a4-admin", "telafi edici kontrol var", "OPEN", "ACCEPTED_RISK")
    audit = session.execute(select(AuditLog).where(AuditLog.action == "finding_status_changed")).scalar_one()
    assert audit.target_type.endswith("_finding") and audit.detail["to"] == "ACCEPTED_RISK"
    page = client.get(f"{base}/{f.id}").text
    assert "a4-admin" in page and "telafi edici kontrol var" in page
    assert "CVE-2099-1" not in client.get(base + "?show=all").text, "kabul edilen risk acik listede gorunmez"


@pytest.mark.parametrize("data,code", [
    ({"new_status": "RESOLVED", "reason": "x"}, 400), ({"new_status": "SILINDI", "reason": "x"}, 400),
    ({"new_status": "FALSE_POSITIVE", "reason": "   "}, 400), ({"new_status": "IN_PROGRESS"}, 303),
])
def test_status_rules(session, kind, data, code):
    base, model, _, f = kind
    assert _post(_client(session), base, f.id, **data).status_code == code


def test_viewer_and_missing_csrf_cannot_change_status(session, kind):
    base, model, _, f = kind
    viewer = _client(session, "viewer")
    grant_everything(session, "a4-viewer")  # goruntuleyici yalniz sahibi oldugu kaynaklari gorur
    assert 'id="status-change"' not in viewer.get(f"{base}/{f.id}").text
    assert _post(viewer, base, f.id, new_status="IN_PROGRESS").status_code == 403
    admin = _client(session)
    assert 'id="status-change"' in admin.get(f"{base}/{f.id}").text
    assert admin.post(f"{base}/{f.id}/status", data={"new_status": "IN_PROGRESS"}, follow_redirects=False).status_code in (400, 403, 422)
    assert _post(admin, base, 999999, new_status="IN_PROGRESS", csrf_token=_csrf(admin)).status_code == 404
    session.expire_all()
    assert session.get(model, f.id).lifecycle_status == "OPEN"


def test_engines_never_override_a_suppressed_status(session):
    host = _host(session)
    _host_findings(session, host, [_vuln("CVE-2099-1")])
    _image_findings(session, [_vuln("CVE-2099-1")])
    for model in (HostFinding, ImageFinding):
        session.execute(select(model)).scalar_one().lifecycle_status = "FALSE_POSITIVE"
    session.commit()
    _host_findings(session, host, [_vuln("CVE-2099-1")])  # yine goruluyor
    _host_findings(session, host, [])  # kayboldu
    _image_findings(session, [])
    resolve_unreferenced(session, [], collection_ok=True)
    session.commit()
    session.expire_all()
    for model in (HostFinding, ImageFinding):
        assert session.execute(select(model.lifecycle_status)).scalar_one() == "FALSE_POSITIVE"


# --- bildirimler ------------------------------------------------------------------------------------


@pytest.fixture()
def outbox(monkeypatch):
    box = {"email": [], "teams": [], "fail": False}

    def email(smtp, to, subject, body, html=None):
        if box["fail"]:
            raise OSError("smtp yok")
        box["email"].append((to, subject, body))

    monkeypatch.setattr(infra_notifications, "send_email", email)
    monkeypatch.setattr(infra_notifications, "send_teams_message", lambda url, title, body: box["teams"].append((title, body)))
    return box


def _notify(session, smtp=SMTP, teams=TEAMS, recipients=("sec@corp.example",)):
    out = notify_infra(session, smtp, list(recipients), teams, "https://panel.corp.example")
    session.commit()
    return out


def test_new_critical_findings_are_consolidated_once(session, outbox):
    host = _host(session)
    _host_findings(session, host, [_vuln("CVE-2099-1"), _vuln("CVE-2099-2", score=5.0, name="low")])
    _host_findings(session, _host(session, "base-01"), [_vuln("CVE-2099-3")], baseline=True)
    _image_findings(session, [_vuln("CVE-2099-4")], host=host)
    _notify(session)
    assert len(outbox["email"]) == 1
    to, subject, body = outbox["email"][0]
    assert to == "sec@corp.example" and "2 yeni kritik bulgu" in subject
    assert "web-01 (prod): CVE-2099-1 openssl" in body and "çalışan: web-01/web" in body and "CVE-2099-4" in body
    assert "CVE-2099-2" not in body and "CVE-2099-3" not in body, "dusuk skor ve baseline bildirilmez"
    _notify(session)
    assert len(outbox["email"]) == 1 and len(outbox["teams"]) == 1, "ayni bulgu bir kez"
    _host_findings(session, host, [_vuln("CVE-2099-1"), _vuln("CVE-2099-5", score=1.0, name="x")])
    row = session.execute(select(HostFinding).where(HostFinding.canonical_vulnerability_id == "CVE-2099-5")).scalar_one()
    _notify(session)
    assert len(outbox["email"]) == 1
    row.kev = True  # sonradan KEV'e girdi
    session.commit()
    _notify(session)
    assert len(outbox["email"]) == 2 and "CVE-2099-5" in outbox["email"][1][2] and "KEV" in outbox["email"][1][2]


@pytest.mark.parametrize("scans,baseline", [(1, True), (2, False)])
def test_new_vulnerable_deployment_notifies_but_onboarding_does_not(session, outbox, tmp_path, scans, baseline):
    """Sunucu ilk eklendiginde gorulen imaj sessizdir; sonradan kurulan zafiyetli imaj bildirilir."""
    from core.models import HostScan
    from orchestrator.images import deployed_after_onboarding

    host = _host(session)
    for hours in range(scans, 0, -1):
        session.add(HostScan(host_id=host.id, status="inventory", started_at=NOW - dt.timedelta(hours=hours)))
    _image_findings(session, [], host=host)
    session.commit()
    assert deployed_after_onboarding(session, DIGEST) is (not baseline)
    _image_findings(session, [_vuln("CVE-2099-9")], baseline=not deployed_after_onboarding(session, DIGEST))
    _notify(session, teams=None)
    assert len(outbox["email"]) == (0 if baseline else 1)


def test_teams_message_never_contains_asset_package_or_cve_names(session, outbox):
    host = _host(session, "gizli-sunucu")
    _host_findings(session, host, [_vuln("CVE-2099-1", name="gizli-paket")])
    _notify(session)
    title, body = outbox["teams"][0]
    assert title == "Kritik altyapı bulgusu" and "1 yeni kayıt" in body and "https://panel.corp.example/infra" in body
    for secret in ("gizli-sunucu", "gizli-paket", "CVE-2099-1", "10.0.0.7"):
        assert secret not in title + body


def test_teams_event_toggle_and_disabled_channels(session, outbox):
    _host_findings(session, _host(session), [_vuln("CVE-2099-1")])
    assert _notify(session, smtp=None, teams=None) == {}
    _notify(session, smtp=None, teams=TeamsSettings("https://t.example/x", {}))
    assert outbox == {"email": [], "teams": [], "fail": False}
    assert session.execute(select(func.count()).select_from(NotificationLog)).scalar_one() == 0


def test_failed_delivery_is_retried_instead_of_lost(session, outbox):
    _host_findings(session, _host(session), [_vuln("CVE-2099-1")])
    outbox["fail"] = True
    _notify(session, teams=None)
    assert session.execute(select(func.count()).select_from(NotificationLog)).scalar_one() == 0
    outbox["fail"] = False
    _notify(session, teams=None)
    assert len(outbox["email"]) == 1


def test_suppressed_and_resolved_findings_are_not_notified(session, outbox):
    host = _host(session)
    _host_findings(session, host, [_vuln("CVE-2099-1"), _vuln("CVE-2099-2", name="b")])
    rows = session.execute(select(HostFinding).order_by(HostFinding.id)).scalars().all()
    rows[0].lifecycle_status, rows[1].lifecycle_status = "ACCEPTED_RISK", "RESOLVED"
    session.commit()
    _notify(session)
    assert outbox["email"] == [] and outbox["teams"] == []


def test_host_key_mismatch_alerts_once_per_day_and_sanitises_untrusted_text(session, outbox):
    host = _host(session, "evil\r\nBcc: x@evil.example", last_collect_error="host_key_mismatch", last_collect_at=NOW)
    _notify(session)
    _notify(session)
    assert len(outbox["email"]) == 1
    subject, body = outbox["email"][0][1:]
    assert "host anahtarı" in subject and "\nBcc:" not in body and "\r" not in body and "evil Bcc: x@evil.example" in body
    assert "evil" not in outbox["teams"][0][1]
    host.last_collect_at = NOW + dt.timedelta(days=1)
    session.commit()
    _notify(session)
    assert len(outbox["email"]) == 2


def _repo_finding(session, vuln_id, score, status="OPEN", resolved_at=None):
    if session.get(Repository, 5) is None:
        session.add(Repository(github_repo_id=5, owner="acme", name="web", full_name="acme/web", default_branch="main",
                               visibility="private"))
        session.flush()
    session.add(Finding(repo_id=5, lockfile_path="package-lock.json", ecosystem="npm", package_name=f"pkg-{vuln_id}", version="1",
                        canonical_vulnerability_id=vuln_id, aliases=[], verification_status="VERIFIED", severity_cvss_score=score,
                        lifecycle_status=status, resolved_at=resolved_at))
    session.commit()


def test_digest_counts_only_cvss_7_and_above_closed_in_window_and_still_open(session):
    since = NOW - dt.timedelta(hours=24)
    _repo_finding(session, "GHSA-1", 9.8)                                   # acik
    _repo_finding(session, "GHSA-2", 7.0)                                   # acik (sinir dahil)
    _repo_finding(session, "GHSA-3", 6.9)                                   # 7 alti: sayilmaz
    _repo_finding(session, "GHSA-4", None)                                  # skor yok: sayilmaz
    _repo_finding(session, "GHSA-5", 8.0, "RESOLVED", NOW - dt.timedelta(hours=2))    # pencerede kapandi
    _repo_finding(session, "GHSA-6", 8.0, "RESOLVED", NOW - dt.timedelta(days=3))     # pencere disi
    host = _host(session)
    _host_findings(session, host, [_vuln("CVE-2099-1", 9.8, "openssl"), _vuln("CVE-2099-2", 5.0, "zlib"),
                                   _vuln("CVE-2099-3", 7.5, "curl")])
    _host_findings(session, host, [_vuln("CVE-2099-2", 5.0, "zlib")])      # openssl + curl kapandi
    _image_findings(session, [_vuln("CVE-2099-4", 8.8, "nginx")], host=host)
    counts = digest_counts(session, since, images=True, servers=True)
    pick = lambda part: {k: part[k] for k in ("closed", "open")}  # noqa: E731 -- yeni/yama sayilari ayri testte
    assert pick(counts["repos"]) == {"closed": 1, "open": 2}
    assert pick(counts["servers"]) == {"closed": 2, "open": 0}
    assert pick(counts["images"]) == {"closed": 0, "open": 1}
    assert digest_counts(session, since, images=False, servers=False)["images"] is None
    digest = build_digest(counts, panel_url="https://panel.example")
    teams = digest["teams"]
    lines = teams.splitlines()
    at = lines.index("Repolar")
    assert lines[at + 1] == "  Hâlâ açık: 2" and "  Kapanan: 1" in lines[at + 2:at + 4] and "CVSS 7 ve üzeri" in teams
    assert "pkg-" not in teams and "openssl" not in teams and "web-01" not in teams and "CVE-" not in teams and "GHSA" not in teams
    # E-posta (kurum ici): kritik listesi ve kaynak basina satir isimli; sayilar Teams metniyle ayni.
    body = digest["body"].splitlines()
    urgent = digest["body"].split("ACİL KAPATILMASI GEREKENLER")[1].split("DİĞER AÇIKLAR")[0]
    others = digest["body"].split("DİĞER AÇIKLAR")[1].split("REPOLAR")[0]
    assert "GHSA-1 · acme/web · CVSS 9.8 · yama: Belirsiz · " in urgent
    assert "GHSA-2" not in urgent, "CVSS 7.0, yeni: kritik / gecikmis degil -> acil listede yok"
    assert "GHSA-2 · acme/web · CVSS 7.0" in others, "ama kapsamdaki diger acik olarak govdede adiyla listelenir"
    assert any(line.startswith("acme/web: açık 2, yeni ") and ", kapanan 1" in line for line in body)
    assert "Açık: 3 · " in digest["body"] and "SUNUCULAR" in digest["body"] and "DOCKER İMAJLARI" in digest["body"]
    assert digest["body"].index("REPOLAR") < digest["body"].index("SUNUCULAR") < digest["body"].index("DOCKER İMAJLARI")


def test_digest_reports_what_could_not_be_scanned(session):
    host = _host(session)
    session.add(HostScan(host_id=host.id, status="collect_failed", started_at=NOW))
    session.add(Image(digest=DIGEST, status="ready"))
    session.add(ImageInstance(host_id=host.id, container_name="web", runtime="docker", image_ref="r/web:1", image_id=DIGEST,
                              platform_digest=None, origin="unknown", repo_digests=[], running=True))
    session.commit()
    counts = digest_counts(session, NOW - dt.timedelta(hours=24), images=True, servers=True)
    body = build_digest(counts)["body"]
    assert "Taranamadı (temiz sayılmaz): 1 sunucu toplaması başarısız, 1 çalışan container değerlendirilemedi" in body
    assert "Taranamadı" not in build_digest(digest_counts(session, NOW + dt.timedelta(hours=1), images=False, servers=False))["body"]


def test_digest_warns_only_about_scans_still_failing_and_names_them_right(session):
    """Lab bulgusu (2026-12-09): yeniden baslatmada yarida kalan sunucu eslestirmesi (repo_id bos ScanRun) "1 repo
    taramasi basarisiz" diye yaziliyordu ve 3 dakika sonra basariyla tekrarlandigi halde uyari olarak kaliyordu."""
    from core.models import ScanRun

    host = _host(session)
    session.add(Repository(github_repo_id=5, owner="acme", name="web", full_name="acme/web", default_branch="main",
                           visibility="private"))
    session.flush()
    runs = [ScanRun(repo_id=None, run_type="host_scan", status="failed", started_at=NOW - dt.timedelta(hours=2)),
            ScanRun(repo_id=5, run_type="extraction", status="failed", started_at=NOW - dt.timedelta(hours=3)),
            ScanRun(repo_id=5, run_type="extraction", status="success", started_at=NOW - dt.timedelta(hours=1))]
    session.add_all(runs)
    session.add_all([HostScan(host_id=host.id, status="failed", started_at=NOW - dt.timedelta(hours=2)),
                     HostScan(host_id=host.id, status="success", started_at=NOW - dt.timedelta(hours=1))])
    session.commit()
    try:
        since = NOW - dt.timedelta(hours=24)
        counts = digest_counts(session, since, images=False, servers=True)
        assert counts["not_scanned"] == {"repo_scans": 0, "host_collections": 0, "host_matches": 0}
        assert "Taranamadı" not in build_digest(counts)["body"]
        session.add(HostScan(host_id=host.id, status="failed", started_at=NOW - dt.timedelta(minutes=5)))
        session.add(ScanRun(repo_id=5, run_type="extraction", status="partial", started_at=NOW - dt.timedelta(minutes=5)))
        session.commit()
        body = build_digest(digest_counts(session, since, images=False, servers=True))["body"]
        assert "Taranamadı (temiz sayılmaz): 1 repo taraması başarısız, 1 sunucu açık eşleştirmesi başarısız" in body
    finally:
        session.rollback()
        session.execute(text("DELETE FROM scan_runs WHERE repo_id = 5 OR (repo_id IS NULL AND run_type = 'host_scan' "
                             "AND started_at = :t)"), {"t": NOW - dt.timedelta(hours=2)})
        session.commit()


def test_daily_digest_goes_to_email_and_teams_once_per_day_unless_forced(session, monkeypatch):
    from core import notifications
    from orchestrator import main as orchestrator_main

    mails, teams_msgs = [], []
    monkeypatch.setattr(notifications, "send_email",
                        lambda smtp, to, subject, body, attachments=None, html=None:
                        mails.append((to, subject, body, attachments, html)))
    monkeypatch.setattr(notifications, "send_teams_message", lambda url, title, body: teams_msgs.append((title, body)))
    for name, value in (("image_scan_enabled", True), ("host_scan_enabled", True), ("panel_base_url", "https://panel.corp.example")):
        monkeypatch.setattr(orchestrator_main.settings, name, value)
    teams = TeamsSettings("https://teams.example/x", {"daily_digest": True})
    _repo_finding(session, "GHSA-1", 9.8)
    send = lambda **kw: (orchestrator_main._send_daily_digest(session, SMTP, ["sec@corp.example"], teams, **kw), session.commit())

    send()
    send()
    assert len(mails) == 1 and len(teams_msgs) == 1
    # Teams: yalniz sayilar. E-posta (varsayilan bicim): isimli metin + tek Excel ayrinti listesi eki.
    assert "Repolar\n  Hâlâ açık: 1\n" in teams_msgs[0][1] and "GHSA-1" not in teams_msgs[0][1]
    assert "acme/web" not in teams_msgs[0][1]
    assert teams_msgs[0][1].rstrip().endswith("Panel: https://panel.corp.example/")
    (name, listing), = mails[0][3]
    assert "GHSA-1 · acme/web · CVSS 9.8" in mails[0][2]
    assert f"Tüm açıklar ekteki Excel dosyasında: {name}" in mails[0][2]
    assert "Panel: https://panel.corp.example/" in mails[0][2]
    page = mails[0][4]  # HTML surumu: ayni icerik, ayni ek adi
    assert page.startswith("<!DOCTYPE html") and "GHSA-1" in page and name in page
    assert 'href="https://panel.corp.example/"' in page
    assert name.startswith("stackguard-guvenlik-ozeti-") and name.endswith(".xlsx") and isinstance(listing, bytes)
    from io import BytesIO

    from openpyxl import load_workbook
    sheet = load_workbook(BytesIO(listing))["Açık bulgular (1)"]
    assert sheet.cell(2, 5).value == "GHSA-1" and sheet.cell(2, 4).value == "acme/web"
    send(force=True)
    send(force=True)
    assert len(mails) == 3 and len(teams_msgs) == 3  # elle gonderim her seferinde ayri mesaj


def test_orchestrator_notification_failure_does_not_break_the_cycle(session, monkeypatch):
    from core.db import init_engine
    from orchestrator import main as orchestrator_main

    init_engine(DATABASE_URL)
    monkeypatch.setattr(orchestrator_main, "notify_infra", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    orchestrator_main._notify_infra()


# --- disa aktarma + API ------------------------------------------------------------------------------


def _seed_all(session):
    host = _host(session, EVIL, owner="+takim")
    _host_findings(session, host, [_vuln("CVE-2099-1", name="openssl")])
    _image_findings(session, [_vuln("CVE-2099-2", name="@SUM(1)")], host=host)
    session.add(Repository(github_repo_id=5, owner="acme", name="web", full_name="acme/web", default_branch="main", visibility="private"))
    session.add(Finding(repo_id=5, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash", version="4.17.4",
                        canonical_vulnerability_id="GHSA-aaaa-bbbb-cccc", aliases=[], verification_status="VERIFIED"))
    session.commit()
    return host


def _rows(response):
    return list(csv.DictReader(io.StringIO(response.text)))


def test_csv_exports_neutralise_spreadsheet_formulas(session):
    _seed_all(session)
    client = _client(session)
    host = _rows(client.get("/infra/host-findings/export.csv"))
    assert host[0]["host"] == "'" + EVIL and host[0]["owner"] == "'+takim" and host[0]["binary_packages"] == "openssl@3.0.1-1"
    image = _rows(client.get("/infra/findings/export.csv"))
    assert image[0]["package_name"] == "'@SUM(1)" and image[0]["running_on"] == "'" + EVIL + "/web"
    unified = _rows(client.get("/infra/all-findings/export.csv"))
    assert {r["source_type"] for r in unified} == {"repo", "image", "host"}
    assert all(not v.startswith(("=", "+", "@")) for r in unified + host + image for v in r.values())


def test_json_exports_and_status_filter(session):
    _seed_all(session)
    client = _client(session)
    r = client.get("/infra/host-findings/export.json")
    assert "attachment" in r.headers["content-disposition"]
    row = r.json()[0]
    assert row["source_type"] == "host" and row["host"] == EVIL and row["severity_cvss_score"] == 9.8 and row["engines"] == ["trivy"]
    assert client.get("/infra/host-findings/export.json?status=RESOLVED").json() == []
    assert len(client.get("/infra/findings/export.json?status=%27%3B--").json()) == 1, "gecersiz suzgec varsayilana duser"
    only = client.get("/infra/all-findings/export.json?source_type=image").json()
    assert [x["source_type"] for x in only] == ["image"] and only[0]["asset"] == DIGEST
    assert len(client.get("/infra/all-findings/export.json?source_type=x'%20OR%201=1").json()) == 3


def test_exported_file_names_start_with_the_app_name(session):
    client = _client(session)
    for path, name in (
        ("/findings/export.csv", "findings.csv"), ("/findings/export.json", "findings.json"),
        ("/secrets/export.csv", "secret_findings.csv"), ("/secrets/export.json", "secret_findings.json"),
        ("/audit-log/export.csv", "audit_log.csv"),
        ("/infra/host-findings/export.csv", "host_findings.csv"), ("/infra/host-findings/export.json", "host_findings.json"),
        ("/infra/findings/export.csv", "image_findings.csv"), ("/infra/findings/export.json", "image_findings.json"),
        ("/infra/all-findings/export.csv", "all_findings.csv"), ("/infra/all-findings/export.json", "all_findings.json"),
    ):
        r = client.get(path)
        assert r.status_code == 200, path
        assert r.headers["content-disposition"] == f'attachment; filename="stackguard-{name}"'


def test_exports_require_login(session):
    from app.main import app

    client = TestClient(app)
    for path in ("/infra/host-findings/export.csv", "/infra/findings/export.json", "/infra/all-findings/export.csv"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code in (302, 303, 401, 403), path


def test_api_serves_infrastructure_findings_to_tokens_only(session):
    _seed_all(session)
    client = _client(session)
    raw, hashed = auth.generate_api_token()
    user = session.execute(select(User).where(User.username == "a4-admin")).scalar_one()
    session.add(ApiToken(user_id=user.id, name="a4", token_hash=hashed))
    session.commit()
    from app.main import app

    anonymous = TestClient(app)
    headers = {"Authorization": f"Bearer {raw}"}
    for path, count in (("/api/host-findings", 1), ("/api/image-findings", 1), ("/api/all-findings", 3),
                        ("/api/all-findings?source_type=repo", 1)):
        assert anonymous.get(path).status_code == 401, path
        assert len(anonymous.get(path, headers=headers).json()) == count, path


# --- panel entegrasyonu ------------------------------------------------------------------------------


def test_dashboard_card_subnav_coverage_and_settings(session):
    session.execute(text("DELETE FROM secret_findings"))  # fixture temizlemiyor: bos durum icin
    session.commit()
    client = _client(session)
    empty = client.get("/").text
    for section in ("summary-repos", "summary-images", "summary-servers"):
        assert f'id="{section}"' in empty
    assert "Henüz bağlı sunucu yok" in empty and "Henüz taranmış imaj yok" in empty and "Henüz taranan repo yok" in empty
    assert "Bulgulara git" not in empty and "Bulguları İncele" not in empty  # kaynak yokken yanıltıcı buton yok
    host = _seed_all(session)
    image = session.get(Image, DIGEST)
    image.last_match_status, image.last_error = "partial", "grype_db_missing"
    session.commit()
    home = client.get("/").text
    assert "Kapatılan açıklar" in home and "Genel İlerleme" in home and "Bulguları İncele" in home
    assert "Henüz bağlı sunucu yok" not in home and "Aksiyon alınabilir" not in home.split('id="summary-repos"')[1]
    for path in ("/infra", "/infra/servers", "/infra/host-findings", "/infra/images", "/infra/findings",
                 "/repositories", "/findings", "/secrets"):
        page = client.get(path).text
        assert 'class="subnav"' in page and f'href="{path}" class="active"' in page, path
    # Sidebar: repo/sunucu/imaj tek "Varliklar", tum bulgu turleri tek "Bulgular", eski genel bakis "Sistem sagligi" altinda.
    assert 'href="/repositories" class="active"' in client.get("/infra/servers").text
    assert 'href="/findings" class="active"' in client.get("/infra/host-findings").text
    assert 'href="/health" class="active"' in client.get("/infra").text
    coverage = client.get("/coverage").text
    assert "PARTIAL / başarısız imaj eşleştirmesi" in coverage and "grype_db_missing" in coverage
    token = _csrf(client, "/settings")
    r = client.post("/settings/teams", data={"csrf_token": token, "event_critical_infra": "true", "event_host_key": "true"})
    assert r.status_code == 200
    events = session.execute(text("SELECT value -> 'events' FROM settings WHERE key = 'notifications_teams' OR key LIKE '%teams%'")).scalar()
    assert events["critical_infra_finding"] is True and events["host_key_mismatch"] is True


def test_host_schedule_settings_validate_and_apply(session):
    client = _client(session)
    token = _csrf(client, "/settings")
    bad = client.post("/settings/host-schedule", data={"csrf_token": token, "min_interval_hours": "0", "default_window": ""})
    assert bad.status_code == 400 and "1-336" in bad.text
    bad_window = client.post("/settings/host-schedule", data={"csrf_token": token, "min_interval_hours": "", "default_window": "nope"})
    assert bad_window.status_code == 400 and "bakım penceresi" in bad_window.text
    # Pencere Turkiye saatiyle girilir (UTC+3), UTC saklanir; Tarama plani sayfasi yine yerel gosterir.
    ok = client.post("/settings/host-schedule", data={"csrf_token": token, "min_interval_hours": "6", "default_window": "01:00-07:00"})
    assert ok.status_code == 200 and "zamanlaması kaydedildi" in ok.text and '<option value="01:00" selected>' in ok.text and '<option value="07:00" selected>' in ok.text
    stored = session.execute(text("SELECT value FROM settings WHERE key = 'host_schedule'")).scalar()
    assert stored == {"min_interval_hours": 6.0, "default_window": "22:00-04:00"}


def test_schedule_links_to_asset_management_for_host_exclusion(session):
    host = _host(session)
    client = _client(session)
    page = client.get("/schedule").text
    assert 'href="/repositories"' in page and f"/infra/servers/{host.id}/toggle" not in page
    assert 'href="/infra/servers"' in page and host.hostname in client.get("/infra/servers").text
    assert f"/infra/servers/{host.id}/toggle" in client.get(f"/infra/servers/{host.id}").text
    token = _csrf(client, "/schedule")
    r = client.post(f"/infra/servers/{host.id}/toggle", data={"csrf_token": token, "next": "/schedule#host-plan"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/schedule#host-plan"
    # Acik yonlendirme yok: uygulama disi hedef ana sayfaya duser.
    r2 = client.post(f"/infra/servers/{host.id}/toggle", data={"csrf_token": token, "next": "//evil.example"},
                     follow_redirects=False)
    assert r2.headers["location"] == "/"
    client.post(f"/infra/servers/{host.id}/toggle", data={"csrf_token": token}, follow_redirects=False)
    session.expire_all()
    assert session.get(Host, host.id).enabled is False


def test_netbox_settings_reject_unconfigured_key_and_store_base_url_without_it(session):
    # Onceki bir kosudan (ör. asagidaki sifreleme testi) kalan kayitli key bu testi bozmasin.
    session.execute(text("DELETE FROM settings WHERE key = 'netbox'"))
    session.commit()
    client = _client(session)
    token = _csrf(client, "/settings")
    # Sunucuda NETBOX_ENCRYPTION_KEY_PATH yapilandirilmamis (test ortaminda varsayilan) -- key reddedilmeli.
    r = client.post("/settings/netbox", data={"csrf_token": token, "base_url": "https://netbox.example", "api_key": "secret-token"})
    assert r.status_code == 400 and "NETBOX_ENCRYPTION_KEY_PATH" in r.text
    # Key olmadan sadece adres kaydedilebilir, duz metin hic yazilmaz.
    r2 = client.post("/settings/netbox", data={"csrf_token": token, "base_url": "https://netbox.example", "api_key": ""})
    assert r2.status_code == 200 and "secret-token" not in r2.text
    stored = session.execute(text("SELECT value FROM settings WHERE key = 'netbox'")).scalar()
    assert stored["base_url"] == "https://netbox.example" and stored["api_key_encrypted"] is None


def test_netbox_settings_encrypt_key_and_never_render_it_back(session, monkeypatch, tmp_path):
    import app.routes_settings as settings_module

    key_path = tmp_path / "netbox.key"
    key_path.write_bytes(Fernet.generate_key())
    monkeypatch.setattr(settings_module._settings, "netbox_encryption_key_path", str(key_path))
    client = _client(session)
    token = _csrf(client, "/settings")
    r = client.post("/settings/netbox", data={"csrf_token": token, "base_url": "https://netbox.example", "api_key": "super-secret-token"})
    assert r.status_code == 200 and "super-secret-token" not in r.text and "yapılandırıldı" in r.text
    stored = session.execute(text("SELECT value FROM settings WHERE key = 'netbox'")).scalar()
    assert stored["api_key_encrypted"] and "super-secret-token" not in stored["api_key_encrypted"]
    assert settings_module._decrypt_netbox_key(stored["api_key_encrypted"]) == "super-secret-token"


# --- ozet, kategori analizleri ve sistem sagligi ----------------------------------------------------


def test_category_analytics_pages_show_their_own_findings_and_escape_names(session):
    _seed_all(session)
    # Analiz tablolari "aksiyon alinabilir" bulgulari gosterir (CVSS >= 7 VE yama var).
    sca = session.execute(select(Finding).where(Finding.canonical_vulnerability_id == "GHSA-aaaa-bbbb-cccc")).scalar_one()
    sca.severity_cvss_score, sca.fix_status, sca.fix_version = 9.8, "PATCH_AVAILABLE", "4.17.21"
    for row in [*session.execute(select(ImageFinding)).scalars(), *session.execute(select(HostFinding)).scalars()]:
        row.severity_cvss_score, row.fix_status, row.fix_version = 9.8, "PATCH_AVAILABLE", "9.9.9"
    session.commit()
    client = _client(session)
    # "Sahipler" (owner filtresi) 2026-12-06'da kaldirildi: eski parametre yok sayilir.
    redirect = client.get("/analytics?owner=a&b", follow_redirects=False)
    assert redirect.status_code == 303 and redirect.headers["location"] == "/analytics/repos"
    repos = client.get("/analytics/repos").text
    images = client.get("/analytics/images").text
    servers = client.get("/analytics/servers").text
    assert "GHSA-aaaa-bbbb-cccc" in repos and "CVE-2099-1" not in repos and "CVE-2099-2" not in repos
    assert "CVE-2099-2" in images and "CVE-2099-1" not in images and "En riskli 10 imaj" in images
    assert "CVE-2099-1" in servers and "CVE-2099-2" not in servers and "Sunucu bazında durum" in servers
    assert "=cmd|&#39;/c calc&#39;!A1" in servers and EVIL not in servers
    for page, active in ((repos, "/analytics/repos"), (images, "/analytics/images"), (servers, "/analytics/servers")):
        assert f'href="{active}" class="active"' in page and 'class="trend-wrap"' in page


def test_empty_category_pages_render(session):
    client = _client(session)
    for path in ("/analytics/repos", "/analytics/images", "/analytics/servers", "/health"):
        assert client.get(path).status_code == 200, path


def test_sql_totals_match_the_python_sla_rule_and_trend_ends_at_open_count(session):
    from app.category_stats import DISPLAY_TZ, open_series, totals
    from core.sla import DEFAULT_SLA_DAYS, compute_due_date, is_overdue, local_date

    host = _host(session)
    cases = [(True, 9.8, 0), (True, 9.8, 5), (False, 9.8, 2), (False, 9.0, 4), (False, 8.9, 14), (False, 7.0, 15),
             (False, 6.9, 60), (False, 4.0, 61), (False, 3.9, 90), (False, None, 91), (False, None, 1)]
    _host_findings(session, host, [_vuln(f"CVE-2098-{i}", score=s, name=f"pkg{i}") for i, (_, s, _) in enumerate(cases)])
    rows = {f.package_name: f for f in session.execute(select(HostFinding)).scalars()}
    for i, (kev, score, age) in enumerate(cases):
        row = rows[f"pkg{i}"]
        row.kev, row.severity_cvss_score, row.first_seen_at = kev, score, NOW - dt.timedelta(days=age)
    session.commit()
    today = local_date(NOW, DISPLAY_TZ)
    data = totals(session, HostFinding, DEFAULT_SLA_DAYS, today=today)
    expected = sum(is_overdue(compute_due_date(kev=k, cvss_score=s, first_seen_at=NOW - dt.timedelta(days=a),
                                               sla_days=DEFAULT_SLA_DAYS, tz_name=DISPLAY_TZ), today) for k, s, a in cases)
    assert data["open"] == len(cases) and data["overdue"] == expected and 0 < expected < len(cases)
    assert data["severity"] == {"critical": 4, "high": 2, "medium": 2, "low": 1, "none": 2}
    assert data["kev"] == 2 and sum(data["overdue_by_severity"].values()) == expected
    rows["pkg0"].lifecycle_status = "ACCEPTED_RISK"  # elle kapatma: seriye girmez
    rows["pkg1"].lifecycle_status, rows["pkg1"].resolved_at = "RESOLVED", NOW - dt.timedelta(days=1)
    session.commit()
    series = open_series(session, HostFinding, HostFinding.resolved_at)
    assert series["values"][-1] == totals(session, HostFinding, DEFAULT_SLA_DAYS)["open"] == len(cases) - 2
    # iki gun once: o gune kadar gorulenler, elle kapatilan pkg0 haric (pkg1 o gun henuz acik)
    assert series["values"][-3] == sum(1 for i, (_, _, age) in enumerate(cases) if age >= 2 and i != 0)


def test_local_midnight_changes_panel_sla_status_in_detail_and_filtered_list(session, monkeypatch):
    from app import category_stats, list_filters, routes_findings
    from app.finding_queries import finding_query
    from core.access import AccessScope
    from core.settings_store import SLA_DAYS_KEY, set_setting
    from core.sla import DEFAULT_SLA_DAYS, local_date

    tz_name = "Europe/Istanbul"
    for module in (category_stats, list_filters, routes_findings):
        monkeypatch.setattr(module, "DISPLAY_TZ", tz_name)
    finding = Finding(repo_id=70421, lockfile_path="demo.lock", ecosystem="npm", package_name="demo",
                      version="1", canonical_vulnerability_id="CVE-2099-70421", verification_status="VERIFIED",
                      kev=True, first_seen_at=dt.datetime(2026, 1, 1, 22, tzinfo=dt.timezone.utc))
    session.add(finding)
    set_setting(session, SLA_DAYS_KEY, DEFAULT_SLA_DAYS)
    session.flush()
    scope = AccessScope(False, repo_ids=frozenset({finding.repo_id}))
    for hour, minute, remaining in ((20, 59, 0), (21, 0, -1)):
        now = dt.datetime(2026, 1, 3, hour, minute, tzinfo=dt.timezone.utc)

        def frozen_date(*, tz_name="UTC"):
            return local_date(now, tz_name)

        for module in (category_stats, list_filters, routes_findings):
            monkeypatch.setattr(module, "local_date", frozen_date)
        detail = routes_findings._sla_info(finding, DEFAULT_SLA_DAYS)
        assert detail == {"due_date": dt.date(2026, 1, 3), "days_remaining": remaining, "overdue": remaining < 0}
        totals = category_stats.totals(session, Finding, DEFAULT_SLA_DAYS, scope.clause(Finding))
        query, filters, *_ = finding_query(session, Finding, scope, {"view": "all", "sla": "overdue"})
        expected = [finding.id] if remaining < 0 else []
        assert [row.id for row in session.scalars(query)] == expected
        assert filters.counts["all"] == totals["overdue"] == len(expected)


def test_server_risk_bar_deduplicates_across_severity_bands(session, monkeypatch):
    from urllib.parse import parse_qs, urlsplit

    from app import routes_analytics
    from app.finding_queries import finding_query
    from core.access import FULL_ACCESS

    host = _host(session, name="test-risk-host")
    critical_id, high_id = "CVE-2099-70421", "GHSA-TEST-HOST"
    _host_findings(session, host, [_vuln(critical_id, score=9.8), _vuln(high_id, score=7.8)])
    high = session.scalar(select(HostFinding).where(HostFinding.canonical_vulnerability_id == high_id))
    high.aliases = [critical_id]
    session.flush()

    monkeypatch.setattr(routes_analytics, "render_page", lambda request, name, context, **kw: context)
    dashboard = routes_analytics.server_analytics(None, session, User(role="admin"))
    bar, = dashboard["top_hosts"]
    assert bar["count"] == 1
    params = {key: values[0] for key, values in parse_qs(urlsplit(bar["href"]).query).items()}
    assert params == {"view": "all", "sev": "ge7", "host": str(host.id)}
    query, filters, *_ = finding_query(session, HostFinding, FULL_ACCESS, params)
    assert filters.counts[filters.view] == bar["count"]
    assert [row.canonical_vulnerability_id for row in session.scalars(query)] == [critical_id]


def test_health_page_flags_stale_failed_and_disabled_components(session, monkeypatch):
    import app.routes_dashboard as routes_dashboard
    import app.routes_health as routes_health
    from core.models import SystemHeartbeat

    session.execute(text("DELETE FROM system_heartbeats"))
    session.add_all([
        SystemHeartbeat(component="orchestrator", last_success_at=NOW),
        SystemHeartbeat(component="hat_b", last_success_at=NOW - dt.timedelta(days=3), detail={}),
        SystemHeartbeat(component="canary_failed", last_success_at=NOW, detail={}),
    ])
    session.commit()
    _host(session, "db-01", last_collect_status="failed", last_collect_error="host_key_mismatch")
    for module in (routes_health, routes_dashboard):
        monkeypatch.setattr(module._settings, "host_scan_enabled", False)
        monkeypatch.setattr(module._settings, "image_scan_enabled", False)
    client = _client(session)
    page = client.get("/health").text
    assert 'id="canary-alert"' in page and "Repo tam eşleştirme gecikmiş." in page
    assert "1 sunucuda host anahtarı uyuşmuyor." in page and "Kapalı" in page and "db-01" in page
    assert "Sunucu tarama döngüsü gecikmiş" not in page
    home = client.get("/").text
    assert 'id="health-banner"' in home and 'id="canary-alert"' in home and "Sistem sağlığı (heartbeat)" not in home
    session.execute(text("DELETE FROM system_heartbeats"))
    session.commit()


# --- envanterde paket arama, desteklenmeyen runtime, sunucu duzenleme --------------------------------


def _inventory(components):
    return gzip.compress(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"type": "library", "name": n, "version": v,
         "properties": [{"name": "aquasecurity:trivy:SrcName", "value": s}]} for n, v, s in components]}).encode())


def test_package_search_lists_installed_hosts_and_images_without_any_finding(session):
    from core.models import HostScan

    host, empty = _host(session, "web-01"), _host(session, "never-collected")
    session.add_all([
        HostScan(host_id=host.id, status="success", sbom_gz=_inventory([("libssl-old", "1.0", "openssl-old")])),
        HostScan(host_id=host.id, status="success", sbom_gz=_inventory([("libssl3", "3.0.2", "openssl"), ("<b>x</b>openssl", "1", "x")]),
                 third_party_packages=[{"name": "openssl-vendor", "version": "9", "reason": "r"}]),
        Image(digest=DIGEST, status="ready", sbom_gz=_inventory([("openssl", "3.0.11", "openssl")])),
        ImageInstance(host_id=host.id, container_name="web", runtime="docker", image_ref="r/web:1", image_id=DIGEST,
                      platform_digest=DIGEST, origin="registry_verified", repo_digests=[], running=True),
    ])
    session.commit()
    client = _client(session)
    page = client.get("/blast-radius?q=OpenSSL").text
    section = page.split('id="inventory-search"')[1].split('id="repo-blast"')[0]
    assert "libssl3" in section and "3.0.2" in section and "openssl-vendor" in section and "3. parti" in section
    assert "3.0.11" in section and "never-collected" in section
    assert "libssl-old" not in section, "yalniz EN SON envanter"
    assert "<b>x</b>" not in section and "&lt;b&gt;x&lt;/b&gt;" in section
    for query in ("CVE-2099-1", "o"):
        assert 'id="inventory-search"' not in client.get(f"/blast-radius?q={query}").text
    assert empty.id


def test_scoped_inventory_accepts_malformed_optional_properties(session):
    from app.inventory_search import search_inventory
    from core.access import AccessScope

    visible, hidden = _host(session), _host(session, "other")
    blob = gzip.compress(json.dumps({"components": [
        {"type": "library", "name": "bash", "version": "1", "properties": 42}
    ]}).encode())
    session.add_all([
        HostScan(host_id=visible.id, status="success", sbom_gz=blob),
        HostScan(host_id=visible.id, status="collect_failed"),
        HostScan(host_id=hidden.id, status="success", sbom_gz=blob),
    ])
    session.commit()
    result = search_inventory(session, "bash", AccessScope(False, host_ids=frozenset({visible.id})))
    assert result["host_count"] == 1 and not result["hosts_without_inventory"]
    assert [(r["host"].id, r["package"], r["source"]) for r in result["hosts"]] == [(visible.id, "bash", "")]


def test_host_coverage_batches_latest_scans_without_loading_inventory(session):
    from sqlalchemy import event, inspect
    from app.infra_queries import host_coverage
    from core.access import AccessScope

    a, b, c, hidden = [_host(session, name) for name in ("a", "b", "c", "other")]
    session.add_all([
        HostScan(host_id=a.id, status="success"),
        HostScan(host_id=a.id, status="partial", sbom_gz=b"inventory", third_party_count=2),
        HostScan(host_id=a.id, status="collect_failed"),
        HostScan(host_id=b.id, status="collect_failed"),
        HostScan(host_id=hidden.id, status="partial"),
    ])
    session.commit()
    scope = AccessScope(False, host_ids=frozenset({a.id, b.id, c.id}))
    session.expunge_all()
    queries = []

    def record(conn, cursor, statement, *args):
        if "host_scans" in statement:
            queries.append(statement)

    event.listen(session.bind, "before_cursor_execute", record)
    try:
        data = host_coverage(session, scope=scope)
    finally:
        event.remove(session.bind, "before_cursor_execute", record)
    assert len(queries) == 1
    assert [h.hostname for h in data["hosts"]] == ["a", "b", "c"]
    assert [h.id for h in data["partial"]] == [a.id]
    assert set(data["latest"]) == {a.id}
    assert "sbom_gz" in inspect(data["latest"][a.id]).unloaded


def test_container_counts_match_detail_for_scoped_and_missing_images(session):
    from sqlalchemy import inspect
    from app.infra_queries import container_assessments, container_counts, running_counts
    from core.access import AccessScope, FULL_ACCESS

    a, b = _host(session), _host(session, "other")
    pending, missing = "sha256:" + "b" * 64, "sha256:" + "c" * 64
    session.add_all([Image(digest=DIGEST, status="ready", sbom_gz=b"inventory", last_matched_at=NOW),
                     Image(digest=pending, status="ready", sbom_gz=b"inventory")])
    for host, name, digest in [(a, "ok", DIGEST), (a, "pending", pending), (a, "local", None),
                               (b, "missing", missing), (b, "shared", DIGEST), (b, "stopped", pending)]:
        session.add(ImageInstance(host_id=host.id, container_name=name, runtime="docker", image_id=DIGEST,
                                  image_ref="app:1", platform_digest=digest, origin="local_build", running=name != "stopped"))
    session.commit()
    session.expunge_all()
    viewer = AccessScope(False, host_ids=frozenset({a.id}), image_digests=frozenset({DIGEST}))
    assert container_counts(session, FULL_ACCESS) == (5, 3)
    assert container_counts(session, viewer) == (4, 2)
    assert container_counts(session, AccessScope(False)) == (0, 0)
    rows = container_assessments(session, False, scope=viewer)
    assert {r["inst"].container_name: r["reason"] for r in rows} == {
        "local": "LOCAL_BUILD", "ok": None, "pending": "PENDING_SCAN", "shared": None,
    }
    assert all("sbom_gz" in inspect(r["image"]).unloaded for r in rows if r["image"])
    assert running_counts(session, [DIGEST], viewer) == {DIGEST: {"containers": 1, "hosts": 1}}
    missing_rows = container_assessments(session, False, only_unassessed=True)
    assert {r["inst"].container_name: r["reason"] for r in missing_rows} == {
        "local": "LOCAL_BUILD", "pending": "PENDING_SCAN", "missing": "HOST_IMAGE_SCAN_DISABLED",
    }


def test_finding_totals_combine_fix_statuses_without_losing_scope(session):
    from app.category_stats import totals
    from app.list_filters import apply_filters, parse_filters
    from app.infra_queries import open_counts_by_digest

    other = "sha256:" + "b" * 64
    for i, (digest, score, fix) in enumerate([
        (DIGEST, 9.5, "PATCH_AVAILABLE"), (DIGEST, 9.2, "NO_FIX_YET"), (DIGEST, None, "FIX_UNKNOWN"),
        (DIGEST, 2.0, "PATCH_AVAILABLE"), (other, 9.8, "PATCH_AVAILABLE"),
    ]):
        session.add(ImageFinding(image_digest=digest, pkg_key="lib", pkg_class="os-pkgs", pkg_type="debian",
                                 package_name="lib", version="1", canonical_vulnerability_id=f"CVE-2099-{i}",
                                 severity_cvss_score=score, fix_status=fix))
    session.flush()
    scope = ImageFinding.image_digest == DIGEST
    counts = totals(session, ImageFinding, {}, scope)
    assert counts["severity"]["critical"] == 2 and counts["severity"]["none"] == 1
    assert counts["patchable"] == 2 and counts["open"] == 4 and counts["actionable"] == 1
    filters = parse_filters()
    query = apply_filters(session, select(ImageFinding).where(scope), ImageFinding, filters)
    assert filters.counts == {"actionable": 1, "risk": 3, "all": 4}
    assert session.scalars(query).one().canonical_vulnerability_id == "CVE-2099-0"
    assert set(open_counts_by_digest(session, [DIGEST])) == {DIGEST}
    assert open_counts_by_digest(session, []) == {}


def test_unreadable_inventory_is_reported_not_hidden(session):
    from app.inventory_search import search_inventory
    from core.models import HostScan

    host = _host(session)
    session.add(HostScan(host_id=host.id, status="success", sbom_gz=b"not-gzip"))
    session.commit()
    result = search_inventory(session, "bash")
    assert result["hosts"] == [] and [h.id for h in result["hosts_without_inventory"]] == [host.id]


def test_unsupported_runtime_appears_in_coverage_and_on_the_server_page(session):
    from core.models import HostScan

    host = _host(session, "k8s-01")
    session.add(HostScan(host_id=host.id, status="success", details={"unsupported_runtime": "kubernetes_or_cri"}))
    session.commit()
    client = _client(session)
    for path in ("/coverage", f"/infra/servers/{host.id}"):
        assert "UNSUPPORTED_RUNTIME" in client.get(path).text, path
    assert "Kubernetes / CRI-O kurulu" in client.get("/coverage").text


HOST_KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPXllB7qZAJwN454si83G9jn5SDnYWhQiw12vW2FxP2Q"
HOST_KEY_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF7Bcs2304NfgfUDoONixvhTPGX1sOslahHGM2ZB42af"


def test_server_edit_keeps_history_and_requires_confirmation_for_a_new_host_key(session):
    from core.host_validation import parse_host_key
    from core.models import CollectionJob

    fingerprint_a, fingerprint_b = parse_host_key(HOST_KEY_A)[2], parse_host_key(HOST_KEY_B)[2]
    host = _host(session, "edit-01")
    host.host_key, host.host_key_fingerprint, host.last_collect_error = HOST_KEY_A, fingerprint_a, "timeout"
    session.add(CollectionJob(host_id=host.id, status="pending", reason="scheduled", hostname=host.hostname, ip=host.ip,
                              ssh_port=22, ssh_user="secscanner", credential_ref="prod-web", host_key=HOST_KEY_A,
                              environment="prod"))
    _host_findings(session, host, [_vuln("CVE-2099-1")])
    viewer = _client(session, "viewer")
    assert viewer.get(f"/infra/servers/{host.id}/edit").status_code == 403
    client = _client(session, "admin")
    assert 'value="edit-01"' in client.get(f"/infra/servers/{host.id}/edit").text
    base = {"hostname": "edit-02", "ip": "10.0.0.8", "ssh_port": "22", "ssh_user": "secscanner", "credential_ref": "prod-web",
            "environment": "prod", "owner": "ekip", "host_key": HOST_KEY_B, "csrf_token": _csrf(client)}
    denied = client.post(f"/infra/servers/{host.id}/edit", data=base, follow_redirects=False)
    assert denied.status_code == 400 and "parmak izini girmek ZORUNLU" in denied.text
    wrong = client.post(f"/infra/servers/{host.id}/edit", data={**base, "expected_fingerprint": fingerprint_a},
                        follow_redirects=False)
    assert wrong.status_code == 400
    ok = client.post(f"/infra/servers/{host.id}/edit", data={**base, "expected_fingerprint": fingerprint_b},
                     follow_redirects=False)
    assert ok.status_code == 303, ok.text
    session.expire_all()
    updated = session.get(Host, host.id)
    assert (updated.hostname, updated.ip, updated.host_key_fingerprint, updated.last_collect_error) == (
        "edit-02", "10.0.0.8", fingerprint_b, None)
    assert session.execute(select(CollectionJob.status).where(CollectionJob.host_id == host.id)).scalar_one() == "cancelled"
    assert session.execute(select(func.count()).select_from(HostFinding).where(HostFinding.host_id == host.id)).scalar_one() == 1
    audit = session.execute(select(AuditLog).where(AuditLog.action == "host_updated")).scalars().all()[-1]
    assert audit.detail["changes"]["ip"] == ["10.0.0.7", "10.0.0.8"] and "host_key" not in audit.detail["changes"]
    _host(session, "taken-name")
    clash = client.post(f"/infra/servers/{host.id}/edit",
                        data={**base, "hostname": "taken-name", "expected_fingerprint": fingerprint_b}, follow_redirects=False)
    assert clash.status_code == 400 and "zaten kayıtlı" in clash.text
