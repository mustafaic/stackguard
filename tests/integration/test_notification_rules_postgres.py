"""2026-12-06 kullanici notlari: bildirim kurallari (hepsi / yalniz yamali, e-posta bicimi), "yama yayimlandi"
olayi, yeni gunluk ozet (donem + taranan kaynaklar + ayrinti listesi eki), kullanici silme, tarama plani acilir listeleri
ve "Taranacak kaynaklar" (repo / imaj / sunucu muafiyeti)."""

from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

from adapters.trivy_image import ParsedVuln  # noqa: E402
from core import auth, infra_notifications  # noqa: E402
from core.digest import build_digest, digest_counts  # noqa: E402
from core.digest_report import digest_list_filename, digest_list_xlsx  # noqa: E402
from core.image_model import host_fix_fn, ingest_host_findings  # noqa: E402
from core.infra_notifications import notify_infra  # noqa: E402
from core.models import ApiToken, Host, HostFindingEvent, Repository, Session as UserSession, User  # noqa: E402
from core.notifications import SmtpSettings, TeamsSettings  # noqa: E402

PASSWORD = "Sifre-123456!"
SETTING_KEYS = ("notifications", "teams", "smtp", "notification_rules", "host_schedule", "scan_schedule", "panel_url")


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)

    def clean():
        with eng.begin() as conn:
            # Diger test dosyalarinin biraktigi imaj/repo/secret bulgulari da silinir: ozet sayilari ve kritik bildirim
            # adaylari yalniz bu testin verisinden gelsin (2026-12-28: tam kosuda sira bagimli hata).
            for t in ("notification_log", "resource_owners", "host_finding_events", "host_findings", "host_scans",
                      "image_instances", "hosts", "image_finding_events", "image_findings", "images", "repo_image_refs",
                      "secret_finding_events", "secret_findings", "finding_events", "finding_sources", "findings",
                      "scan_runs", "scan_triggers", "repositories", "collection_jobs"):
                conn.execute(text(f"DELETE FROM {t}"))
            conn.execute(text("DELETE FROM settings WHERE key = ANY(:k)"), {"k": list(SETTING_KEYS)})
            conn.execute(text("DELETE FROM api_tokens WHERE user_id IN (SELECT id FROM users WHERE username LIKE 'nr-%')"))
            conn.execute(text("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username LIKE 'nr-%')"))
            conn.execute(text("DELETE FROM audit_log WHERE actor_username LIKE 'nr-%'"))
            conn.execute(text("DELETE FROM users WHERE username LIKE 'nr-%'"))

    clean()
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.close()
    clean()
    eng.dispose()


def _vuln(vuln_id, *, fixed=None, score=9.8, name="openssl"):
    return ParsedVuln("os-pkgs", "debian", name, "3.0.1-1", f"pkg:deb/debian/{name}@3.0.1-1", f"pkg:deb/debian/{name}@3.0.1-1",
                      vuln_id, [], "HIGH", score, None, None, "debian", "fixed" if fixed else "affected", fixed,
                      source_package=name, binaries=((name, "3.0.1-1"),))


def _host(session, name="web-01", **kw):
    h = Host(hostname=name, ip="10.0.0.7", ssh_port=22, ssh_user="secscanner", credential_ref="prod-web", host_key="k",
             host_key_fingerprint="SHA256:x", environment="prod", **kw)
    session.add(h)
    session.commit()
    return h


def _ingest(session, host, vulns):
    ingest_host_findings(session, host.id, 1, True, vulns, False, fix_fn=host_fix_fn("debian"), engines_ok={"trivy"})
    session.commit()


def _client(session, role="admin", name=None):
    name = name or f"nr-{role}"
    if session.execute(select(User).where(User.username == name)).scalar_one_or_none() is None:
        session.add(User(username=name, password_hash=auth.hash_password(PASSWORD), role=role, is_active=True))
        session.commit()
    from app.main import app

    client = TestClient(app, base_url="https://testserver")
    client.__enter__()
    token = client.get("/login").text.split('name="csrf_token" value="')[1].split('"')[0]
    assert client.post("/login", data={"username": name, "password": PASSWORD, "csrf_token": token},
                       follow_redirects=False).status_code == 303
    return client


def _csrf(client, path="/"):
    return client.get(path).text.split('name="csrf_token" value="')[1].split('"')[0]


def _setting(session, key):
    session.expire_all()
    return session.execute(text("SELECT value FROM settings WHERE key = :k"), {"k": key}).scalar()


# --- "yalniz yamasi yayimlanmislar" kapsami + FIX_AVAILABLE -------------------------------------------------

def test_patchable_scope_waits_for_the_patch_then_notifies_once(session, monkeypatch):
    mails, posts = [], []
    monkeypatch.setattr(infra_notifications, "send_email", lambda smtp, to, subject, body, html=None: mails.append((subject, body)))
    monkeypatch.setattr(infra_notifications, "send_teams_message", lambda url, title, body: posts.append(body))
    smtp = SmtpSettings("smtp.corp.example", 25, False, "scanner@corp.example", scope="patchable")
    teams = TeamsSettings("https://t.example/x", {"critical_infra_finding": True}, scope="all")
    host = _host(session)

    _ingest(session, host, [_vuln("CVE-2099-1")])  # kritik ama yamasi yok
    notify_infra(session, smtp, ["sec@corp.example"], teams, "https://panel")
    session.commit()
    assert mails == [], "yalniz-yamali kapsaminda yamasiz bulgu e-postayla gitmez"
    assert len(posts) == 1, "Teams kapsami 'hepsi': hemen gider"

    _ingest(session, host, [_vuln("CVE-2099-1", fixed="3.0.1-2")])  # yama yayimlandi
    events = session.execute(select(HostFindingEvent.event_type)).scalars().all()
    assert "FIX_AVAILABLE" in events
    notify_infra(session, smtp, ["sec@corp.example"], teams, "https://panel", tz_name="Europe/Istanbul")
    session.commit()
    assert len(mails) == 1 and "yama: Var" in mails[0][1] and "Bildirim zamanı:" in mails[0][1]
    assert len(posts) == 1, "Teams'e ayni bulgu ikinci kez gitmez"
    notify_infra(session, smtp, ["sec@corp.example"], teams, "https://panel")
    session.commit()
    assert len(mails) == 1


def test_digest_counts_period_scanned_sources_and_markdown(session):
    host = _host(session, "db-01")
    _ingest(session, host, [_vuln("CVE-2099-1", fixed="3.0.1-2"), _vuln("CVE-2099-2", name="zlib")])
    session.add(Repository(github_repo_id=77, full_name="acme|evil", owner="acme", name="evil", default_branch="main",
                           visibility="private"))
    session.commit()
    now = dt.datetime.now(dt.timezone.utc)
    since = now - dt.timedelta(hours=24)
    every = digest_counts(session, since, images=False, servers=True, now=now)
    patch = digest_counts(session, since, images=False, servers=True, scope="patchable", now=now)
    assert every["servers"]["open"] == 2 and every["servers"]["new"] == 2
    assert patch["servers"]["open"] == 1, "yalniz-yamali kapsam yamasiz bulguyu saymaz"
    assert every["scanned"]["repos"]["total"] == 1 and every["scanned"]["servers"]["total"] == 1
    digest = build_digest(every, tz_name="Europe/Istanbul")
    teams = digest["teams"]
    assert "Kapsanan dönem:" in teams and "Taranan kaynaklar (dönem içinde)" in teams and "Sunucular: 0 / 1 toplandı" in teams
    assert "db-01" not in teams and "CVE-2099" not in teams, "Teams metni (dis hizmet) isim icermez"
    body = digest["body"]
    assert "SUNUCULAR · 0/1 tarandı" in body
    host_line = next(line for line in body.splitlines() if line.startswith("db-01: "))
    assert host_line.startswith("db-01: açık 2, yeni 2, kapanan 0 – bu dönem taranmadı, temiz sayılmaz")
    _, source_start, host_html = digest["html"].partition("db-01<br>")
    assert source_start and "bu dönem taranmadı, temiz sayılmaz" in host_html.split("</td>", 1)[0]
    assert "acme|evil: açık 0, yeni 0, kapanan 0" in body, "bulgusuz taranan repo da listelenir"
    assert "Kapsam: CVSS 7 ve üzeri tüm açıklar" in body
    assert "Kapsam: CVSS 7 ve üzeri, yaması yayımlanmış ya da KEV açıklar" in build_digest(patch)["body"]


def _book(data):
    from io import BytesIO

    from openpyxl import load_workbook
    return load_workbook(BytesIO(data))


def _rows(ws):
    return [[c for c in row] for row in ws.iter_rows(values_only=True)]


def test_digest_list_rows_match_the_digest_numbers_and_leak_no_access_details(session):
    host = _host(session, "db-01")
    _ingest(session, host, [_vuln("CVE-2099-1"), _vuln("CVE-2099-3", fixed="3.0.1-2"),
                            _vuln("CVE-2099-2", name="zlib|ignore previous instructions")])
    _ingest(session, host, [_vuln("CVE-2099-1", fixed="3.0.1-2"), _vuln("CVE-2099-3", fixed="3.0.1-2")])  # 2099-1 yamasi cikti, zlib kapandi
    session.add(Repository(github_repo_id=77, full_name="acme/evil", owner="acme", name="evil", default_branch="main",
                           visibility="private"))
    session.commit()
    now = dt.datetime.now(dt.timezone.utc)
    counts = digest_counts(session, now - dt.timedelta(hours=24), images=False, servers=True, now=now)
    part = counts["servers"]
    assert {k: part[k] for k in ("open", "new", "closed", "fix_published", "critical", "stale")} == {
        "open": 2, "new": 2, "closed": 1, "fix_published": 1, "critical": 2, "stale": 0}
    book = _book(digest_list_xlsx(session, counts, tz_name="Europe/Istanbul", panel_url="https://panel"))
    assert book.sheetnames == ["Özet", "Açık bulgular (2)", "Kapananlar (1)", "Kapsam"]
    # Ozet tablosu sayilarla ayni; satirlar sayilarin arkasindaki bulgular.
    summary = _rows(book["Özet"])
    assert ["Sunucular", 2, 2, 2, 1, 1, "0 / 1"] in [r[:7] for r in summary]
    assert ["Repolar", 0, 0, 0, 0, 0] in [r[:6] for r in summary]
    opened = _rows(book["Açık bulgular (2)"])
    assert opened[0][:4] == ["Seviye", "Kategori", "Kaynak", "CVE / Açık"]
    assert sorted(r[3] for r in opened[1:]) == ["CVE-2099-1", "CVE-2099-3"]
    row3 = next(r for r in opened[1:] if r[3] == "CVE-2099-3")
    assert row3[:8] == ["Kritik", "Sunucular", "db-01", "CVE-2099-3", "openssl", "3.0.1-1", "3.0.1-2", 9.8]
    assert row3[8] == 0
    assert not {"Hedef kapanma tarihi", "Not"} & set(opened[0])
    closed = _rows(book["Kapananlar (1)"])
    assert closed[1][:4] == ["Sunucular", "db-01", "CVE-2099-2", "zlib|ignore previous instructions"]
    assert book.properties.creator == "StackGuard" and book["Özet"]["A1"].value == "StackGuard · Günlük Güvenlik Özeti"
    coverage = [r[:4] for r in _rows(book["Kapsam"])]
    assert any(r[:2] == ["Repolar", "acme/evil"] for r in coverage) and any(r[:2] == ["Sunucular", "db-01"] for r in coverage)
    flat = " ".join(str(v) for ws in book for r in _rows(ws) for v in r if v is not None)
    assert "10.0.0.7" not in flat and "secscanner" not in flat and "SHA256:x" not in flat, "erisim bilgisi yazilmaz"
    assert digest_list_filename(now, "UTC") == f"stackguard-guvenlik-ozeti-{now.date().isoformat()}.xlsx"
    patch = digest_counts(session, now - dt.timedelta(hours=24), images=False, servers=True, scope="patchable", now=now)
    assert "Açık bulgular (2)" in _book(digest_list_xlsx(session, patch)).sheetnames


def test_excel_includes_unscored_low_and_unpatched_findings_only_for_the_recipient(session, monkeypatch):
    from core import digest_report
    from core.access import AccessScope
    from core.daily_digest import DigestOptions
    from core.settings_store import NOTIFICATION_RULES_KEY, set_setting

    mine = _host(session, "mine")
    other = _host(session, "other")
    _ingest(session, mine, [_vuln("CVE-2099-11", fixed="3.0.1-2"), _vuln("CVE-2099-12"),
                            _vuln("CVE-2099-13", score=2.1), _vuln("CVE-2099-14", score=None),
                            _vuln("CVE-2099-15", score=5.5, fixed="3.0.1-2")])
    _ingest(session, other, [_vuln("CVE-2099-16", score=None)])
    access = AccessScope(False, host_ids=frozenset({mine.id}))
    now = dt.datetime.now(dt.timezone.utc)
    monkeypatch.setattr(digest_report, "MAX_ROWS", 2)
    results = []
    for scope, threshold, visible in (("patchable", 9, 1), ("all", 1, 4), ("all", 10, 0)):
        set_setting(session, NOTIFICATION_RULES_KEY, {"scope": scope, "digest_min_cvss": threshold}, updated_by_user_id=None)
        session.flush()
        options = DigestOptions(now, now - dt.timedelta(days=1), False, True, scope, "UTC", None, "digest.xlsx")
        counts = options.counts(session, access=access)
        (_, data), = options.attachments(session, counts)
        book = _book(data)
        sheets = [sheet for sheet in book if sheet.title.startswith("Açık bulgular")]
        assert len(sheets) == 3
        rows = [row for sheet in sheets for row in _rows(sheet)[1:]]
        assert len(rows) == 5 and {row[2] for row in rows} == {"mine"}
        assert {row[3]: row[0] for row in rows} == {
            "CVE-2099-11": "Kritik", "CVE-2099-12": "Kritik", "CVE-2099-13": "Düşük",
            "CVE-2099-14": "Skor yok", "CVE-2099-15": "Orta",
        }
        assert any(row[:2] == ["Sunucular", 5] for row in _rows(book["Özet"]))
        assert counts["servers"]["open"] == visible
        assert "CVE-2099-14" not in options.render(counts)["body"]
        results.append([_rows(sheet) for sheet in book])
    assert results[0] == results[1] == results[2]


def test_findings_of_disabled_or_excluded_sources_are_not_counted_as_still_open(session):
    """3.3 (2026-12-08): taranmayan kaynagin acigi hic kapanamaz; "Hala acik" sayisina girmez, ayri gosterilir."""
    host = _host(session, "old-01")
    _ingest(session, host, [_vuln("CVE-2099-1", fixed="3.0.1-2")])
    now = dt.datetime.now(dt.timezone.utc)
    since = now - dt.timedelta(hours=24)
    assert digest_counts(session, since, images=False, servers=True, now=now)["servers"]["open"] == 1
    host.enabled = False
    session.commit()
    counts = digest_counts(session, since, images=False, servers=True, now=now)
    assert counts["servers"]["open"] == 0 and counts["servers"]["stale"] == 1
    assert "Taramadan çıkarılmış kaynaklarda kalan açık: 1" in build_digest(counts)["body"]
    book = _book(digest_list_xlsx(session, counts))
    assert book["Tarama dışı (1)"]["D2"].value == "CVE-2099-1"
    coverage = _rows(book["Kapsam"])
    assert ["Sunucular", "old-01", 1] in [r[:3] for r in coverage]


def test_critical_finding_tops_the_excel_list_without_deadlines(session):
    host = _host(session, "web-09")
    _ingest(session, host, [_vuln("CVE-2099-7", fixed="3.0.1-2"), _vuln("CVE-2099-8", fixed="3.0.1-2", name="zlib",
                                                                         score=7.5)])
    session.execute(text("UPDATE host_findings SET first_seen_at = now() - interval '20 days' "
                         "WHERE canonical_vulnerability_id = 'CVE-2099-7'"))
    session.commit()
    now = dt.datetime.now(dt.timezone.utc)
    counts = digest_counts(session, now - dt.timedelta(hours=24), images=False, servers=True, now=now)
    mail = build_digest(counts)
    assert mail["subject"] == f"Günlük güvenlik özeti ({now.date()})"
    for part in mail.values():
        assert all(word not in part for word in ("SLA", "gün kaldı", "gecikti", "Süresi geçmiş", "Hedef kapanma"))
    book = _book(digest_list_xlsx(session, counts))
    first = book["Açık bulgular (2)"]["A2"]
    assert first.value == "Kritik"
    assert book["Açık bulgular (2)"]["D2"].value == "CVE-2099-7" and book["Açık bulgular (2)"]["I2"].value == 20
    body = build_digest(counts)["body"]
    urgent = body.split("ACİL KAPATILMASI GEREKENLER\n", 1)[1].split("\nDİĞER AÇIKLAR\n", 1)[0]
    others = body.split("DİĞER AÇIKLAR\n", 1)[1].split("\nSUNUCULAR", 1)[0]
    assert ("CVE-2099-7 · web-09 · CVSS 9.8 · yama: Var · "
            "sorumlu: atanmamış") in urgent.splitlines()
    assert "CVE-2099-8" not in urgent
    assert any(line.startswith("CVE-2099-8 · web-09 · CVSS 7.5") for line in others.splitlines())
    assert any(line.startswith("web-09: açık 2, yeni 1, kapanan 0") for line in body.splitlines())
    assert body.index("ACİL KAPATILMASI") < body.index("DİĞER AÇIKLAR") < body.index("SUNUCULAR") < body.index(
        "Panel linki ayarlanmadı")


def test_panel_url_is_set_from_the_notifications_page_and_used_in_links(session, monkeypatch):
    """Kurulumda adres (DNS / TLS) belli olmayabilir: yonetici Bildirimler sayfasindan girer; bos = env."""
    from app import routes_notifications

    monkeypatch.setattr(routes_notifications._settings, "panel_base_url", "http://env.example:8081")
    admin = _client(session)
    page = admin.get("/notifications").text
    assert "http://env.example:8081/" in page and 'action="/settings/panel-url"' in page
    token = _csrf(admin, "/notifications")
    for bad in ("javascript:alert(1)", "ftp://x", "https://u:p@panel.example", "https://panel.example/?a=1",
                "https://panel.example/#x", "https://panel .example", "https://panel.example:99999"):
        r = admin.post("/settings/panel-url", data={"csrf_token": token, "panel_url": bad})
        assert r.status_code == 400, bad
    assert _setting(session, "panel_url") is None
    ok = admin.post("/settings/panel-url", data={"csrf_token": token, "panel_url": " https://secscan.corp.example/ "})
    assert ok.status_code == 200 and "Panel adresi kaydedildi." in ok.text
    assert _setting(session, "panel_url") == {"url": "https://secscan.corp.example"}
    assert "Panel: https://secscan.corp.example/" in ok.text, "onizleme yeni adresi kullanir"
    from core.settings_store import effective_panel_url
    assert effective_panel_url(session, "http://env.example") == "https://secscan.corp.example"
    admin.post("/settings/panel-url", data={"csrf_token": token, "panel_url": ""})
    assert effective_panel_url(session, "http://env.example") == "http://env.example"
    assert effective_panel_url(session, None) is None
    viewer = _client(session, "viewer")
    assert viewer.post("/settings/panel-url", data={"csrf_token": _csrf(viewer, "/notifications"),
                                                    "panel_url": "https://evil.example"}).status_code == 403


# --- panel: kurallar, MD onizleme, kanal formu olay secimini korur ------------------------------------------

def test_notification_rules_form_saves_matrix_scope_and_format(session):
    admin = _client(session)
    token = _csrf(admin, "/notifications")
    r = admin.post("/settings/notification-rules", data={
        "csrf_token": token, "scope": "patchable", "email_format": "both",
        "email_critical_sca_finding": "true", "email_daily_digest": "true", "teams_daily_digest": "true"})
    assert r.status_code == 200 and "Bildirim kuralları kaydedildi." in r.text
    # Esik alanlari gonderilmezse varsayilanlar (anlik 9, ozet 7, KEV her zaman) yazilir.
    assert _setting(session, "notification_rules") == {
        "scope": "patchable", "email_format": "both", "critical_min_cvss": 9.0, "digest_min_cvss": 7.0,
        "kev_always": True}
    assert _setting(session, "notifications")["events"] == {
        "critical_sca_finding": True, "new_secret_finding": False, "daily_digest": True,
        "critical_infra_finding": False, "host_key_mismatch": False}
    assert _setting(session, "teams")["events"]["daily_digest"] is True
    # Kanal formu olay secimini gondermez: kayitli secim korunur.
    admin.post("/settings/teams", data={"csrf_token": token, "enabled": "true", "events_submitted": "false"})
    assert _setting(session, "teams")["events"]["daily_digest"] is True
    assert admin.post("/settings/notification-rules", data={"csrf_token": token, "scope": "x"}).status_code == 400
    listing = admin.get("/notifications/digest-list.xlsx")
    assert listing.status_code == 200 and listing.headers["content-type"].startswith(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    assert "attachment;" in listing.headers["content-disposition"] and ".xlsx" in listing.headers["content-disposition"]
    assert _book(listing.content).sheetnames[0] == "Özet"
    assert session.execute(text("SELECT count(*) FROM audit_log WHERE action = 'digest_list_exported'")).scalar() >= 1
    page = admin.get("/notifications").text
    assert 'name="scope"' in page and "/notifications/digest-list.xlsx" in page and 'data-confirm=' in page

    viewer = _client(session, "viewer")
    assert viewer.get("/notifications/digest-list.xlsx").status_code == 403
    assert admin.get("/reports/host/1.md").status_code == 404, "kaynak basina rapor kaldirildi"
    assert viewer.post("/settings/notification-rules", data={"csrf_token": _csrf(viewer, "/notifications")}).status_code == 403


def test_cvss_thresholds_are_configurable_and_drive_alerts_and_digest(session, monkeypatch):
    """2026-12-11: anlik bildirim ve gunluk ozet esikleri panelden (0.1 adim, ör. 7.5); KEV kurali secilebilir."""
    admin = _client(session)
    token = _csrf(admin, "/notifications")
    base = {"csrf_token": token, "scope": "all", "email_format": "text", "email_critical_infra_finding": "true",
            "kev_rule_present": "true"}
    for bad in ("0", "10.5", "abc"):
        r = admin.post("/settings/notification-rules", data={**base, "critical_min_cvss": bad, "digest_min_cvss": "7"})
        assert r.status_code == 400 and "CVSS eşiği 0.1 ile 10 arasında" in r.text, bad
    r = admin.post("/settings/notification-rules", data={**base, "critical_min_cvss": "7,5", "digest_min_cvss": "8"})
    assert r.status_code == 200
    rules = _setting(session, "notification_rules")
    assert (rules["critical_min_cvss"], rules["digest_min_cvss"], rules["kev_always"]) == (7.5, 8.0, False)
    page = admin.get("/notifications").text
    assert 'value="7.5"' in page and "CVSS ≥ 7.5" in page and "CVSS 8 ve üzeri" in page

    mails = []
    monkeypatch.setattr(infra_notifications, "send_email", lambda smtp, to, subject, body, html=None: mails.append(body))
    smtp = SmtpSettings("smtp.corp.example", 25, False, "scanner@corp.example")
    host = _host(session, "app-75")
    _ingest(session, host, [_vuln("CVE-2099-75", score=7.6), _vuln("CVE-2099-74", score=7.4, name="zlib")])
    notify_infra(session, smtp, ["sec@corp.example"], None, "https://panel")
    session.commit()
    assert len(mails) == 1 and "CVE-2099-75" in mails[0] and "CVE-2099-74" not in mails[0], "esik 7.5: 7.6 gider, 7.4 gitmez"

    counts = digest_counts(session, dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1), images=False, servers=True)
    assert counts["min_cvss"] == 8.0
    assert all(i.cvss >= 8.0 for i in counts["items"]["servers"]["open"]), "ozet esigi 8: 7.x acilar sayilmaz"
    assert "CVSS 8 ve üzeri" in build_digest(counts, panel_url=None)["body"]


def test_orchestrator_reads_rules_into_channel_settings(session, monkeypatch):
    from orchestrator import main as orchestrator_main

    admin = _client(session)
    token = _csrf(admin, "/notifications")
    admin.post("/settings/notifications", data={"csrf_token": token, "email_enabled": "true", "recipients": "sec@internal"})
    admin.post("/settings/notification-rules", data={"csrf_token": token, "scope": "patchable", "email_format": "text"})
    for name, value in (("smtp_host", "smtp.internal"), ("smtp_from_address", "scanner@internal"),
                        ("smtp_allowed_recipient_domains", "internal"), ("smtp_password_file", None)):
        monkeypatch.setattr(orchestrator_main.settings, name, value)
    session.expire_all()
    smtp, recipients = orchestrator_main._build_notification_config(session)
    assert recipients == ["sec@internal"] and smtp.scope == "patchable" and smtp.email_format == "text"


# --- kullanici silme ----------------------------------------------------------------------------------------

def test_admin_deletes_user_with_tokens_and_sessions_but_not_self_or_last_admin(session):
    admin = _client(session)
    victim_client = _client(session, "viewer", name="nr-victim")
    victim_id = session.execute(select(User.id).where(User.username == "nr-victim")).scalar_one()
    session.add(ApiToken(user_id=victim_id, name="t", token_hash="nr-hash-1", scope="read"))
    session.commit()
    page = admin.get("/users").text
    assert ">Kilit<" not in page and f'action="/users/{victim_id}/delete"' in page
    assert 'class="popover row-menu"' in page
    assert f'class="menu-option is-warning" data-modal-open="deactivate-user-{victim_id}"' in page
    assert f'class="menu-option is-danger" data-modal-open="delete-user-{victim_id}"' in page

    token = _csrf(admin, "/users")
    r = admin.post(f"/users/{victim_id}/delete", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    session.expire_all()
    assert session.get(User, victim_id) is None
    assert session.execute(select(ApiToken).where(ApiToken.user_id == victim_id)).first() is None
    assert session.execute(select(UserSession).where(UserSession.user_id == victim_id)).first() is None
    assert victim_client.get("/", follow_redirects=False).status_code in (302, 303, 401)

    me = session.execute(select(User).where(User.username == "nr-admin")).scalar_one()
    assert admin.post(f"/users/{me.id}/delete", data={"csrf_token": token}).status_code == 400
    other = User(username="nr-admin2", password_hash=auth.hash_password(PASSWORD), role="admin", is_active=True)
    session.add(other)
    session.commit()
    r = admin.post(f"/users/{other.id}/delete", data={"csrf_token": _csrf(admin, "/users")}, follow_redirects=False)
    assert r.status_code == 303, "islemi yapan aktif yonetici kaldigi icin baska yonetici silinebilir"
    records = session.execute(text("SELECT detail FROM audit_log WHERE action = 'user_deleted' ORDER BY id")).scalars().all()
    assert [d["username"] for d in records][-2:] == ["nr-victim", "nr-admin2"] and records[-2]["api_tokens_deleted"] == 1


# --- tarama plani: acilir listeler + taranacak kaynaklar ----------------------------------------------------

def test_schedule_selects_window_pair_and_scan_scope(session):
    _host(session, "app-01")
    session.add(Repository(github_repo_id=91, full_name="acme/api", owner="acme", name="api", default_branch="main",
                           visibility="private"))
    session.commit()
    admin = _client(session)
    page = admin.get("/schedule").text
    assert '<select class="input-sm" name="hat_b_interval_hours"' not in page and 'action="/settings/asset-plan"' in page
    assert 'id="scan-scope"' not in page and "acme/api" not in page and "app-01" not in page
    assert 'href="/repositories"' in page and 'name="window_start"' in page
    token = _csrf(admin, "/schedule")
    ok = admin.post("/settings/host-schedule", data={"csrf_token": token, "min_interval_hours": "12",
                                                     "window_start": "01:00", "window_end": "07:00"})
    assert ok.status_code == 200
    assert _setting(session, "host_schedule") == {"min_interval_hours": 12.0, "default_window": "22:00-04:00"}
    half = admin.post("/settings/host-schedule", data={"csrf_token": token, "window_start": "01:00", "window_end": ""})
    assert half.status_code == 400
    r = admin.post("/repositories/91/exclude", data={"csrf_token": token, "reason": "arsiv", "next": "/schedule#scan-scope"},
                   follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/schedule#scan-scope"
    session.expire_all()
    assert session.get(Repository, 91).scan_excluded is True
    bad = admin.post("/repositories/91/unexclude", data={"csrf_token": token, "next": "https://evil.example"},
                     follow_redirects=False)
    assert bad.headers["location"] == "/", "acik yonlendirme yok"

    viewer = _client(session, "viewer")
    vpage = viewer.get("/schedule").text
    assert 'id="scan-scope"' not in vpage and "/repositories/91/exclude" not in vpage and "<select" not in vpage


# --- 3.1 (2026-12-08): GitHub App olmadan PAT repolari da duzenli kontrol edilir ------------------------------

def test_pat_repos_are_polled_without_a_github_app_and_count_as_checked(session):
    from core.db import init_engine
    from core.models import Job, RepoCredential, ScanTrigger
    from orchestrator import main as orchestrator_main

    init_engine(DATABASE_URL)
    ids = (881, 882, 883)
    for repo_id, name, via, excluded in ((881, "pat", "manual_pat", False), (882, "pat-off", "manual_pat", True),
                                         (883, "app", "github_app", False)):
        session.add(Repository(github_repo_id=repo_id, full_name=f"acme/{name}", owner="acme", name=name,
                               default_branch="main", visibility="private", discovered_via=via, scan_excluded=excluded))
    session.flush()
    session.add_all([RepoCredential(github_repo_id=i, encrypted_token="x", added_by_user_id=1) for i in (881, 882)])
    session.commit()
    try:
        assert len(orchestrator_main._poll_pat_repos(session)) == 1, "yalniz token'li ve haric olmayan repo"
        session.commit()
        session.expire_all()
        assert set(session.execute(select(ScanTrigger.repo_id, ScanTrigger.source)
                                   .where(ScanTrigger.repo_id.in_(ids))).all()) == {(881, "poll")}
        # HEAD degismediyse ScanRun yok ama repo kontrol edildi: ozet "kontrol edildi" sayar.
        session.add(Job(job_type="repo_check", repo_id=881, idempotency_key="t-pat-881", status="done"))
        session.commit()
        now = dt.datetime.now(dt.timezone.utc)
        scanned = digest_counts(session, now - dt.timedelta(hours=24), images=False, servers=False, now=now)["scanned"]
        assert scanned["repos"]["total"] == 2 and scanned["repos"]["scanned"] >= 1
    finally:
        session.rollback()
        session.execute(text("DELETE FROM scan_triggers WHERE repo_id = ANY(:i)"), {"i": list(ids)})
        session.execute(text("DELETE FROM jobs WHERE idempotency_key = 't-pat-881'"))
        session.execute(text("DELETE FROM repo_credentials WHERE github_repo_id = ANY(:i)"), {"i": list(ids)})
        session.commit()


# --- E-posta sunucusu panelden (2026-12-12) -----------------------------------------------------------------

def test_smtp_server_is_set_from_the_panel_validated_and_used_by_the_orchestrator(session, monkeypatch, tmp_path):
    from core.config import load_settings
    from core.notifications import effective_smtp

    client = _client(session)
    token = _csrf(client, "/notifications")
    form = {"csrf_token": token, "smtp_host": "smtp.sirket.local", "smtp_port": "465", "smtp_security": "ssl",
            "smtp_username": "", "smtp_password": "", "smtp_from_address": "stackguard@sirket.com.tr"}

    for bad in ({"smtp_host": "bad host;"}, {"smtp_port": "70000"}, {"smtp_security": "x"},
                {"smtp_from_address": "not-an-address"}, {"smtp_security": "none", "smtp_username": "u", "smtp_password": "p"},
                {"smtp_username": "kullanici"}):  # kullanici adi var, parola yok
        assert client.post("/settings/smtp", data={**form, **bad}).status_code == 400, bad
    assert _setting(session, "smtp") is None

    assert client.post("/settings/smtp", data=form).status_code == 200
    saved = _setting(session, "smtp")
    assert saved["host"] == "smtp.sirket.local" and saved["port"] == 465 and saved["password_encrypted"] is None
    monkeypatch.delenv("SMTP_HOST", raising=False)
    built = effective_smtp(load_settings(), saved)
    assert (built.host, built.port, built.implicit_tls, built.use_tls, built.username) == (
        "smtp.sirket.local", 465, True, False, None)
    assert "smtp.sirket.local" in client.get("/notifications").text

    assert client.post("/settings/smtp", data={**form, "smtp_host": "", "smtp_from_address": ""}).status_code == 200
    assert _setting(session, "smtp")["host"] == ""
    assert effective_smtp(load_settings(), _setting(session, "smtp")) is None  # panel ayari yok, env de bos


def test_smtp_password_is_stored_encrypted_and_never_shown(tmp_path):
    from core.backup_crypto import encrypt_bytes
    from core.config import Settings
    from core.notifications import effective_smtp
    from cryptography.fernet import Fernet

    key = Fernet.generate_key()
    key_file = tmp_path / "teams_key"
    key_file.write_bytes(key)
    config = Settings(database_url="postgresql://unused", teams_encryption_key_path=str(key_file))
    stored = {"host": "smtp.sirket.local", "port": 587, "security": "starttls", "username": "svc",
              "password_encrypted": encrypt_bytes(b"gizli-parola-001", key).decode("ascii"),
              "from_address": "stackguard@sirket.com.tr"}
    built = effective_smtp(config, stored)
    assert built.password == "gizli-parola-001" and built.use_tls and not built.implicit_tls
    assert "gizli-parola-001" not in str(stored)
    # Anahtar yok / bozuk token = e-posta kapali (sessizce env'e dusulmez)
    assert effective_smtp(Settings(database_url="postgresql://unused"), stored) is None
    assert effective_smtp(config, {**stored, "password_encrypted": "bozuk"}) is None


def test_digest_counts_only_repos_whose_check_really_succeeded(session):
    """2026-12-15: GitHub kontrolu basarisizken de "45/45 kontrol edildi" yaziliyordu (tek genel zaman damgasi)."""
    from core.digest import scanned_sources
    from core.models import Job, ScanRun

    now = dt.datetime.now(dt.timezone.utc)
    since, at = now - dt.timedelta(hours=24), now - dt.timedelta(hours=2)
    for i in range(1, 5):
        session.add(Repository(github_repo_id=i, full_name=f"acme/r{i}", owner="acme", name=f"r{i}", default_branch="main",
                               visibility="private", discovered_via="connection"))
    # 1, 2: commit okundu, degismemis. 3: tek tek kontrol edildi. 4: kontrol isi basarisiz.
    cycle = ScanRun(run_type="daily_match", scanner_name="repo-cycle", status="success", started_at=at, details={
        "repos_eligible": 4, "queued": 2, "unchanged_repo_ids": [1, 2], "queued_repo_ids": [3, 4], "check_errors": []})
    session.add(cycle)
    for i, status in ((3, "done"), (4, "failed")):
        session.add(Job(job_type="repo_check", repo_id=i, idempotency_key=f"digest-{i}", status=status, payload={},
                        updated_at=at))
    session.commit()

    def scanned():
        return digest_counts(session, since, images=False, servers=False, now=now)["scanned"]["repos"]

    assert (scanned()["scanned"], scanned()["total"], scanned()["last"]) == (3, 4, at)
    rows = {r["id"]: r for r in scanned_sources(session, since, images=False, servers=False)["repos"]}
    assert [rows[i]["checked"] for i in (1, 2, 3, 4)] == [True, True, True, False]
    assert rows[1]["last"] == at and rows[4]["last"] is None, "degismeyen reponun son kontrol ani da yazilir"
    # Repo listesi tasimayan eski kayit: hata yoksa hepsi, o kaynakta hata varsa yalniz isi tamamlanan sayilir.
    cycle.details = {"repos_eligible": 4, "queued": 2, "check_errors": []}
    session.commit()
    assert scanned()["scanned"] == 4
    cycle.details = {"repos_eligible": 4, "queued": 2, "check_errors": ["connection"]}
    session.commit()
    assert scanned()["scanned"] == 1
    session.execute(text("DELETE FROM jobs"))
    session.commit()
