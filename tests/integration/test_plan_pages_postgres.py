"""Tarama plani + Bildirimler sayfalari (2026-12-06): herkes mevcut plani gorur, yalniz admin degistirir;
saatler Turkiye saatiyle girilir ve UTC saklanir; orchestrator panel degerlerini bir sonraki turda okur."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

from core import auth  # noqa: E402
from core.models import User  # noqa: E402

PASSWORD = "Sifre-123456!"
KEYS = ("scan_schedule", "host_schedule", "digest_schedule", "notifications", "teams", "viewer_manual_trigger",
        "repo_scan_policy")


@pytest.fixture()
def session():
    eng = create_engine(DATABASE_URL, future=True)

    def clean():
        with eng.begin() as conn:
            conn.execute(text("DELETE FROM settings WHERE key = ANY(:k)"), {"k": list(KEYS)})
            conn.execute(text("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username LIKE 'plan-%')"))
            conn.execute(text("DELETE FROM audit_log WHERE actor_username LIKE 'plan-%'"))
            conn.execute(text("DELETE FROM users WHERE username LIKE 'plan-%'"))

    clean()
    s = sessionmaker(bind=eng, expire_on_commit=False, future=True)()
    yield s
    s.close()
    clean()
    eng.dispose()


def _client(session, role="admin"):
    name = f"plan-{role}"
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


def _csrf(client, path):
    return client.get(path).text.split('name="csrf_token" value="')[1].split('"')[0]


def _setting(session, key):
    session.expire_all()
    return session.execute(text("SELECT value FROM settings WHERE key = :k"), {"k": key}).scalar()


@pytest.mark.parametrize("role", ["admin", "viewer"])
def test_section_links_resolve_for_each_role(session, role):
    client = _client(session, role)
    for path in ("/schedule", "/notifications", "/health", "/coverage"):
        response = client.get(path)
        assert response.status_code == 200
        html = response.text
        navigation = html.split("data-sections", 1)[1].split("</nav>", 1)[0]
        targets = re.findall(r'href="#([^"]+)"', navigation)
        assert targets and len(set(targets)) == len(targets)
        for target in targets:
            assert html.count(f' id="{target}"') == 1, (path, target)
        assert set(re.findall(r'data-with="([^"]+)"', html)) <= set(targets)
        if path == "/notifications":
            assert targets[0] == ("channels" if role == "admin" else "my-notifications")
            assert ("email-settings" in targets) == (role == "admin")
        if path == "/schedule":
            assert ("viewer-trigger" in targets) == (role == "admin")


def test_viewer_sees_current_plan_but_no_forms(session):
    viewer = _client(session, "viewer")
    schedule = viewer.get("/schedule")
    assert schedule.status_code == 200
    # Varsayilan repo tarama politikasi (2026-12-11): her commit'te degil, gunde bir degisiklik kontrolu.
    assert 'id="plan-now"' in schedule.text and "Değişiklik kontrolü" in schedule.text and "günde bir" in schedule.text
    assert 'id="repo-policy"' in schedule.text and "/settings/repo-scan-policy" not in schedule.text
    assert 'href="/schedule" class="active"' in schedule.text
    assert "/settings/scan-schedule" not in schedule.text and "Planı yalnız yöneticiler değiştirebilir." in schedule.text
    notifications = viewer.get("/notifications")
    assert notifications.status_code == 200
    assert 'id="event-matrix"' in notifications.text and "Kritik repo bulgusu" in notifications.text
    assert "/settings/notifications" not in notifications.text and "/settings/teams" not in notifications.text
    token = _csrf(viewer, "/schedule")
    for path in ("/settings/scan-schedule", "/settings/host-schedule", "/settings/digest-schedule", "/settings/teams",
                 "/settings/repo-scan-policy"):
        assert viewer.post(path, data={"csrf_token": token}).status_code == 403, path


def test_admin_scan_schedule_cards_merge_and_validate(session):
    admin = _client(session)
    page = admin.get("/schedule").text
    assert "/settings/scan-schedule" in page and 'id="plan-edit"' in page
    token = _csrf(admin, "/schedule")
    # Yeni commit kontrol araligi yalniz "her commit'te tara" politikasinda plan tablosunda secilir.
    assert '<select class="input-sm" name="repo_poll_interval_minutes"' not in page
    assert admin.post("/settings/repo-scan-policy", data={"csrf_token": token, "mode": "on_commit"}).status_code == 200
    assert '<select class="input-sm" name="repo_poll_interval_minutes"' in admin.get("/schedule").text
    ok = admin.post("/settings/scan-schedule", data={"csrf_token": token, "repo_poll_interval_minutes": "5",
                                                     "hat_b_interval_hours": "12"})
    assert ok.status_code == 200 and "Tarama periyotları kaydedildi." in ok.text and "5 dakikada bir" in ok.text
    # Baska kart yalniz kendi alanlarini gonderir: repo alanlari korunur.
    admin.post("/settings/scan-schedule", data={"csrf_token": token, "image_cycle_interval_hours": "24",
                                                "mirror_sync_interval_hours": "", "advisory_db_sync_interval_hours": ""})
    stored = _setting(session, "scan_schedule")
    assert stored["repo_poll_interval_minutes"] == 5 and stored["hat_b_interval_hours"] == 12
    assert stored["image_cycle_interval_hours"] == 24 and stored["mirror_sync_interval_hours"] is None
    bad = admin.post("/settings/scan-schedule", data={"csrf_token": token, "repo_poll_interval_minutes": "0"})
    assert bad.status_code == 400 and "1-60 dakika" in bad.text
    assert _setting(session, "scan_schedule")["repo_poll_interval_minutes"] == 5

    # Orchestrator ayni degerleri bir sonraki turda okur (yeniden baslatma gerekmez).
    from orchestrator import main as orchestrator_main

    assert orchestrator_main._hat_b_interval_hours(session) == 12
    assert orchestrator_main._image_cycle_interval_hours(session) == 24
    assert orchestrator_main._mirror_sync_interval_hours(session) == orchestrator_main.settings.mirror_sync_interval_hours
    assert orchestrator_main._poll_interval_seconds() == 300

    # "Varsayılan" boş değer gönderir. Gönderilmeyen diğer sıklıklar korunmalı.
    reset = admin.post("/settings/scan-schedule", data={"csrf_token": token, "hat_b_interval_hours": ""})
    assert reset.status_code == 200
    stored = _setting(session, "scan_schedule")
    assert stored["hat_b_interval_hours"] is None
    assert stored["repo_poll_interval_minutes"] == 5 and stored["image_cycle_interval_hours"] == 24
    assert orchestrator_main._hat_b_interval_hours(session) == orchestrator_main.settings.hat_b_interval_hours


def test_notification_events_and_digest_hour_in_turkey_time(session, monkeypatch):
    admin = _client(session)
    token = _csrf(admin, "/notifications")
    r = admin.post("/settings/notifications", data={
        "csrf_token": token, "email_enabled": "true", "recipients": "sec@internal", "events_submitted": "true",
        "event_critical_sca": "true", "event_daily_digest": "true"})
    assert r.status_code == 200 and "E-posta bildirim ayarları kaydedildi." in r.text
    stored = _setting(session, "notifications")
    assert stored["events"] == {"critical_sca_finding": True, "new_secret_finding": False, "daily_digest": True,
                                "critical_infra_finding": False, "host_key_mismatch": False}
    # Olay secimi gondermeyen eski istemci kayitli secimi bozmaz.
    admin.post("/settings/notifications", data={"csrf_token": token, "email_enabled": "true", "recipients": "sec@internal"})
    assert _setting(session, "notifications")["events"]["new_secret_finding"] is False

    r = admin.post("/settings/digest-schedule", data={"csrf_token": token, "send_hour": "10", "interval_hours": ""})
    assert r.status_code == 200 and "Her gün saat 10:00'da (Türkiye saati)" in r.text
    assert _setting(session, "digest_schedule") == {"interval_hours": None, "send_hour_utc": 7}
    assert admin.post("/settings/digest-schedule", data={"csrf_token": token, "send_hour": "24"}).status_code == 400

    # Orchestrator e-posta ayarini olay secimiyle kurar.
    from orchestrator import main as orchestrator_main

    for name, value in (("smtp_host", "smtp.internal"), ("smtp_from_address", "scanner@internal"),
                        ("smtp_allowed_recipient_domains", "internal"), ("smtp_password_file", None)):
        monkeypatch.setattr(orchestrator_main.settings, name, value)
    smtp, recipients = orchestrator_main._build_notification_config(session)
    assert recipients == ["sec@internal"] and smtp.wants("daily_digest") and not smtp.wants("new_secret_finding")


def test_channel_marked_on_but_unable_to_send_is_explained(session):
    admin = _client(session)
    token = _csrf(admin, "/notifications")
    admin.post("/settings/teams", data={"csrf_token": token, "enabled": "true", "event_daily_digest": "true"})
    page = admin.get("/notifications").text
    assert "Açık ama gönderemiyor" in page and "Webhook URL&#39;si kayıtlı değil." in page


def test_repo_scan_policy_saved_in_utc_and_read_by_orchestrator(session):
    """Repo tarama politikasi (2026-12-11): saat Turkiye saatiyle secilir, UTC saklanir; saat yalniz gunde bir ya da
    daha seyrek kontrolde gecerlidir; orchestrator ayni cozumlemeyi kullanir."""
    import datetime as dt

    from core.repo_scan_policy import effective_repo_scan_policy, scheduled_check_due

    admin = _client(session)
    token = _csrf(admin, "/schedule")
    r = admin.post("/settings/repo-scan-policy", data={"csrf_token": token, "mode": "scheduled",
                                                        "interval_hours": "48", "hour": "3"})
    assert r.status_code == 200 and "Repo tarama politikası kaydedildi." in r.text and "2 günde bir" in r.text
    assert _setting(session, "repo_scan_policy") == {"mode": "scheduled", "interval_hours": 48.0, "hour_utc": 0}
    policy = effective_repo_scan_policy(session)
    last = dt.datetime(2026, 12, 1, 0, 5, tzinfo=dt.timezone.utc)
    assert not scheduled_check_due(policy, last, dt.datetime(2026, 12, 2, 0, 30, tzinfo=dt.timezone.utc))
    assert scheduled_check_due(policy, last, dt.datetime(2026, 12, 3, 0, 1, tzinfo=dt.timezone.utc))
    assert not scheduled_check_due(policy, last, dt.datetime(2026, 12, 3, 5, 0, tzinfo=dt.timezone.utc)), "yalniz o saatte"
    # 6 saatte bir + saat secimi: saat yok sayilir (aksi halde gunde bire inerdi).
    admin.post("/settings/repo-scan-policy", data={"csrf_token": token, "mode": "scheduled", "interval_hours": "6",
                                                   "hour": "3"})
    assert _setting(session, "repo_scan_policy") == {"mode": "scheduled", "interval_hours": 6.0, "hour_utc": None}
    for bad in ({"mode": "sometimes"}, {"mode": "scheduled", "interval_hours": "0"},
                {"mode": "scheduled", "interval_hours": "24", "hour": "24"}):
        assert admin.post("/settings/repo-scan-policy", data={"csrf_token": token, **bad}).status_code == 400, bad
    assert _setting(session, "repo_scan_policy")["interval_hours"] == 6.0
    audit = session.execute(text("SELECT count(*) FROM audit_log WHERE action = 'settings_repo_scan_policy_updated'")).scalar()
    assert audit == 2
