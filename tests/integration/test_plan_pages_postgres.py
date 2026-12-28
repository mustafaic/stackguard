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
        "repo_scan_policy", "notification_rules")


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
        if path == "/schedule":
            assert "data-sections" not in html
            # Gelismis ayarlar yalniz yoneticide (2026-12-25).
            assert ('id="plan-advanced"' in html) == (role == "admin")
            assert ('id="viewer-trigger"' in html) == (role == "admin")
            continue
        if role == "viewer" and path in ("/health", "/coverage"):
            # Goruntuleyici sistem sagligi yerine sade kapsam ozetini gorur (2026-12-25): bolum menusu yok.
            assert "data-sections" not in html and 'href="/coverage"' in html
            continue
        navigation = html.split("data-sections", 1)[1].split("</nav>", 1)[0]
        targets = re.findall(r'href="#([^"]+)"', navigation)
        assert targets and len(set(targets)) == len(targets)
        for target in targets:
            assert html.count(f' id="{target}"') == 1, (path, target)
        assert set(re.findall(r'data-with="([^"]+)"', html)) <= set(targets)
        if path == "/notifications":
            assert targets[0] == ("channels" if role == "admin" else "my-notifications")
            assert ("email-settings" in targets) == (role == "admin")


def test_viewer_sees_current_plan_but_no_forms(session):
    viewer = _client(session, "viewer")
    schedule = viewer.get("/schedule")
    assert schedule.status_code == 200
    assert 'id="plan-now"' in schedule.text and "Her gün" in schedule.text
    assert "03:00" in schedule.text and "/settings/asset-plan" not in schedule.text and "<select" not in schedule.text
    assert 'href="/schedule" class="active"' in schedule.text
    assert "/settings/scan-schedule" not in schedule.text and "Planı yalnız yöneticiler değiştirebilir." in schedule.text
    notifications = viewer.get("/notifications")
    assert notifications.status_code == 200
    # Kanallar ve bildirim kurallari yalniz yoneticide (2026-12-25); goruntuleyici kendi tercihlerini gorur.
    assert 'id="event-matrix"' not in notifications.text and 'id="my-notifications"' in notifications.text
    assert "/settings/notifications" not in notifications.text and "/settings/teams" not in notifications.text
    token = _csrf(viewer, "/schedule")
    for path in ("/settings/asset-plan", "/settings/scan-schedule", "/settings/host-schedule", "/settings/digest-schedule", "/settings/teams",
                 "/settings/repo-scan-policy"):
        assert viewer.post(path, data={"csrf_token": token}).status_code == 403, path


def test_patch_scope_screen_explains_kev_exception_in_english(session):
    from core.settings_store import NOTIFICATION_RULES_KEY, set_setting

    set_setting(session, NOTIFICATION_RULES_KEY, {"scope": "patchable"})
    session.commit()
    admin = _client(session, "admin")
    admin.cookies.set("lang", "en")
    response = admin.get("/notifications")
    assert response.status_code == 200
    assert 'aria-describedby="scope-help"' in response.text
    assert 'id="scope-help">In patch-only scope, known exploited vulnerabilities (KEV) qualify even without a patch.' in response.text
    assert "published patches or KEV only" in response.text


def test_admin_scan_schedule_cards_merge_and_validate(session):
    admin = _client(session)
    page = admin.get("/schedule").text
    assert "/settings/asset-plan" in page and 'id="plan-edit"' in page
    token = _csrf(admin, "/schedule")
    assert 'name="hat_b_interval_hours"' not in page and 'name="repo_poll_interval_minutes"' not in page
    assert 'name="repo_hour"' in page and 'value="3" selected>03:00' in page
    assert admin.post("/settings/scan-schedule", data={"csrf_token": token, "hat_b_interval_hours": "6"}).status_code == 400
    ok = admin.post("/settings/scan-schedule", data={"csrf_token": token, "mirror_sync_interval_hours": "12"})
    assert ok.status_code == 200 and "Tarama periyotları kaydedildi." in ok.text
    admin.post("/settings/scan-schedule", data={"csrf_token": token, "image_cycle_interval_hours": "24"})
    stored = _setting(session, "scan_schedule")
    assert stored["image_cycle_interval_hours"] == 24 and stored["mirror_sync_interval_hours"] == 12
    bad = admin.post("/settings/scan-schedule", data={"csrf_token": token, "mirror_sync_interval_hours": "0"})
    assert bad.status_code == 400 and "1-336 saat" in bad.text
    from orchestrator import main as orchestrator_main

    assert orchestrator_main._mirror_sync_interval_hours(session) == 12
    reset = admin.post("/settings/scan-schedule", data={"csrf_token": token, "mirror_sync_interval_hours": ""})
    assert reset.status_code == 200
    stored = _setting(session, "scan_schedule")
    assert stored["mirror_sync_interval_hours"] is None and stored["image_cycle_interval_hours"] == 24
    assert orchestrator_main._mirror_sync_interval_hours(session) == orchestrator_main.settings.mirror_sync_interval_hours
    assert orchestrator_main._image_cycle_interval_hours(session) == 24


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
    from core.repo_scan_policy import effective_repo_scan_policy

    admin = _client(session)
    token = _csrf(admin, "/schedule")
    for hour, utc in ((3, 0), (1, 22)):
        r = admin.post("/settings/repo-scan-policy", data={"csrf_token": token, "hour": str(hour)})
        assert r.status_code == 200 and "Repo tarama politikası kaydedildi." in r.text
        assert f'value="{hour}" selected>{hour:02d}:00' in r.text
        assert _setting(session, "repo_scan_policy") == {"mode": "scheduled", "interval_hours": 24, "hour_utc": utc}
        assert effective_repo_scan_policy(session)["hour_utc"] == utc
    for bad in ({"mode": "on_commit"}, {"hour": "3", "interval_hours": "6"}, {"hour": "24"}, {"hour": ""}):
        assert admin.post("/settings/repo-scan-policy", data={"csrf_token": token, **bad}).status_code == 400, bad
    assert _setting(session, "repo_scan_policy")["hour_utc"] == 22
    audit = session.execute(text("SELECT count(*) FROM audit_log WHERE action = 'settings_repo_scan_policy_updated'")).scalar()
    assert audit == 2


def _calendar_data(admin):
    return dict(csrf_token=_csrf(admin, "/schedule"), repo_interval="6", repo_hour="3", repo_weekday="0",
                image_interval="168", image_hour="1", image_weekday="0", host_interval="48", host_hour="5",
                host_weekday="0", repo_state="active", image_state="active", host_state="active",
                mirror_sync_interval_hours="12", advisory_db_sync_interval_hours="6", min_interval_hours="24",
                window_start="23:00", window_end="06:00", max_per_hour="5", enabled="true")


def test_one_calendar_form_is_atomic_and_round_trips_across_midnight(session):
    from core.repo_scan_policy import effective_repo_scan_policy
    from core.scan_plan import anchor, host_plan, image_plan
    from core.schedule import effective_scan_schedule
    from app.routes_schedule import _settings

    admin = _client(session)
    data = _calendar_data(admin)
    for field, value in (("image_weekday", "7"), ("repo_hour", "25"), ("window_end", ""),
                         ("repo_interval", "18"), ("min_interval_hours", "nan"), ("host_state", "x")):
        assert admin.post("/settings/asset-plan", data={**data, field: value}).status_code == 400
        assert not session.scalar(text("SELECT count(*) FROM settings WHERE key = ANY(:k)"), {"k": list(KEYS)})
    saved = admin.post("/settings/asset-plan", data=data)
    assert saved.status_code == 200
    assert len(saved.context["rows"]) == 3 and saved.context["rows"][1]["weekday"] == 0
    assert saved.context["rows"][1]["hour"] == 1
    assert anchor(image_plan(session, _settings)).weekday() == 6
    assert image_plan(session, _settings)["hour_utc"] == 22
    assert effective_repo_scan_policy(session)["interval_hours"] == 6
    assert _setting(session, "host_schedule")["default_window"] == "20:00-03:00"
    assert _setting(session, "viewer_manual_trigger") == {"enabled": True, "max_per_hour": 5}
    date = host_plan(session)["anchor_date"]
    data.update(repo_state="paused", image_state="paused", host_state="paused")
    saved = admin.post("/settings/asset-plan", data=data)
    session.expire_all()
    assert all(r["next"] is None for r in saved.context["rows"])
    assert host_plan(session)["anchor_date"] == date
    schedule = effective_scan_schedule(session, _settings)
    assert not schedule["image_cycle_interval_hours"].enabled and not schedule["repo_cycle_interval_hours"].enabled


def test_pages_are_not_cached_and_post_results_return_to_their_page(session):
    """Geri/ileri (2026-12-28): HTML sayfalari tarayici onbellegine yazilmaz (cikistan sonra geri tusu oturum acik
    sayfa gostermez); POST sonucu sayfasi isaretlenir, history.js onu formun gonderildigi GET adresine cevirir."""
    admin = _client(session, "admin")
    page = admin.get("/notifications")
    assert page.headers["cache-control"] == "no-store"
    assert "data-post-result" not in page.text and "/static/history.js" in page.text
    assert admin.get("/static/history.js").headers["cache-control"] == "no-cache"
    # Kanal ac/kapat kutulari anahtar (switch) gorunumunde.
    assert page.text.count('class="switch" role="switch"') == 2
    token = _csrf(admin, "/notifications")
    saved = admin.post("/settings/notifications", data={"csrf_token": token, "email_enabled": "true", "recipients": ""})
    assert saved.status_code == 200 and saved.headers["cache-control"] == "no-store"
    assert 'data-post-result data-page-path="/notifications"' in saved.text
    from app.main import app

    with TestClient(app, base_url="https://testserver") as anonymous:
        assert anonymous.get("/login").headers["cache-control"] == "no-store"


def test_finding_filters_apply_on_change_and_search_button_is_last(session):
    admin = _client(session, "admin")
    html = admin.get("/findings").text
    bar = html.split('class="filter-bar filter-bar-findings"', 1)[1].split("</form>", 1)[0]
    assert "Filtreleri uygula" not in bar and "filter-submit" not in bar
    assert bar.index('class="btn btn-search"') < bar.index('class="advanced-filters"')
    assert '<circle cx="11" cy="11" r="7"/>' in bar  # buyutec ikonu
    users = admin.get("/users").text
    header = users.split('id="user-list"', 1)[1].split("</thead>", 1)[0]
    for gone in (">GitHub<", ">Son giriş<", ">Bildirim<"):
        assert gone not in header
