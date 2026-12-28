"""Aşama 3 panel entegrasyon testleri -- gerçek Postgres gerektirir
(master_prompt.md 5: auth, RBAC, audit log, CSRF, API token). DATABASE_URL
ayarlı değilse (lokal, docker dışı) atlanır -- bkz. test-runner servisi
(deploy/docker-compose.yml, postgres-test DB'sine bağlı).

KRİTİK: `from app.main import app` SADECE DATABASE_URL ayarlıysa yapılır --
app/main.py import zamanında `load_settings()` + `init_engine()` çağırır,
env yoksa pydantic ValidationError fırlatır ve pytest TOPLAMA (collection)
aşamasında -- skipif'in devreye girmesinden ÖNCE -- çöker."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    os.environ.setdefault("SESSION_COOKIE_SECURE", "false")

    from fastapi.testclient import TestClient

    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from core import auth
    from tests.integration.ownership import grant_everything
    from core.models import (
        AuditLog,
        Finding,
        FindingSource,
        Repository,
        RepoCredential,
        RepoOnboardingRequest,
        ScanRun,
        ScanTrigger,
        SecretFinding,
        User,
    )


ADMIN_PASSWORD = "Str0ng!Passw0rd#2026"
VIEWER_PASSWORD = "An0therStr0ng!Pw#2026"


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for table in (
            "secret_finding_events", "secret_findings", "finding_events", "finding_sources", "findings",
            "api_tokens", "audit_log", "sessions", "users",
            "repo_credentials", "repo_onboarding_requests", "repositories", "scan_triggers", "scan_runs",
            "notification_log", "settings",
        ):
            conn.execute(text(f"DELETE FROM {table}"))
    yield


@pytest.fixture()
def client():
    return TestClient(app)


def _make_admin(engine, username="admin"):
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        user = User(username=username, password_hash=auth.hash_password(ADMIN_PASSWORD), role="admin")
        session.add(user)
        session.commit()
        session.refresh(user)
        return user.id


def _make_viewer(engine, username="viewer"):
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        user = User(username=username, password_hash=auth.hash_password(VIEWER_PASSWORD), role="viewer")
        session.add(user)
        session.commit()
        session.refresh(user)
        return user.id


def _login(client, username, password):
    client.get("/login")
    # ensure_csrf_token() SADECE cookie HENUZ yoksa Set-Cookie yazar --
    # tekrarlanan login cagrilarinda (ör. kilitleme testi) ikinci+ GET
    # /login cevabinda cookie YOKTUR (zaten vardi), bu yuzden deger
    # KALICI cookie jar'indan (client.cookies) okunmali, response'tan degil.
    token = client.cookies.get(CSRF_COOKIE_NAME)
    return client.post(
        "/login", data={"username": username, "password": password, "csrf_token": token},
        follow_redirects=False,
    )


def _csrf_token(client):
    resp = client.get("/")
    return resp.cookies.get(CSRF_COOKIE_NAME) or client.cookies.get(CSRF_COOKIE_NAME)


def test_login_flow_success_failure_lockout_and_audit(client, engine):
    _make_admin(engine)

    resp = _login(client, "admin", "wrong-password")
    assert resp.status_code == 401

    resp_ok = _login(client, "admin", ADMIN_PASSWORD)
    assert resp_ok.status_code == 303
    assert "session_id" in resp_ok.cookies

    with engine.begin() as conn:
        actions = [r[0] for r in conn.execute(text("SELECT action FROM audit_log ORDER BY id")).fetchall()]
    assert "login_failed" in actions
    assert "login_success" in actions


def test_login_lockout_after_max_failed_attempts(client, engine):
    _make_admin(engine)
    for _ in range(auth.MAX_FAILED_LOGIN_ATTEMPTS):
        _login(client, "admin", "wrong-password")
    resp = _login(client, "admin", ADMIN_PASSWORD)
    assert resp.status_code == 401
    assert "kilitli" in resp.text


def test_login_rejects_without_csrf_token(client, engine):
    _make_admin(engine)
    client.get("/login")
    resp = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert resp.status_code == 403


def test_viewer_login_succeeds(client, engine):
    _make_viewer(engine)
    resp = _login(client, "viewer", VIEWER_PASSWORD)
    assert resp.status_code == 303


def test_unauthenticated_dashboard_redirects_to_login(client):
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")


def test_viewer_cannot_change_finding_status_admin_can(client, engine):
    viewer_id = _make_viewer(engine)
    admin_id = _make_admin(engine)

    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(
            github_repo_id=1, full_name="acme/widgets", owner="acme", name="widgets",
            default_branch="main", visibility="private",
        ))
        finding = Finding(
            repo_id=1, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-xxxx", verification_status="VERIFIED",
            lifecycle_status="OPEN",
        )
        session.add(finding)
        session.commit()
        finding_id = finding.id

    _login(client, "viewer", VIEWER_PASSWORD)
    token = _csrf_token(client)
    resp = client.post(
        f"/findings/{finding_id}/status",
        data={"new_status": "FALSE_POSITIVE", "reason": "test", "csrf_token": token},
    )
    # Kaynak atanmamis goruntuleyici icin bulgu kapsam disi: varligi da gizlenir (2026-12-25).
    assert resp.status_code == 404

    client.post("/logout", data={"csrf_token": token})
    _login(client, "admin", ADMIN_PASSWORD)
    token = _csrf_token(client)
    resp = client.post(
        f"/findings/{finding_id}/status",
        data={"new_status": "FALSE_POSITIVE", "reason": "gercek degil", "csrf_token": token},
        follow_redirects=False,
    )
    assert resp.status_code == 303

    with engine.begin() as conn:
        status = conn.execute(text("SELECT lifecycle_status FROM findings WHERE id=:i"), {"i": finding_id}).scalar_one()
        event_count = conn.execute(text("SELECT count(*) FROM finding_events WHERE finding_id=:i"), {"i": finding_id}).scalar_one()
        audit_count = conn.execute(
            text("SELECT count(*) FROM audit_log WHERE action='finding_status_changed'")
        ).scalar_one()
    assert status == "FALSE_POSITIVE"
    assert event_count == 1
    assert audit_count == 1


def test_finding_status_cannot_be_set_to_resolved_manually(client, engine):
    _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(
            github_repo_id=1, full_name="acme/widgets", owner="acme", name="widgets",
            default_branch="main", visibility="private",
        ))
        finding = Finding(
            repo_id=1, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-xxxx", verification_status="VERIFIED",
            lifecycle_status="OPEN",
        )
        session.add(finding)
        session.commit()
        finding_id = finding.id

    _login(client, "admin", ADMIN_PASSWORD)
    token = _csrf_token(client)
    resp = client.post(
        f"/findings/{finding_id}/status", data={"new_status": "RESOLVED", "reason": "x", "csrf_token": token},
    )
    assert resp.status_code == 400


def test_secret_rotation_sets_rotated_fields_and_audit(client, engine):
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(
            github_repo_id=2, full_name="acme/secrets-demo", owner="acme", name="secrets-demo",
            default_branch="main", visibility="private",
        ))
        sf = SecretFinding(
            repo_id=2, rule_id="aws-access-key", file_path="config/prod.env",
            custom_fingerprint="fp-1", secret_content_hash="hash-1", present_in_current_code=False,
            lifecycle_status="OPEN",
        )
        session.add(sf)
        session.commit()
        secret_id = sf.id

    _login(client, "admin", ADMIN_PASSWORD)
    token = _csrf_token(client)
    resp = client.post(
        f"/secrets/{secret_id}/status",
        data={"new_status": "ROTATED", "note": "AWS key rotated, ticket #42", "csrf_token": token},
        follow_redirects=False,
    )
    assert resp.status_code == 303

    with engine.begin() as conn:
        row = conn.execute(
            text("SELECT lifecycle_status, rotated_at, rotated_by_user_id FROM secret_findings WHERE id=:i"), {"i": secret_id}
        ).one()
    assert row[0] == "ROTATED"
    assert row[1] is not None
    assert row[2] == admin_id


def test_audit_log_page_admin_only(client, engine):
    _make_viewer(engine)
    _login(client, "viewer", VIEWER_PASSWORD)
    resp = client.get("/audit-log")
    assert resp.status_code == 403


def test_api_token_created_in_panel_authorizes_api_and_revocation_blocks_it(client, engine):
    _make_viewer(engine)
    _login(client, "viewer", VIEWER_PASSWORD)
    token = _csrf_token(client)
    resp = client.post("/tokens", data={"name": "ci", "expires_in_days": "", "csrf_token": token})
    assert resp.status_code == 200
    assert "Yeni token" in resp.text or "secret" in resp.text

    import re

    match = re.search(r'<code class="secret">([^<]+)</code>', resp.text)
    assert match is not None
    raw_token = match.group(1)

    api_client_resp = client.get("/api/findings", headers={"Authorization": f"Bearer {raw_token}"})
    assert api_client_resp.status_code == 200
    assert api_client_resp.json() == []

    no_auth_resp = client.get("/api/findings")
    assert no_auth_resp.status_code == 401

    with engine.begin() as conn:
        last_used = conn.execute(text("SELECT last_used_at FROM api_tokens WHERE name='ci'")).scalar_one()
    assert last_used is not None

    token_id = None
    with engine.begin() as conn:
        token_id = conn.execute(text("SELECT id FROM api_tokens WHERE name='ci'")).scalar_one()
    revoke_resp = client.post(f"/tokens/{token_id}/revoke", data={"csrf_token": token}, follow_redirects=False)
    assert revoke_resp.status_code == 303

    revoked_api_resp = client.get("/api/findings", headers={"Authorization": f"Bearer {raw_token}"})
    assert revoked_api_resp.status_code == 401


def test_logout_revokes_session(client, engine):
    _make_viewer(engine)
    _login(client, "viewer", VIEWER_PASSWORD)
    token = _csrf_token(client)
    assert client.get("/").status_code == 200

    client.post("/logout", data={"csrf_token": token})
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")


def test_raw_secret_value_never_appears_in_html_or_api(client, engine):
    """master_prompt.md Asama 3 kabul kriteri: 'ham secret hicbir yerde
    gorunmez (DB dump, log, API, HTML uzerinde otomatik kontrol testi)'.
    adapters/gitleaks.py zaten parse() siniri icin bunu test ediyor
    (tests/unit/test_gitleaks_adapter.py); burada panel katmani (HTML
    detay sayfasi + JSON API) icin ayni garantiyi dogruluyoruz. Ham
    deger SecretFinding'de SUTUN OLARAK HIC YOK -- bu test, yanlislikla
    (ör. ileride) bir debug alaninda sizdirilmadigini kanitlar."""
    import hashlib

    raw_secret = "PANEL_TEST_ONLY_NOT_A_REAL_TOKEN"
    content_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()

    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(
            github_repo_id=3, full_name="acme/leak-check", owner="acme", name="leak-check",
            default_branch="main", visibility="private",
        ))
        sf = SecretFinding(
            repo_id=3, rule_id="github-pat", file_path="settings.py",
            custom_fingerprint="fp-leak-check", secret_content_hash=content_hash,
            gitleaks_fingerprint="deadbeef:settings.py:github-pat:2", lifecycle_status="OPEN",
        )
        session.add(sf)
        session.commit()
        secret_id = sf.id

    _login(client, "admin", ADMIN_PASSWORD)

    html_resp = client.get(f"/secrets/{secret_id}")
    assert html_resp.status_code == 200
    assert raw_secret not in html_resp.text
    assert content_hash in html_resp.text  # hash GORUNUR olmali, ham deger DEGIL

    list_resp = client.get("/secrets")
    assert raw_secret not in list_resp.text

    token = _csrf_token(client)
    token_resp = client.post("/tokens", data={"name": "leak-check", "expires_in_days": "", "csrf_token": token})
    import re

    match = re.search(r'<code class="secret">([^<]+)</code>', token_resp.text)
    api_token = match.group(1)

    api_resp = client.get("/api/secret-findings", headers={"Authorization": f"Bearer {api_token}"})
    assert api_resp.status_code == 200
    body_text = api_resp.text
    assert raw_secret not in body_text
    for item in api_resp.json():
        assert "secret_content_hash" not in item  # API bile hash'i donmuyor (ihtiyac yok)
        for value in item.values():
            assert value != raw_secret


def test_viewer_can_only_reach_own_token_write_endpoints_all_other_writes_blocked(client, engine):
    """master_prompt.md Asama 3 kabul kriteri: 'viewer hicbir yazma uc
    noktasina erisemez' -- KULLANICI KARARI (bkz. docs/ASSUMPTIONS.md):
    bu kuralin TEK istisnasi viewer'in KENDI read-only API token'ini
    olusturup iptal etmesidir (yetki yukselmesi degil -- panelde zaten
    gordugu veriyi baska bir kanaldan cekmek icin). Asagidaki TUM diger
    yazma uc noktalari viewer icin 401/403/404 ile reddedilmeli."""
    viewer_id = _make_viewer(engine)
    admin_id = _make_admin(engine)

    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(
            github_repo_id=4, full_name="acme/rbac-check", owner="acme", name="rbac-check",
            default_branch="main", visibility="private",
        ))
        finding = Finding(
            repo_id=4, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-xxxx", verification_status="VERIFIED",
            lifecycle_status="OPEN",
        )
        sf = SecretFinding(
            repo_id=4, rule_id="aws-access-key", file_path="x.env",
            custom_fingerprint="fp-rbac-check", secret_content_hash="hash-rbac-check", lifecycle_status="OPEN",
        )
        session.add_all([finding, sf])
        session.commit()
        finding_id, secret_id = finding.id, sf.id
    grant_everything(engine, "viewer")  # sahibi oldugu kaynakta bile yonetici islemlerini yapamaz

    _login(client, "viewer", VIEWER_PASSWORD)
    csrf = _csrf_token(client)

    # Kaynak sahibi kendi kaynaginin bulgu durumunu degistirebilir (2026-12-25); risk kabulu yalniz yoneticide.
    assert client.post(f"/findings/{finding_id}/status", data={"new_status": "ACCEPTED_RISK", "reason": "x",
                                                               "csrf_token": csrf}, follow_redirects=False).status_code == 403
    assert client.post(f"/findings/{finding_id}/status", data={"new_status": "FALSE_POSITIVE", "reason": "x",
                                                               "csrf_token": csrf}, follow_redirects=False).status_code == 303
    assert client.post(f"/secrets/{secret_id}/status", data={"new_status": "ROTATED", "note": "x", "csrf_token": csrf},
                       follow_redirects=False).status_code == 303

    write_requests = [
        ("post", "/repositories/4/trigger", {"csrf_token": csrf}),
        ("post", "/users", {"username": "sneaky", "password": "DoesntMatter!123", "csrf_token": csrf}),
        ("post", "/users/1/toggle-active", {"csrf_token": csrf}),
        ("post", "/users/1/reset-password", {"new_password": "DoesntMatter!123", "csrf_token": csrf}),
        ("post", "/settings/notifications", {"email_enabled": "true", "recipients": "x@internal", "csrf_token": csrf}),
    ]
    for method, path, data in write_requests:
        resp = getattr(client, method)(path, data=data, follow_redirects=False)
        assert resp.status_code == 403, f"{method.upper()} {path} viewer'a 403 vermeli, {resp.status_code} dondu"

    audit_resp = client.get("/audit-log")
    assert audit_resp.status_code == 403
    users_resp = client.get("/users")
    assert users_resp.status_code == 200
    assert 'action="/users"' not in users_resp.text and "/reset-password" not in users_resp.text
    settings_resp = client.get("/settings")
    assert settings_resp.status_code == 403
    # "Sahip atama" (2026-12-11, otomatik atama) yalniz yonetici.
    assert client.get("/owners").status_code == 403

    # TEK istisna (kullanici karari): kendi read-only API token'ini yonetmek.
    token_resp = client.post("/tokens", data={"name": "viewer-own-token", "expires_in_days": "", "csrf_token": csrf})
    assert token_resp.status_code == 200
    with engine.begin() as conn:
        owner = conn.execute(text("SELECT user_id FROM api_tokens WHERE name='viewer-own-token'")).scalar_one()
    assert owner == viewer_id

    with engine.begin() as conn:
        status_after = conn.execute(text("SELECT lifecycle_status FROM findings WHERE id=:i"), {"i": finding_id}).scalar_one()
        secret_status_after = conn.execute(text("SELECT lifecycle_status FROM secret_findings WHERE id=:i"), {"i": secret_id}).scalar_one()
    assert status_after == "FALSE_POSITIVE"  # sahibin kendi kaynagindaki karari
    assert secret_status_after == "ROTATED"


# --- Stage 4 part 1: A10 kullanici yonetimi (admin-only, viewer-only olusturma) ---

def test_admin_creates_viewer_toggles_active_and_resets_password(client, engine):
    admin_id = _make_admin(engine)
    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)

    resp = client.post("/users", data={"username": "newviewer", "password": VIEWER_PASSWORD, "csrf_token": csrf}, follow_redirects=False)
    assert resp.status_code == 303

    with engine.begin() as conn:
        row = conn.execute(text("SELECT id, role, is_active FROM users WHERE username='newviewer'")).one()
    assert row[1] == "viewer"
    assert row[2] is True
    new_user_id = row[0]

    toggle_resp = client.post(f"/users/{new_user_id}/toggle-active", data={"csrf_token": csrf}, follow_redirects=False)
    assert toggle_resp.status_code == 303
    with engine.begin() as conn:
        is_active = conn.execute(text("SELECT is_active FROM users WHERE id=:i"), {"i": new_user_id}).scalar_one()
    assert is_active is False

    # Login testine devam etmeden ONCE tekrar aktif et (disable/enable
    # ayri bir endpoint degil, aynı toggle -- bu testte her ikisini de
    # kapsiyoruz).
    client.post(f"/users/{new_user_id}/toggle-active", data={"csrf_token": csrf}, follow_redirects=False)
    with engine.begin() as conn:
        is_active_again = conn.execute(text("SELECT is_active FROM users WHERE id=:i"), {"i": new_user_id}).scalar_one()
    assert is_active_again is True

    reset_resp = client.post(
        f"/users/{new_user_id}/reset-password", data={"new_password": "AnotherStr0ng!Pw#9", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert reset_resp.status_code == 303

    with engine.begin() as conn:
        actions = [r[0] for r in conn.execute(text("SELECT action FROM audit_log ORDER BY id")).fetchall()]
    assert "user_created" in actions
    assert "user_active_toggled" in actions
    assert "user_password_reset" in actions

    new_client = TestClient(app)
    login_resp = _login(new_client, "newviewer", "AnotherStr0ng!Pw#9")
    assert login_resp.status_code == 303


def test_admin_cannot_disable_own_account(client, engine):
    admin_id = _make_admin(engine)
    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)
    resp = client.post(f"/users/{admin_id}/toggle-active", data={"csrf_token": csrf}, follow_redirects=False)
    assert resp.status_code == 400


def test_create_user_rejects_duplicate_username_and_weak_password(client, engine):
    admin_id = _make_admin(engine)
    _make_viewer(engine, username="existing")
    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)

    dup_resp = client.post("/users", data={"username": "existing", "password": VIEWER_PASSWORD, "csrf_token": csrf})
    assert dup_resp.status_code == 400

    weak_resp = client.post("/users", data={"username": "newperson", "password": "short", "csrf_token": csrf})
    assert weak_resp.status_code == 400


# --- Stage 4 part 1: A2 blast radius --------------------------------------
# NOT (2026-11-11): A1 Aksiyon Gruplari testleri KALDIRILDI -- sayfanin
# kendisi kullanici karariyla tamamen kaldirildi (bkz. app/routes_blast_radius.py
# docstring'i).

def test_blast_radius_search_finds_affected_repos(client, engine):
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=13, full_name="acme/blast", owner="acme", name="blast", default_branch="main", visibility="private"))
        session.add(Finding(
            repo_id=13, lockfile_path="package-lock.json", ecosystem="npm", package_name="left-pad",
            version="1.0.0", canonical_vulnerability_id="GHSA-blast-1", verification_status="VERIFIED",
            lifecycle_status="OPEN",
        ))
        session.commit()

    _login(client, "admin", ADMIN_PASSWORD)
    resp = client.get("/blast-radius", params={"q": "left-pad"})
    assert resp.status_code == 200
    assert "acme/blast" in resp.text

    empty_resp = client.get("/blast-radius", params={"q": "no-such-package-xyz"})
    assert "Eşleşen bulgu yok" in empty_resp.text


# --- Stage 4 part 1: A3 coverage ------------------------------------------

def test_coverage_page_surfaces_lockfile_less_partial_and_lagging_signals(client, engine):
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add_all([
            Repository(github_repo_id=20, full_name="acme/no-lockfile", owner="acme", name="no-lockfile", default_branch="main", visibility="private"),
            Repository(github_repo_id=21, full_name="acme/partial-scan", owner="acme", name="partial-scan", default_branch="main", visibility="private"),
            Repository(github_repo_id=22, full_name="acme/never-scanned", owner="acme", name="never-scanned", default_branch="main", visibility="private"),
        ])
        session.add_all([
            ScanRun(run_type="extraction", repo_id=20, status="success", details={"files": []}),
            ScanRun(run_type="extraction", repo_id=21, status="partial", error="blob_fetch_failed", details={"files": [{"path": "x", "status": "blob_fetch_failed"}]}),
            ScanTrigger(repo_id=20, source="manual"),
        ])
        session.commit()

    import datetime as dt

    with engine.begin() as conn:
        conn.execute(
            text("UPDATE scan_triggers SET created_at = :t WHERE repo_id = 20"),
            {"t": dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)},
        )

    _login(client, "admin", ADMIN_PASSWORD)
    resp = client.get("/coverage")
    assert resp.status_code == 200
    assert "acme/no-lockfile" in resp.text
    assert "acme/partial-scan" in resp.text
    assert "acme/never-scanned" in resp.text


# --- Stage 4 part 2: A9 CSV/JSON export -------------------------------------

def test_findings_export_csv_and_json_contain_expected_data(client, engine):
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=30, full_name="acme/export-check", owner="acme", name="export-check", default_branch="main", visibility="private"))
        session.add(Finding(
            repo_id=30, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-export-1", verification_status="VERIFIED",
            lifecycle_status="OPEN",
        ))
        session.commit()

    _login(client, "admin", ADMIN_PASSWORD)

    csv_resp = client.get("/findings/export.csv")
    assert csv_resp.status_code == 200
    assert csv_resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_resp.headers["content-disposition"]
    assert "acme/export-check" in csv_resp.text
    assert "GHSA-export-1" in csv_resp.text

    json_resp = client.get("/findings/export.json")
    assert json_resp.status_code == 200
    body = json_resp.json()
    assert any(row["canonical_vulnerability_id"] == "GHSA-export-1" for row in body)


def test_findings_detail_route_still_works_after_adding_export_routes(client, engine):
    """Route siralama regresyon testi: /findings/export.csv eklenmesi
    /findings/{finding_id}'i BOZMAMALI (bkz. app/main.py router sira notu)."""
    _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=31, full_name="acme/route-order", owner="acme", name="route-order", default_branch="main", visibility="private"))
        finding = Finding(
            repo_id=31, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-route-1", verification_status="VERIFIED",
            lifecycle_status="OPEN",
        )
        session.add(finding)
        session.commit()
        finding_id = finding.id

    _login(client, "admin", ADMIN_PASSWORD)
    resp = client.get(f"/findings/{finding_id}")
    assert resp.status_code == 200
    assert "GHSA-route-1" in resp.text


def test_secrets_export_csv_never_contains_raw_secret(client, engine):
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=32, full_name="acme/secret-export", owner="acme", name="secret-export", default_branch="main", visibility="private"))
        session.add(SecretFinding(
            repo_id=32, rule_id="github-pat", file_path="settings.py",
            custom_fingerprint="fp-export-check", secret_content_hash="hash-export-check", lifecycle_status="OPEN",
        ))
        session.commit()

    _login(client, "admin", ADMIN_PASSWORD)
    resp = client.get("/secrets/export.csv")
    assert resp.status_code == 200
    assert "acme/secret-export" in resp.text
    assert "hash-export-check" not in resp.text  # hash SUTUNU export'ta YOK (ihtiyac yok)


def test_audit_log_export_is_admin_only(client, engine):
    _make_viewer(engine)
    _login(client, "viewer", VIEWER_PASSWORD)
    resp = client.get("/audit-log/export.csv")
    assert resp.status_code == 403


# --- Settings and notifications ---

def test_settings_page_shows_defaults_when_unset(client, engine):
    _make_admin(engine)
    _login(client, "admin", ADMIN_PASSWORD)
    resp = client.get("/settings")
    assert resp.status_code == 200
    assert "SLA" not in resp.text and "/settings/sla" not in resp.text
    assert 'href="/schedule"' in resp.text and 'href="/notifications"' in resp.text
    # Gunluk ozet onizlemesi "Bildirimler" sayfasinda: ayni core/digest.py, yalniz CVSS >= 7 sayilari
    notifications = client.get("/notifications").text
    assert 'id="digest-preview"' in notifications and "Kapsam: CVSS 7 ve üzeri açıklar." in notifications
    assert "Kapanan: 0" in notifications and "Hâlâ açık:" in notifications


def test_notification_recipients_outside_allowed_domains_are_rejected(client, engine, monkeypatch):
    import app.routes_settings as routes_settings

    monkeypatch.setattr(routes_settings._settings, "smtp_allowed_recipient_domains", "corp.example")
    _make_admin(engine)
    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)
    response = client.post(
        "/settings/notifications",
        data={"email_enabled": "true", "recipients": "a@corp.example, b@gmail.com", "csrf_token": csrf})
    assert response.status_code == 400 and "b@gmail.com" in response.text
    ok = client.post(
        "/settings/notifications", data={"email_enabled": "true", "recipients": "a@corp.example", "csrf_token": csrf})
    assert ok.status_code == 200


def test_update_notification_settings_persists_recipients_and_is_audited(client, engine):
    _make_admin(engine)
    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)

    resp = client.post(
        "/settings/notifications",
        data={"email_enabled": "true", "recipients": "a@internal, b@internal\nc@internal", "csrf_token": csrf},
    )
    assert resp.status_code == 200

    with engine.begin() as conn:
        value = conn.execute(text("SELECT value FROM settings WHERE key='notifications'")).scalar_one()
        action = conn.execute(text("SELECT action FROM audit_log WHERE action='settings_notifications_updated'")).scalar_one()
    assert value["email_enabled"] is True
    assert set(value["recipients"]) == {"a@internal", "b@internal", "c@internal"}
    assert action == "settings_notifications_updated"


def test_panel_has_no_sla_controls_or_deadlines(client, engine):
    _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=40, full_name="acme/old-check", owner="acme", name="old-check", default_branch="main", visibility="private"))
        finding = Finding(
            repo_id=40, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-old-1", verification_status="VERIFIED",
            lifecycle_status="OPEN", severity_cvss_score=9.5,
        )
        session.add(finding)
        session.commit()
        finding_id = finding.id

    import datetime as dt

    with engine.begin() as conn:
        conn.execute(
            text("UPDATE findings SET first_seen_at = :t WHERE id=:i"),
            {"t": dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10), "i": finding_id},
        )

    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)
    assert client.post("/settings/sla", data={"csrf_token": csrf}).status_code == 404
    for path in ("/findings?view=all", f"/findings/{finding_id}", "/", "/analytics/repos",
                 "/analytics/images", "/analytics/servers", "/notifications"):
        page = client.get(path)
        assert page.status_code == 200
        assert all(term not in page.text for term in ("SLA", "gün kaldı", "gün gecikmiş", "sla=overdue"))


# --- Stage 4 part 5: A6 "Bugun" ekrani -------------------------------------

def test_dashboard_first_visit_shows_no_new_badge_and_sets_last_visit(client, engine):
    """Ilk ziyarette (last_dashboard_visit_at NULL) hicbir bulgu 'YENI'
    rozeti ALMAMALI -- aksi halde tum gecmis bulgular yanlislikla yeni
    gorunur (master_prompt.md 6 A6)."""
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=60, full_name="acme/today-check", owner="acme", name="today-check", default_branch="main", visibility="private"))
        session.add(Finding(
            repo_id=60, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-today-1", verification_status="VERIFIED",
            lifecycle_status="OPEN", kev=True, severity_cvss_score=9.8, fix_status="PATCH_AVAILABLE",
        ))
        session.commit()

    _login(client, "admin", ADMIN_PASSWORD)

    with engine.begin() as conn:
        before = conn.execute(text("SELECT last_dashboard_visit_at FROM users WHERE id=:i"), {"i": admin_id}).scalar_one()
    assert before is None

    resp = client.get("/analytics/repos")
    assert resp.status_code == 200
    assert "GHSA-today-1" in resp.text
    assert "YENİ" not in resp.text

    with engine.begin() as conn:
        after = conn.execute(text("SELECT last_dashboard_visit_at FROM users WHERE id=:i"), {"i": admin_id}).scalar_one()
    assert after is not None


def test_dashboard_shows_new_badge_for_finding_created_after_last_visit(client, engine):
    admin_id = _make_admin(engine)
    _login(client, "admin", ADMIN_PASSWORD)
    client.get("/analytics/repos")  # ilk ziyaret -- last_dashboard_visit_at artik set

    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=61, full_name="acme/today-check-2", owner="acme", name="today-check-2", default_branch="main", visibility="private"))
        session.add(Finding(
            repo_id=61, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-today-2", verification_status="VERIFIED",
            lifecycle_status="OPEN", kev=True, severity_cvss_score=9.8, fix_status="PATCH_AVAILABLE",
        ))
        session.commit()

    resp2 = client.get("/analytics/repos")
    assert "GHSA-today-2" in resp2.text
    assert "YENİ" in resp2.text


# --- Faz 1 (2026-11-10): panelden GitHub token ile repo ekleme (hibrit model) ---

def test_repositories_add_requires_admin_and_validates_input(client, engine):
    _make_viewer(engine)
    _make_admin(engine)

    _login(client, "viewer", VIEWER_PASSWORD)
    viewer_csrf = _csrf_token(client)
    viewer_resp = client.post(
        "/repositories/add", data={"repo": "octocat/hello-world", "token": "ghp_x", "csrf_token": viewer_csrf},
    )
    assert viewer_resp.status_code == 403
    client.post("/logout", data={"csrf_token": viewer_csrf})

    _login(client, "admin", ADMIN_PASSWORD)
    admin_csrf = _csrf_token(client)

    bad_format = client.post(
        "/repositories/add", data={"repo": "not-a-valid-repo-name", "token": "ghp_x", "csrf_token": admin_csrf},
    )
    assert bad_format.status_code == 400
    assert "owner/repo" in bad_format.text

    # test-runner ortaminda REPO_TOKEN_ENCRYPTION_KEY_PATH KASITLI olarak
    # ayarli degil (deploy/docker-compose.yml test-runner servisi ./secrets'i
    # mount etmez) -- bu gercek bir davranisi dogrular: anahtar yoksa token
    # hic DB'ye yazilmaz, acik bir hata gosterilir (sessizce sifresiz kaydetmez).
    no_key = client.post(
        "/repositories/add", data={"repo": "octocat/hello-world", "token": "ghp_x", "csrf_token": admin_csrf},
    )
    assert no_key.status_code == 400
    assert "REPO_TOKEN_ENCRYPTION_KEY_PATH" in no_key.text

    with engine.begin() as conn:
        count = conn.execute(text("SELECT count(*) FROM repo_onboarding_requests")).scalar_one()
    assert count == 0


def test_repositories_remove_credential_and_dismiss_require_admin(client, engine):
    _make_viewer(engine)
    _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(
            github_repo_id=80, full_name="acme/manual-repo", owner="acme", name="manual-repo",
            default_branch="main", visibility="private", discovered_via="manual_pat",
        ))
        session.add(RepoCredential(github_repo_id=80, encrypted_token="irrelevant-ciphertext", added_by_user_id=1))
        req = RepoOnboardingRequest(
            owner="acme", repo_name="pending-one", encrypted_token="x", requested_by_user_id=1, status="pending",
        )
        session.add(req)
        session.commit()
        session.refresh(req)
        req_id = req.id

    _login(client, "viewer", VIEWER_PASSWORD)
    viewer_csrf = _csrf_token(client)
    assert client.post("/repositories/80/remove-credential", data={"csrf_token": viewer_csrf}).status_code == 403
    assert client.post(
        f"/repositories/onboarding-requests/{req_id}/dismiss", data={"csrf_token": viewer_csrf},
    ).status_code == 403
    client.post("/logout", data={"csrf_token": viewer_csrf})

    _login(client, "admin", ADMIN_PASSWORD)
    admin_csrf = _csrf_token(client)
    remove_resp = client.post(
        "/repositories/80/remove-credential", data={"csrf_token": admin_csrf}, follow_redirects=False,
    )
    assert remove_resp.status_code == 303
    with engine.begin() as conn:
        cred_count = conn.execute(text("SELECT count(*) FROM repo_credentials WHERE github_repo_id=80")).scalar_one()
        excluded = conn.execute(text("SELECT scan_excluded FROM repositories WHERE github_repo_id=80")).scalar_one()
        audit_action = conn.execute(
            text("SELECT action FROM audit_log WHERE action='repo_credential_removed'")
        ).scalar_one()
    assert cred_count == 0
    assert excluded is True
    assert audit_action == "repo_credential_removed"

    dismiss_resp = client.post(
        f"/repositories/onboarding-requests/{req_id}/dismiss", data={"csrf_token": admin_csrf}, follow_redirects=False,
    )
    assert dismiss_resp.status_code == 303
    with engine.begin() as conn:
        req_count = conn.execute(
            text("SELECT count(*) FROM repo_onboarding_requests WHERE id=:id"), {"id": req_id}
        ).scalar_one()
    assert req_count == 0


# --- Stage 4 part 6: A3/A10 tarama dahil/haric politikasi + viewer tetikleme ---

def test_empty_form_fields_reach_app_validation_instead_of_a_framework_422(client, engine):
    """Yeni FastAPI surumleri zorunlu form alanindaki bos metni "eksik" sayar (422 JSON); alanlar varsayilanli
    tanimlanir ki uygulamanin kendi hata sayfasi calissin."""
    _make_admin(engine)
    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)
    for path, data in (
        ("/users", {"username": "", "password": "", "role": "viewer"}), ("/tokens", {"name": ""}),
        ("/repositories/add", {"repo": "", "token": ""}), ("/findings/999999/status", {"new_status": ""}),
        ("/login", {"username": "", "password": ""}),
    ):
        response = client.post(path, data={**data, "csrf_token": csrf}, follow_redirects=False)
        assert response.status_code != 422, path
        assert response.status_code in (400, 401, 404), (path, response.status_code)


def test_admin_excludes_and_reincludes_repo_blocking_trigger_meanwhile(client, engine):
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=70, full_name="acme/exclude-check", owner="acme", name="exclude-check", default_branch="main", visibility="private"))
        session.commit()

    _login(client, "admin", ADMIN_PASSWORD)
    csrf = _csrf_token(client)

    no_reason_resp = client.post("/repositories/70/exclude", data={"reason": "", "csrf_token": csrf})
    assert no_reason_resp.status_code == 400

    exclude_resp = client.post("/repositories/70/exclude", data={"reason": "arşivlendi, taramaya değmez", "csrf_token": csrf}, follow_redirects=False)
    assert exclude_resp.status_code == 303

    with engine.begin() as conn:
        row = conn.execute(text("SELECT scan_excluded, scan_exclude_reason FROM repositories WHERE github_repo_id=70")).one()
        action = conn.execute(text("SELECT action FROM audit_log WHERE action='repo_scan_excluded'")).scalar_one()
    assert row[0] is True
    assert "arşivlendi" in row[1]
    assert action == "repo_scan_excluded"

    trigger_resp = client.post("/repositories/70/trigger", data={"csrf_token": csrf})
    assert trigger_resp.status_code == 400

    unexclude_resp = client.post("/repositories/70/unexclude", data={"csrf_token": csrf}, follow_redirects=False)
    assert unexclude_resp.status_code == 303
    trigger_resp2 = client.post("/repositories/70/trigger", data={"csrf_token": csrf}, follow_redirects=False)
    assert trigger_resp2.status_code == 303 and trigger_resp2.headers["location"] == "/repositories?checked=70"

    # Tetikleme gorunur: kuyruktayken bildirim + "Sirada" + otomatik yenileme. Elle istek (2026-12-11) her zaman
    # tarar: tuketildikten sonra "yeni commit yok" DENMEZ (bu yalniz otomatik yoklamada anlamli).
    queued = client.get("/repositories?checked=70").text
    assert "taranmak üzere sıraya alındı" in queued and "Sırada…" in queued and "data-auto-refresh" in queued
    with engine.begin() as conn:
        conn.execute(text("UPDATE scan_triggers SET consumed_at = now() WHERE repo_id=70"))
    done = client.get("/repositories").text
    assert "yeni commit yok" not in done and "Henüz taranmadı" in done and "data-auto-refresh" not in done
    # Otomatik yoklama tetiklemesi tuketildi ve yeni extraction baslamadi (HEAD ayni): "yeni commit yok, sonuc guncel".
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO scan_triggers (repo_id, source, created_at, consumed_at) "
                          "VALUES (70, 'poll', now() + interval '1 second', now() + interval '1 second')"))
    polled = client.get("/repositories").text
    assert "yeni commit yok, sonuç güncel" in polled
    # Son repo_check isi tum denemelerde basarisizsa (ör. token iptal) bu gorunur -- "buton calismiyor" sanilmasin.
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO jobs (job_type, repo_id, idempotency_key, status, attempts, max_attempts) "
                          "VALUES ('repo_check', 70, 't-failed-70', 'failed', 5, 5)"))
    assert "Son tarama denemesi başarısız oldu" in client.get("/repositories").text


def test_viewer_trigger_blocked_by_default_then_allowed_then_rate_limited(client, engine):
    viewer_id = _make_viewer(engine)
    admin_id = _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=71, full_name="acme/viewer-trigger-check", owner="acme", name="viewer-trigger-check", default_branch="main", visibility="private"))
        session.commit()
    grant_everything(engine, "viewer")  # yalniz sahibi oldugu repoyu tetikleyebilir

    _login(client, "viewer", VIEWER_PASSWORD)
    csrf = _csrf_token(client)
    blocked_resp = client.post("/repositories/71/trigger", data={"csrf_token": csrf})
    assert blocked_resp.status_code == 403

    client.post("/logout", data={"csrf_token": csrf})
    _login(client, "admin", ADMIN_PASSWORD)
    admin_csrf = _csrf_token(client)
    client.post(
        "/settings/viewer-trigger", data={"enabled": "true", "max_per_hour": "2", "csrf_token": admin_csrf},
    )
    client.post("/logout", data={"csrf_token": admin_csrf})

    _login(client, "viewer", VIEWER_PASSWORD)
    csrf2 = _csrf_token(client)
    ok1 = client.post("/repositories/71/trigger", data={"csrf_token": csrf2}, follow_redirects=False)
    assert ok1.status_code == 303
    ok2 = client.post("/repositories/71/trigger", data={"csrf_token": csrf2}, follow_redirects=False)
    assert ok2.status_code == 303
    limited = client.post("/repositories/71/trigger", data={"csrf_token": csrf2})
    assert limited.status_code == 429


def test_finding_detail_shows_source_scan_run_lineage(client, engine):
    _make_admin(engine)
    from sqlalchemy.orm import sessionmaker

    Session = sessionmaker(bind=engine, future=True)
    with Session() as session:
        session.add(Repository(github_repo_id=72, full_name="acme/lineage-check", owner="acme", name="lineage-check", default_branch="main", visibility="private"))
        scan_run = ScanRun(run_type="immediate_match", repo_id=72, commit_sha="deadbeef1234", scanner_name="osv-scanner", scanner_version="2.7.0", status="success")
        session.add(scan_run)
        session.flush()
        finding = Finding(
            repo_id=72, lockfile_path="package-lock.json", ecosystem="npm", package_name="lodash",
            version="4.17.15", canonical_vulnerability_id="GHSA-lineage-1", verification_status="VERIFIED",
            lifecycle_status="OPEN",
        )
        session.add(finding)
        session.flush()
        session.add(FindingSource(finding_id=finding.id, scan_run_id=scan_run.id, raw_vulnerability_id="GHSA-lineage-1"))
        session.commit()
        finding_id = finding.id

    _login(client, "admin", ADMIN_PASSWORD)
    resp = client.get(f"/findings/{finding_id}")
    assert resp.status_code == 200
    assert "immediate_match" in resp.text
    assert "deadbeef1234" in resp.text
    assert "osv-scanner" in resp.text
