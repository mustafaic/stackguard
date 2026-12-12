"""V3-3 UI: Sunucular (RBAC, CSRF, dogrulama, kill-switch, audit), host bulgulari, Coverage ve Blast Radius."""

from __future__ import annotations

import base64
import datetime as dt
import os
import struct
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
    from fastapi.testclient import TestClient

    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from core import auth
    from core.host_validation import parse_host_key
    from tests.integration.ownership import grant_everything
    from core.models import (
        AuditLog, CollectionJob, Host, HostFinding, HostScan, ImageInstance, RawCollection, Setting, SystemHeartbeat, User,
    )
    from core.settings_store import HOST_KILL_SWITCH_KEY

PASSWORD = "Str0ng!Passw0rd#2026"
XSS = "<script>alert(1)</script>"


def _key(seed=b"x"):
    name = b"ssh-ed25519"
    blob = struct.pack(">I", len(name)) + name + struct.pack(">I", 32) + (seed * 32)[:32]
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("host_finding_events", "host_findings", "host_scans", "raw_collections", "collection_jobs", "image_instances",
                  "hosts", "findings", "image_findings", "api_tokens", "audit_log",
                  "sessions", "users", "repositories", "scan_runs", "advisory_mirror_syncs", "system_heartbeats", "settings"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


def _client(engine, role="admin"):
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        s.add(User(username=f"{role}1", password_hash=auth.hash_password(PASSWORD), role=role, is_active=True))
        s.commit()
    c = TestClient(app)
    c.get("/login")
    tok = c.cookies.get(CSRF_COOKIE_NAME)
    r = c.post("/login", data={"username": f"{role}1", "password": PASSWORD, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303)
    return c


def _form(**kw):
    base = dict(hostname="web-01", ip="10.0.0.5", ssh_port="22", ssh_user="scanner", credential_ref="prod-web", host_key=_key(),
                expected_fingerprint="", environment="prod", owner="team-a", scan_frequency_hours="")
    base.update(kw)
    return base


def _post(c, path, data=None):
    tok = c.cookies.get(CSRF_COOKIE_NAME)
    return c.post(path, data={**(data or {}), "csrf_token": tok}, follow_redirects=False)


def _seed_host(engine, name="web-01", env="prod", with_findings=True):
    S = sessionmaker(bind=engine, future=True)
    now = dt.datetime.now(dt.timezone.utc)
    with S() as s:
        h = Host(hostname=name, ip="10.0.0.5", ssh_port=22, ssh_user="scanner", credential_ref=f"{env}-web", host_key=_key(),
                 host_key_fingerprint=parse_host_key(_key())[2], environment=env, owner="team-a", os_id="ubuntu", os_version_id="20.04",
                 os_pretty="Ubuntu 20.04.6 LTS", eosl=True, last_collect_at=now, last_collect_status="ok", last_success_scan_at=now)
        s.add(h)
        s.flush()
        s.add(HostScan(host_id=h.id, status="success", package_count=100, ignored_kernel_count=2, third_party_count=1,
                       third_party_packages=[{"name": "docker-ce", "version": "5:26", "reason": "known_third_party_name"}], details={}))
        if with_findings:
            s.add(HostFinding(host_id=h.id, source_package=XSS, pkg_key="k1", pkg_class="os-pkgs", pkg_type="ubuntu", package_name=XSS, version="1",
                              canonical_vulnerability_id="CVE-2099-0001", aliases=[], severity_cvss_score=9.8, kev=True,
                              fix_status="PATCH_AVAILABLE", fix_version="2", lifecycle_status="OPEN", baseline=True))
            s.add(HostFinding(host_id=h.id, source_package="zlib", pkg_key="k2", pkg_class="os-pkgs", pkg_type="ubuntu", package_name="zlib", version="1",
                              canonical_vulnerability_id="CVE-2099-0002", aliases=[], severity_cvss_score=3.0, fix_status="NO_FIX_YET",
                              fix_note="fix_requires_esm", lifecycle_status="OPEN", baseline=True))
        s.commit()
        return h.id


def test_server_keeps_last_inventory_when_recent_collections_failed(engine):
    hid = _seed_host(engine, with_findings=False)
    with sessionmaker(bind=engine)() as db:
        db.add_all(HostScan(host_id=hid, status="collect_failed", error="timeout") for _ in range(16))
        db.commit()
    page = _client(engine).get(f"/infra/servers/{hid}")
    assert page.status_code == 200
    assert "docker-ce" in page.text and page.text.count("timeout") == 15


def test_pages_require_login():
    c = TestClient(app)
    for p in ("/infra/servers", "/infra/servers/1", "/infra/host-findings", "/infra/host-findings/1", "/infra/servers/new"):
        assert c.get(p, follow_redirects=False).status_code in (302, 303, 401, 403), p


def test_viewer_can_read_but_cannot_modify(engine):
    hid = _seed_host(engine)
    c = _client(engine, "viewer")
    grant_everything(engine, "viewer1")  # goruntuleyici yalniz sahibi oldugu sunuculari gorur
    assert c.get("/infra/servers").status_code == 200 and c.get(f"/infra/servers/{hid}").status_code == 200
    assert "web-01" in c.get("/infra/servers").text
    assert c.get("/infra/servers/new", follow_redirects=False).status_code in (302, 303, 401, 403)
    for path in (f"/infra/servers/{hid}/toggle", f"/infra/servers/{hid}/delete", f"/infra/servers/{hid}/scan-now", "/infra/servers/kill-switch"):
        assert _post(c, path, {"stopped": "1"}).status_code in (302, 303, 401, 403), path
    assert _post(c, "/infra/servers", _form()).status_code in (302, 303, 401, 403)
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        assert s.get(Host, hid).enabled is True and s.execute(select(Host)).scalars().all().__len__() == 1


def test_post_without_csrf_is_rejected(engine):
    c = _client(engine)
    r = c.post("/infra/servers", data=_form(), follow_redirects=False)
    assert r.status_code in (400, 403) and r.status_code != 303


def test_admin_creates_host_with_audit_and_pinned_fingerprint(engine):
    c = _client(engine)
    fp = parse_host_key(_key())[2]
    r = _post(c, "/infra/servers", _form(expected_fingerprint=fp))
    assert r.status_code == 303 and r.headers["location"].startswith("/infra/servers/")
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        h = s.execute(select(Host)).scalar_one()
        assert h.host_key_fingerprint == fp and h.environment == "prod" and h.credential_ref == "prod-web"
        a = s.execute(select(AuditLog).where(AuditLog.action == "host_created")).scalar_one()
        assert a.actor_username == "admin1" and a.detail["host_key_fingerprint"] == fp
        assert "PRIVATE" not in str(a.detail)
    page = c.get("/infra/servers")
    assert "web-01" in page.text and fp not in page.text  # liste parmak izi gostermez; detay gosterir


@pytest.mark.parametrize(
    "kw,msg",
    [
        (dict(ssh_user="root"), "root yasak"), (dict(credential_ref="nonprod-web"), "Anahtar referansı ortamla başlamalı"),
        (dict(ip="not-an-ip"), "IP adresi geçersiz"), (dict(host_key="ssh-ed25519 AAAA"), "çok kısa"),
        (dict(expected_fingerprint="SHA256:wrong"), "UYUŞMUYOR"), (dict(ssh_port="99999"), "SSH portu"), (dict(hostname="bad host"), "Sunucu adı"),
    ],
)
def test_invalid_form_is_rejected_with_message_and_nothing_saved(engine, kw, msg):
    c = _client(engine)
    r = _post(c, "/infra/servers", _form(**kw))
    assert r.status_code == 400 and msg in r.text
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        assert s.execute(select(Host)).scalars().all() == []


def test_duplicate_hostname_is_rejected_cleanly(engine):
    c = _client(engine)
    assert _post(c, "/infra/servers", _form()).status_code == 303
    r = _post(c, "/infra/servers", _form())
    assert r.status_code == 400 and "zaten kayıtlı" in r.text


def test_detail_shows_pinned_fingerprint_eol_third_party_and_hides_low_severity(engine):
    hid = _seed_host(engine)
    c = _client(engine)
    r = c.get(f"/infra/servers/{hid}")
    assert r.status_code == 200
    assert parse_host_key(_key())[2] in r.text and "EOL" in r.text and "docker-ce" in r.text
    # Varsayilan gorunum "aksiyon alinabilir" (CVSS >= 7 VE yama var); gizlenen sayi ekranda.
    assert "CVE-2099-0001" in r.text and "CVE-2099-0002" not in r.text and "bulgu bu görünümde gizli" in r.text
    assert "CVE-2099-0002" in c.get(f"/infra/servers/{hid}?show=all").text
    assert "CVE-2099-0002" in c.get(f"/infra/servers/{hid}?view=all").text
    assert "Ubuntu Pro/ESM deposu gerekli" in c.get(f"/infra/servers/{hid}?show=all").text


def test_server_detail_has_no_motor_column_and_supports_sort_and_severity_filter(engine):
    """Kullanici geri bildirimi: listelerde 'Motor' sutunu gereksiz -- kaldirildi, yerine
    sutun bazli siralama ve onem derecesi filtresi geldi."""
    hid = _seed_host(engine)
    c = _client(engine)
    page = c.get(f"/infra/servers/{hid}?show=all").text
    assert "<th>Motor</th>" not in page and "Trivy + Grype" not in page
    assert "sort=severity" in page and "sort=package" in page
    asc = c.get(f"/infra/servers/{hid}?show=all&sort=severity&dir=asc").text
    assert asc.index("CVE-2099-0002") < asc.index("CVE-2099-0001")  # artan: dusuk skor once
    crit = c.get(f"/infra/servers/{hid}?sev=critical").text
    assert "CVE-2099-0001" in crit and "CVE-2099-0002" not in crit
    low = c.get(f"/infra/servers/{hid}?sev=low").text  # sev filtresi varsayilan CVSS>=7 gorunumunu ATLAR
    assert "CVE-2099-0002" in low and "CVE-2099-0001" not in low


def test_untrusted_text_is_escaped_everywhere(engine):
    hid = _seed_host(engine)
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        fid = s.execute(select(HostFinding.id).where(HostFinding.canonical_vulnerability_id == "CVE-2099-0001")).scalar_one()
    c = _client(engine)
    for p in (f"/infra/servers/{hid}", "/infra/host-findings", f"/infra/host-findings/{fid}", "/blast-radius?q=CVE-2099-0001", "/infra/servers"):
        r = c.get(p)
        assert r.status_code == 200 and XSS not in r.text, p
    assert "&lt;script&gt;" in c.get(f"/infra/host-findings/{fid}").text


def test_toggle_scan_now_delete_are_audited_and_delete_cascades(engine):
    hid = _seed_host(engine)
    c = _client(engine)
    assert _post(c, f"/infra/servers/{hid}/toggle").status_code == 303
    assert _post(c, f"/infra/servers/{hid}/scan-now").status_code == 303
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        h = s.get(Host, hid)
        assert h.enabled is False and h.collect_requested_at is not None
        job = CollectionJob(host_id=hid, hostname=h.hostname, ip=h.ip, ssh_port=22, ssh_user="scanner", credential_ref="prod-web",
                            host_key=h.host_key, environment="prod", status="done")
        s.add(job)
        s.flush()
        s.add(RawCollection(job_id=job.id, outcome="ok"))
        s.add(ImageInstance(host_id=hid, container_name="web", runtime="docker", image_ref="nginx", image_id="sha256:" + "a" * 64))
        s.commit()
    assert _post(c, f"/infra/servers/{hid}/delete").status_code == 303
    with S() as s:
        assert s.get(Host, hid) is None
        for model in (HostFinding, HostScan, CollectionJob, RawCollection, ImageInstance):
            assert s.execute(select(model)).scalars().all() == [], model.__name__
        actions = [a.action for a in s.execute(select(AuditLog).order_by(AuditLog.id)).scalars()]
        assert {"host_enabled_changed", "host_scan_requested", "host_deleted"} <= set(actions)
    assert c.get(f"/infra/servers/{hid}").status_code == 404


def test_scan_now_respects_daily_limit_and_disable_cancels_pending_job(engine):
    hid = _seed_host(engine)
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        h = s.get(Host, hid)
        h.last_executed_at = dt.datetime.now(dt.timezone.utc)
        s.add(CollectionJob(host_id=hid, hostname=h.hostname, ip=h.ip, ssh_port=22, ssh_user="scanner", credential_ref="prod-web",
                            host_key=h.host_key, environment="prod"))
        s.commit()
    c = _client(engine)
    r = _post(c, f"/infra/servers/{hid}/scan-now")
    assert r.headers["location"].endswith("notice=limit") and "Günlük toplama limiti" in c.get(r.headers["location"]).text
    with S() as s:
        assert s.get(Host, hid).collect_requested_at is None
        audit = s.execute(select(AuditLog).where(AuditLog.action == "host_scan_requested")).scalar_one()
        assert audit.detail["limited"] is True
    _post(c, f"/infra/servers/{hid}/toggle")
    with S() as s:
        assert s.execute(select(CollectionJob.status)).scalar_one() == "cancelled"


def _gated_scan(engine, hid):
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        old = HostScan(host_id=hid, status="partial", package_count=10, gate_reason="package_count_out_of_range", details={})
        s.add(old)
        s.flush()
        new = HostScan(host_id=hid, status="partial", package_count=11, gate_reason="package_count_out_of_range",
                       details={"partial_reasons": ["package_count_out_of_range"]})
        s.add(new)
        s.commit()
        return old.id, new.id


def test_admin_accepts_only_the_latest_gated_inventory_with_audit(engine):
    hid = _seed_host(engine)
    old_id, new_id = _gated_scan(engine, hid)
    c = _client(engine)
    assert "Envanteri taban olarak kabul et" in c.get(f"/infra/servers/{hid}").text
    assert _post(c, f"/infra/servers/{hid}/accept-inventory", {"scan_id": str(old_id)}).status_code == 409
    assert _post(c, f"/infra/servers/{hid}/accept-inventory", {"scan_id": str(new_id)}).status_code == 303
    assert _post(c, f"/infra/servers/{hid}/accept-inventory", {"scan_id": str(new_id)}).status_code == 409  # tekrar yok
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        scan = s.get(HostScan, new_id)
        assert scan.gate_reason is None and scan.status == "inventory" and scan.details["accepted_by"] == "admin1"
        assert s.get(HostScan, old_id).gate_reason is not None
        audit = s.execute(select(AuditLog).where(AuditLog.action == "host_inventory_accepted")).scalar_one()
        assert audit.detail["gate_reason"] == "package_count_out_of_range"


def test_viewer_and_missing_csrf_cannot_accept_inventory(engine):
    hid = _seed_host(engine)
    _, new_id = _gated_scan(engine, hid)
    viewer = _client(engine, "viewer")
    grant_everything(engine, "viewer1")
    assert _post(viewer, f"/infra/servers/{hid}/accept-inventory", {"scan_id": str(new_id)}).status_code in (302, 303, 401, 403)
    assert "Envanteri taban olarak kabul et" not in viewer.get(f"/infra/servers/{hid}").text
    admin = _client(engine)
    assert admin.post(f"/infra/servers/{hid}/accept-inventory", data={"scan_id": str(new_id)}, follow_redirects=False).status_code in (400, 403)
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        assert s.get(HostScan, new_id).gate_reason == "package_count_out_of_range"


def test_containers_eol_and_new_coverage_classes_are_shown_and_escaped(engine):
    hid = _seed_host(engine)
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        h = s.get(Host, hid)
        h.collector_version, h.runtime, h.image_inventory_status, h.os_version_id = 1, "docker", "no_docker_access", "99.04"
        s.add(ImageInstance(host_id=hid, container_name=XSS, runtime="docker", image_ref=XSS, image_id="sha256:" + "a" * 64,
                            origin="registry_not_allowed", size_bytes=2097152))
        s.commit()
    c = _client(engine)
    detail = c.get(f"/infra/servers/{hid}").text
    assert XSS not in detail and "registry_not_allowed" in detail and "2.0 MiB" in detail and "eski toplayıcı" in detail
    assert "EOL_UNKNOWN" in c.get("/infra/servers").text or "EOL" in c.get("/infra/servers").text
    cov = c.get("/coverage").text
    for needle in ("EOL_UNKNOWN", "Eski toplayıcı sürümü — 1", "İmaj envanteri eksik/alınamadı (NOT_ASSESSED) — 1", "registry_not_allowed"):
        assert needle in cov, needle


def test_maintenance_window_is_validated_and_saved(engine):
    c = _client(engine)
    r = _post(c, "/infra/servers", _form(maintenance_window="25:00-01:00"))
    assert r.status_code == 400 and "Bakım penceresi" in r.text
    # Form Turkiye saatiyle (DISPLAY_TIMEZONE, UTC+3) girilir, DB'de UTC saklanir; gosterim yine yerel.
    assert _post(c, "/infra/servers", _form(maintenance_window="01:00-07:00")).status_code == 303
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        host_id, stored = s.execute(select(Host.id, Host.maintenance_window)).one()
    assert stored == "22:00-04:00"
    assert 'value="01:00-07:00"' in c.get(f"/infra/servers/{host_id}/edit").text
    assert "01:00-07:00" in c.get(f"/infra/servers/{host_id}").text


def test_kill_switch_toggle_banner_and_audit(engine):
    c = _client(engine)
    assert "DURDURULDU" not in c.get("/infra/servers").text
    assert _post(c, "/infra/servers/kill-switch", {"stopped": "1"}).status_code == 303
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        v = s.get(Setting, HOST_KILL_SWITCH_KEY).value
        assert v["stopped"] is True and v["by"] == "admin1"
    assert 'id="kill-switch-banner"' in c.get("/infra/servers").text
    assert _post(c, "/infra/servers/kill-switch", {"stopped": "0"}).status_code == 303
    with S() as s:
        assert s.get(Setting, HOST_KILL_SWITCH_KEY).value["stopped"] is False
        assert [a.detail["stopped"] for a in s.execute(select(AuditLog).where(AuditLog.action == "host_kill_switch").order_by(AuditLog.id)).scalars()] == [True, False]


def test_host_findings_list_default_view_and_filters(engine):
    _seed_host(engine)
    c = _client(engine)
    r = c.get("/infra/host-findings")
    assert "CVE-2099-0001" in r.text and "CVE-2099-0002" not in r.text and "bulgu bu görünümde gizli" in r.text
    assert "CVE-2099-0002" not in c.get("/infra/host-findings?view=risk").text  # CVSS 3.0, KEV degil
    assert "CVE-2099-0002" in c.get("/infra/host-findings?fix=NO_FIX_YET").text  # acik filtre -> tum siddetler
    assert "CVE-2099-0002" in c.get("/infra/host-findings?show=all").text
    assert "uyan sunucu bulgusu yok" in c.get("/infra/host-findings?status=RESOLVED").text
    assert c.get("/infra/host-findings?status=BOGUS").status_code == 200
    assert c.get("/infra/host-findings/999999").status_code == 404 and c.get("/infra/servers/999999").status_code == 404


def test_host_findings_list_has_no_motor_column_and_supports_sort_and_severity_filter(engine):
    _seed_host(engine)
    c = _client(engine)
    page = c.get("/infra/host-findings?show=all").text
    assert "<th>Motor</th>" not in page
    asc = c.get("/infra/host-findings?show=all&sort=severity&dir=asc").text
    assert asc.index("CVE-2099-0002") < asc.index("CVE-2099-0001")
    crit = c.get("/infra/host-findings?sev=critical").text
    assert "CVE-2099-0001" in crit and "CVE-2099-0002" not in crit


def test_coverage_shows_host_classes_and_key_mismatch_alert(engine):
    hid = _seed_host(engine)
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        h2 = Host(hostname="bad-key", ip="10.0.0.6", ssh_port=22, ssh_user="scanner", credential_ref="prod-web", host_key=_key(b"y"),
                  host_key_fingerprint="SHA256:y", environment="prod", last_collect_status="failed", last_collect_error="host_key_mismatch",
                  last_collect_at=dt.datetime.now(dt.timezone.utc))
        s.add(h2)
        s.commit()
    r = _client(engine).get("/coverage")
    assert r.status_code == 200 and 'id="host-coverage"' in r.text
    assert "EOL işletim sistemi" in r.text and "docker-ce" in r.text and "HOST ANAHTARI UYUŞMUYOR" in r.text and "bad-key" in r.text
    ov = _client_overview(engine)
    assert "HOST ANAHTARI UYUŞMUYOR: 1" in ov


def _client_overview(engine):
    S = sessionmaker(bind=engine, future=True)
    with S() as s:
        s.execute(text("DELETE FROM sessions"))
        s.execute(text("DELETE FROM users"))
        s.commit()
    return _client(engine).get("/infra").text


def test_blast_radius_includes_hosts(engine):
    _seed_host(engine)
    r = _client(engine).get("/blast-radius?q=CVE-2099-0002")
    assert r.status_code == 200 and 'id="host-blast"' in r.text and "web-01" in r.text and "1</strong> sunucu etkileniyor" in r.text


def test_overview_without_hosts_renders(engine):
    r = _client(engine).get("/infra")
    assert r.status_code == 200 and 'id="host-health"' in r.text


def test_servers_page_empty_state(engine):
    r = _client(engine).get("/infra/servers")
    assert r.status_code == 200 and "Henüz sunucu yok" in r.text and "İlk sunucuyu ekleyin" in r.text


def test_server_form_shows_key_references_and_required_inputs(engine):
    import re
    c = _client(engine)
    assert _post(c, "/infra/servers", _form()).status_code == 303
    page = c.get("/infra/servers/new").text
    assert 'list="ssh-refs"' in page and '<option value="prod-web">' in page
    assert 'id="ssh_user" name="ssh_user" value="secscanner"' in page
    assert 'type="password"' not in page
    for field in ("hostname", "ip", "ssh_user", "ssh_port", "environment", "credential_ref", "host_key"):
        assert re.search(rf'<label for="{field}">.*?\*</label>', page)
        assert re.search(rf'name="{field}"[^>]* required', page)
    invalid = _post(c, "/infra/servers", _form(credential_ref="-----BEGIN PRIVATE KEY-----"))
    assert invalid.status_code == 400 and "BEGIN PRIVATE KEY" not in invalid.text
