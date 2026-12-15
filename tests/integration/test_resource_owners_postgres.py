"""Kaynak sahipligi (2026-12-10): goruntuleyici yalniz sahibi oldugu repo / sunucu / imajlari gorur ve yalniz
onlar icin bildirim alir; yonetici her seyi gorur."""

from __future__ import annotations

import datetime as dt
import os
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
    from core import auth, infra_notifications
    from core.access import (
        Audience, KIND_HOST, KIND_IMAGE, KIND_REPO, OwnerRecipient, image_owner_name, owner_recipients, recipients_for,
        scope_for_user, set_owned,
    )
    from core.digest import digest_counts
    from core.infra_notifications import notify_infra
    from core.models import (
        ApiToken, AuditLog, Finding, Host, HostFinding, Image, ImageFinding, ImageInstance, RepoImageRef, Repository,
        ResourceOwner, ScanRun, SecretFinding, User,
    )
    from core.notifications import SmtpSettings

PASSWORD = "Str0ng!Passw0rd#2026"
D_OWN = "sha256:" + "1" * 64     # imaj adiyla sahiplenilen
D_HOST = "sha256:" + "2" * 64    # sahip olunan sunucuda calisan
D_OTHER = "sha256:" + "3" * 64   # baskasinin
NOW = dt.datetime.now(dt.timezone.utc)


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("jobs", "secret_finding_events", "notification_log", "resource_owners", "host_finding_events", "host_findings", "host_scans", "image_instances",
                  "hosts", "image_finding_events", "image_findings", "images", "repo_image_refs", "secret_findings",
                  "finding_events", "finding_sources", "findings", "scan_runs", "scan_triggers", "api_tokens", "audit_log",
                  "sessions", "users", "repositories", "settings"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


@pytest.fixture()
def db(engine):
    s = sessionmaker(bind=engine, future=True, expire_on_commit=False)()
    yield s
    s.close()


def _user(db, name, role="viewer", email=None):
    u = User(username=name, password_hash=auth.hash_password(PASSWORD), role=role, is_active=True, email=email)
    db.add(u)
    db.commit()
    return u


def _login(name):
    c = TestClient(app)
    c.get("/login")
    r = c.post("/login", data={"username": name, "password": PASSWORD, "csrf_token": c.cookies.get(CSRF_COOKIE_NAME)},
               follow_redirects=False)
    assert r.status_code in (302, 303)
    return c


def _csrf(c):
    c.get("/")
    return c.cookies.get(CSRF_COOKIE_NAME)


def _finding(repo_id, vuln, score=9.8):
    return Finding(repo_id=repo_id, lockfile_path="package-lock.json", ecosystem="npm", purl=f"pkg:npm/p{repo_id}@1",
                   package_name=f"pkg-{repo_id}", version="1.0.0", canonical_vulnerability_id=vuln, aliases=[],
                   severity_cvss_score=score, fix_status="PATCH_AVAILABLE", fix_version="2.0.0",
                   verification_status="VERIFIED", lifecycle_status="OPEN")


def _host(name):
    return Host(hostname=name, ip="10.0.0.9", ssh_port=22, ssh_user="scanner", credential_ref="prod-x", host_key="k",
                host_key_fingerprint="SHA256:x", environment="prod")


def _image_finding(digest, vuln):
    return ImageFinding(image_digest=digest, pkg_key=f"k-{vuln}", pkg_class="os-pkgs", pkg_type="debian", package_name="openssl",
                        version="1", canonical_vulnerability_id=vuln, aliases=[], severity_cvss_score=9.8,
                        fix_status="PATCH_AVAILABLE", fix_version="2", lifecycle_status="OPEN")


def _host_finding(host_id, vuln):
    return HostFinding(host_id=host_id, source_package="bash", pkg_key=f"h-{vuln}", pkg_class="os-pkgs", pkg_type="debian",
                       package_name="bash", version="1", canonical_vulnerability_id=vuln, aliases=[], severity_cvss_score=9.8,
                       fix_status="PATCH_AVAILABLE", fix_version="2", lifecycle_status="OPEN")


def _seed(db):
    """Iki repo, iki sunucu, uc imaj (biri adla, biri sunucu uzerinden sahiplenilecek), her birinde bir bulgu."""
    for rid, name in ((1, "acme/mine"), (2, "acme/theirs")):
        db.add(Repository(github_repo_id=rid, full_name=name, owner="acme", name=name.split("/")[1], default_branch="main",
                          visibility="private", archived=False, fork=False, is_active=True))
    db.add_all([_finding(1, "CVE-2099-0101"), _finding(2, "CVE-2099-0202")])
    db.add_all([
        SecretFinding(repo_id=1, rule_id="aws-key", file_path="mine.env", custom_fingerprint="f1", secret_content_hash="h1"),
        SecretFinding(repo_id=2, rule_id="aws-key", file_path="theirs.env", custom_fingerprint="f2", secret_content_hash="h2"),
    ])
    mine, theirs = _host("web-mine"), _host("web-theirs")
    db.add_all([mine, theirs])
    db.flush()
    db.add_all([_host_finding(mine.id, "CVE-2099-0303"), _host_finding(theirs.id, "CVE-2099-0404")])
    for d in (D_OWN, D_HOST, D_OTHER):
        db.add(Image(digest=d, status="ready", last_matched_at=NOW, last_match_status="success"))
    db.add_all([_image_finding(D_OWN, "CVE-2099-0505"), _image_finding(D_HOST, "CVE-2099-0606"),
                _image_finding(D_OTHER, "CVE-2099-0707")])
    # D_OWN: baskasinin reposunda referansli ama adi sahiplenilecek; D_OTHER: baskasinin sunucusunda calisiyor.
    db.add(RepoImageRef(repo_id=2, path="Dockerfile", blob_sha="x", kind="dockerfile", line_no=1, raw_ref="reg.corp/team/api:1.2",
                        image_name="reg.corp/team/api:1.2", status="resolved", digest=D_OWN, platform_digest=D_OWN))
    db.add(ImageInstance(host_id=mine.id, container_name="cache", runtime="docker", image_ref="reg.corp/infra/redis:7",
                         image_id=D_HOST, platform_digest=D_HOST, origin="registry_verified", repo_digests=[], running=True))
    db.add(ImageInstance(host_id=theirs.id, container_name="other", runtime="docker", image_ref="reg.corp/x/other:1",
                         image_id=D_OTHER, platform_digest=D_OTHER, origin="registry_verified", repo_digests=[], running=True))
    db.add(ScanRun(run_type="host_scan", status="success", scanner_name="trivy", details={"host_id": theirs.id}, started_at=NOW))
    db.add(ScanRun(run_type="host_scan", status="success", scanner_name="trivy", details={"host_id": mine.id}, started_at=NOW))
    db.commit()
    return mine.id, theirs.id


def _assign(db, user, mine_host):
    set_owned(db, user.id, KIND_REPO, ["1"])
    set_owned(db, user.id, KIND_HOST, [str(mine_host)])
    set_owned(db, user.id, KIND_IMAGE, ["reg.corp/team/api"])
    db.commit()


# --- kapsam cekirdegi ------------------------------------------------------------------------------------------


def test_secret_scan_changes_are_scoped_and_never_include_secret_values(db):
    from core.models import SecretFindingEvent

    mine, _ = _seed(db)
    user = _user(db, "scan-viewer")
    _assign(db, user, mine)
    run = ScanRun(run_type="secret_scan", repo_id=1, status="success", details={"created": 1})
    db.add(run)
    db.flush()
    for finding in db.scalars(select(SecretFinding)):
        # Even an incorrect event link must not bypass the target or access scope.
        finding.secret_content_hash = "sensitive-hash-" + str(finding.id)
        db.add(SecretFindingEvent(secret_finding_id=finding.id, scan_run_id=run.id, event_type="CREATED"))
    db.commit()
    page = _login(user.username).get(f"/scan-history/{run.id}?change=created").text
    assert "mine.env" in page and "aws-key" in page and "/secrets/" in page
    assert "theirs.env" not in page and "sensitive-hash" not in page


def test_image_owner_name_strips_tag_and_digest():
    assert image_owner_name("reg.corp/team/api:1.2") == "reg.corp/team/api"
    assert image_owner_name(f"reg.corp:5000/team/api@{D_OWN}") == "reg.corp:5000/team/api"
    assert image_owner_name("nginx") == "docker.io/library/nginx"
    assert image_owner_name("bad ref") is None and image_owner_name(None) is None


def test_scope_covers_owned_names_repos_and_images_running_on_owned_hosts(db):
    mine, theirs = _seed(db)
    viewer, admin = _user(db, "v"), _user(db, "a", "admin")
    assert scope_for_user(db, viewer).empty
    _assign(db, viewer, mine)
    scope = scope_for_user(db, viewer)
    assert scope.repo_ids == {1} and scope.host_ids == {mine}
    assert scope.image_digests == {D_OWN, D_HOST}
    assert scope_for_user(db, admin).unrestricted


# --- panel -----------------------------------------------------------------------------------------------------


def test_viewer_without_assignment_sees_nothing_and_is_told_why(db):
    _seed(db)
    _user(db, "v")
    c = _login("v")
    page = c.get("/").text
    assert 'id="no-resources"' in page
    for path in ("/findings?view=all", "/secrets", "/repositories", "/infra/servers", "/infra/images", "/infra/findings?view=all",
                 "/infra/host-findings?view=all", "/scan-history"):
        body = c.get(path).text
        for name in ("CVE-2099-0", "acme/mine", "acme/theirs", "web-mine", "web-theirs", D_OWN[:19], D_OTHER[:19]):
            assert name not in body, (path, name)


def test_viewer_sees_only_owned_resources_everywhere(db):
    mine, theirs = _seed(db)
    viewer = _user(db, "v")
    _assign(db, viewer, mine)
    c = _login("v")
    assert 'id="no-resources"' not in c.get("/").text

    def shows(path, present, absent):
        body = c.get(path).text
        for p in present:
            assert p in body, (path, p)
        for a in absent:
            assert a not in body, (path, a)

    shows("/findings?view=all", ["CVE-2099-0101"], ["CVE-2099-0202"])
    shows("/secrets", ["mine.env"], ["theirs.env"])
    shows("/repositories", ["acme/mine"], ["acme/theirs"])
    shows("/infra/servers", ["web-mine"], ["web-theirs"])
    shows("/infra/host-findings?view=all", ["CVE-2099-0303"], ["CVE-2099-0404"])
    shows("/infra/images", [D_OWN[:19], D_HOST[:19]], [D_OTHER[:19]])
    shows("/infra/findings?view=all", ["CVE-2099-0505", "CVE-2099-0606"], ["CVE-2099-0707"])
    shows("/blast-radius?q=CVE-2099", ["CVE-2099-0101", "CVE-2099-0303", "CVE-2099-0505"],
          ["CVE-2099-0202", "CVE-2099-0404", "CVE-2099-0707"])
    # D_OWN baskasinin reposunda referansli: imaj gorunur ama o repo adi gosterilmez.
    shows(f"/infra/images/{D_OWN}", ["CVE-2099-0505"], ["acme/theirs"])
    shows("/analytics/repos", [], ["acme/theirs"])
    shows("/analytics/servers", ["web-mine"], ["web-theirs"])

    ids = {r[0]: r[1] for r in db.execute(select(Finding.canonical_vulnerability_id, Finding.id))}
    host_ids = {r[0]: r[1] for r in db.execute(select(HostFinding.canonical_vulnerability_id, HostFinding.id))}
    img_ids = {r[0]: r[1] for r in db.execute(select(ImageFinding.canonical_vulnerability_id, ImageFinding.id))}
    secret_other = db.execute(select(SecretFinding.id).where(SecretFinding.repo_id == 2)).scalar_one()
    assert c.get(f"/findings/{ids['CVE-2099-0101']}").status_code == 200
    for path in (f"/findings/{ids['CVE-2099-0202']}", f"/secrets/{secret_other}", f"/infra/servers/{theirs}",
                 f"/infra/host-findings/{host_ids['CVE-2099-0404']}", f"/infra/images/{D_OTHER}",
                 f"/infra/findings/{img_ids['CVE-2099-0707']}"):
        assert c.get(path).status_code == 404, path
    run_other = db.execute(select(ScanRun.id).where(ScanRun.details["host_id"].astext == str(theirs))).scalar_one()
    run_mine = db.execute(select(ScanRun.id).where(ScanRun.details["host_id"].astext == str(mine))).scalar_one()
    assert c.get(f"/scan-history/{run_mine}").status_code == 200
    assert c.get(f"/scan-history/{run_other}").status_code == 404

    for path in ("/findings/export.csv", "/secrets/export.csv", "/infra/host-findings/export.csv", "/infra/findings/export.csv",
                 "/infra/all-findings/export.csv"):
        body = c.get(path).text
        assert "theirs" not in body and "CVE-2099-0202" not in body and "CVE-2099-0404" not in body \
            and "CVE-2099-0707" not in body, path
    unified = c.get("/infra/all-findings/export.json").json()
    assert {r["vulnerability_id"] for r in unified} == {"CVE-2099-0101", "CVE-2099-0303", "CVE-2099-0505", "CVE-2099-0606"}


def test_viewer_cannot_trigger_a_repo_it_does_not_own(db):
    from core.settings_store import VIEWER_TRIGGER_KEY, set_setting

    mine, _theirs = _seed(db)
    viewer = _user(db, "v")
    _assign(db, viewer, mine)
    set_setting(db, VIEWER_TRIGGER_KEY, {"enabled": True, "max_per_hour": 5})
    db.commit()
    c = _login("v")
    tok = _csrf(c)
    assert c.post("/repositories/2/trigger", data={"csrf_token": tok}, follow_redirects=False).status_code == 404
    assert c.post("/repositories/1/trigger", data={"csrf_token": tok}, follow_redirects=False).status_code == 303


def test_api_token_carries_its_owners_scope(db):
    mine, _theirs = _seed(db)
    viewer = _user(db, "v")
    _assign(db, viewer, mine)
    raw = "tok-" + "x" * 40
    db.add(ApiToken(user_id=viewer.id, name="ci", token_hash=auth.hash_api_token(raw)))
    db.commit()
    c = TestClient(app)
    h = {"Authorization": f"Bearer {raw}"}
    assert {f["canonical_vulnerability_id"] for f in c.get("/api/findings", headers=h).json()} == {"CVE-2099-0101"}
    assert {f["canonical_vulnerability_id"] for f in c.get("/api/host-findings", headers=h).json()} == {"CVE-2099-0303"}
    assert {f["canonical_vulnerability_id"] for f in c.get("/api/image-findings", headers=h).json()} == {
        "CVE-2099-0505", "CVE-2099-0606"}
    assert len(c.get("/api/secret-findings", headers=h).json()) == 1


def test_admin_sees_everything_and_assigns_resources_with_audit(db):
    mine, theirs = _seed(db)
    _user(db, "a", "admin")
    viewer = _user(db, "v")
    c = _login("a")
    assert "CVE-2099-0202" in c.get("/findings?view=all").text and "web-theirs" in c.get("/infra/servers").text
    assert "Atanmadı" in c.get("/users").text
    page = c.get(f"/users/{viewer.id}/resources")
    assert page.status_code == 200 and "acme/theirs" in page.text and "reg.corp/team/api" in page.text \
        and "reg.corp/infra/redis" in page.text
    tok = _csrf(c)
    r = c.post(f"/users/{viewer.id}/resources", data={
        "csrf_token": tok, "email": "dev@corp.example", "repo": ["1", "999"], "host": [str(mine)],
        "image": ["reg.corp/team/api", "evil/unknown"]}, follow_redirects=False)
    assert r.status_code == 303
    rows = {(k, v) for k, v in db.execute(select(ResourceOwner.resource_type, ResourceOwner.resource_key)
                                          .where(ResourceOwner.user_id == viewer.id))}
    assert rows == {("repo", "1"), ("host", str(mine)), ("image", "reg.corp/team/api")}  # bilinmeyenler eklenmez
    db.expire_all()
    assert db.get(User, viewer.id).email == "dev@corp.example"
    audit = db.execute(select(AuditLog).where(AuditLog.action == "user_resources_updated")).scalar_one()
    assert audit.detail["repo_added"] == ["1"]
    # Viewer bu sayfaya giremez; gecersiz adres reddedilir.
    assert _login("v").get(f"/users/{viewer.id}/resources", follow_redirects=False).status_code in (302, 303, 401, 403)
    bad = c.post(f"/users/{viewer.id}/resources", data={"csrf_token": tok, "email": "not-an-email"})
    assert bad.status_code == 400
    # Sunucu silinince sahiplik kaydi da silinir; kullanici silinince hepsi.
    assert c.post(f"/infra/servers/{mine}/delete", data={"csrf_token": tok}, follow_redirects=False).status_code == 303
    assert db.execute(select(ResourceOwner).where(ResourceOwner.resource_type == "host")).first() is None
    assert c.post(f"/users/{viewer.id}/delete", data={"csrf_token": tok}, follow_redirects=False).status_code == 303
    assert db.execute(select(ResourceOwner)).first() is None


def test_viewer_notifications_page_shows_own_preview_and_saves_preference(db):
    mine, _theirs = _seed(db)
    viewer = _user(db, "v", email="dev@corp.example")
    _assign(db, viewer, mine)
    c = _login("v")
    page = c.get("/notifications").text
    assert 'id="my-notifications"' in page and "dev@corp.example" in page and 'id="owner-recipients"' not in page
    assert "acme/theirs" not in page and "web-theirs" not in page
    r = c.post("/notifications/me", data={"csrf_token": _csrf(c)})  # kutu isaretsiz -> kapali
    assert r.status_code == 200
    db.expire_all()
    assert db.get(User, viewer.id).notify_email is False
    _user(db, "a", "admin")
    assert 'id="owner-recipients"' in _login("a").get("/notifications").text


# --- bildirimler ---------------------------------------------------------------------------------------------


def test_recipients_for_adds_only_owners_of_the_resource():
    from core.access import AccessScope

    own = OwnerRecipient(1, "v", "v@corp.example", AccessScope(False, repo_ids=frozenset({1})))
    audience = Audience(["sec@corp.example"], [own])
    assert recipients_for(audience, KIND_REPO, 1) == ["sec@corp.example", "v@corp.example"]
    assert recipients_for(audience, KIND_REPO, 2) == ["sec@corp.example"]
    assert recipients_for(["x@corp.example"], KIND_REPO, 1) == ["x@corp.example"]
    assert bool(Audience([], [own])) and not bool(Audience([], []))


def test_owner_recipients_need_email_preference_domain_and_resources(db, monkeypatch):
    mine, _ = _seed(db)
    ok = _user(db, "ok", email="ok@corp.example")
    _assign(db, ok, mine)
    off = _user(db, "off", email="off@corp.example")
    off.notify_email = False
    _assign(db, off, mine)
    _user(db, "empty", email="empty@corp.example")  # kaynak yok
    foreign = _user(db, "foreign", email="x@other.example")
    _assign(db, foreign, mine)
    db.commit()
    assert [o.email for o in owner_recipients(db, ["corp.example"])] == ["ok@corp.example"]


def test_owner_digest_covers_only_owned_resources(db):
    mine, _ = _seed(db)
    viewer = _user(db, "v")
    _assign(db, viewer, mine)
    scope = scope_for_user(db, viewer)
    since = NOW - dt.timedelta(days=1)
    full = digest_counts(db, since, images=True, servers=True)
    own = digest_counts(db, since, images=True, servers=True, access=scope)
    assert full["repos"]["open"] == 2 and own["repos"]["open"] == 1
    assert full["servers"]["open"] == 2 and own["servers"]["open"] == 1
    assert full["images"]["open"] == 3 and own["images"]["open"] == 2
    assert [s["name"] for s in own["sources"]["repos"]] == ["acme/mine"]
    assert [s["name"] for s in own["sources"]["servers"]] == ["web-mine"]
    assert own["scanned"]["repos"]["total"] == 1 and own["owner_scope"]


def test_admin_digest_names_the_owner_of_every_resource(db):
    """Yonetici ozeti: kritik liste, kaynak satirlari ve Excel eki her kaynagin sorumlusunu yazar; sorumlusu olmayan
    kaynak "atanmamis"; sahip ozetinde ve Teams metninde sorumlu bilgisi YOKTUR."""
    from io import BytesIO

    from openpyxl import load_workbook

    from core.digest import build_digest, critical_rows
    from core.digest_report import digest_list_xlsx

    mine, theirs = _seed(db)
    alice = _user(db, "alice", email="alice@corp.example")
    alice.full_name = "Alice Yilmaz"
    _assign(db, alice, mine)  # repo 1, sunucu web-mine, imaj reg.corp/team/api (=> D_OWN, D_HOST)
    bob = _user(db, "bob", email="bob@corp.example")
    set_owned(db, bob.id, KIND_REPO, ["1"])  # repo 1'in ikinci sorumlusu
    db.commit()
    since = NOW - dt.timedelta(days=1)
    counts = digest_counts(db, since, images=True, servers=True)
    names = {key: {src: [o.username for o in owners] for src, owners in per.items()}
             for key, per in counts["owners"].items()}
    assert names["repos"] == {1: ["alice", "bob"]}  # repo 2'nin sorumlusu yok
    assert names["servers"] == {mine: ["alice"]}
    assert names["images"] == {D_OWN: ["alice"], D_HOST: ["alice"]}  # D_OTHER: baskasinin sunucusunda, sorumlusuz

    by_source = {r.source: r.owners for r in critical_rows(counts)}
    assert by_source["acme/mine"] == "Alice Yilmaz, bob" and by_source["acme/theirs"] == "atanmamış"
    assert by_source["web-mine"] == "Alice Yilmaz" and by_source["web-theirs"] == "atanmamış"

    mail = build_digest(counts, tz_name="UTC")
    critical = [ln for ln in mail["body"].splitlines() if ln.startswith("CVE-2099-")]
    assert any(ln.startswith("CVE-2099-0101 · acme/mine") and ln.endswith("· sorumlu: Alice Yilmaz, bob") for ln in critical)
    assert any(ln.startswith("CVE-2099-0202 · acme/theirs") and ln.endswith("· sorumlu: atanmamış") for ln in critical)
    lines = mail["body"].splitlines()
    assert any(ln.startswith("acme/mine: açık 1,") and ln.endswith(" · sorumlu: Alice Yilmaz, bob") for ln in lines)
    assert any(ln.startswith("acme/theirs: açık 1,") and ln.endswith(" · sorumlu: atanmamış") for ln in lines)
    assert "Sorumlusu atanmamış" in mail["body"] and "acme/theirs" in mail["body"]
    assert ">Sorumlu</th>" in mail["html"] and ">Alice Yilmaz, bob</td>" in mail["html"] and ">atanmamış</b>" in mail["html"]
    for private in ("Alice", "bob", "atanmamış", "acme/"):
        assert private not in mail["teams"]

    book = load_workbook(BytesIO(digest_list_xlsx(db, counts)))
    sheet = next(book[n] for n in book.sheetnames if n.startswith("Açık bulgular"))
    header = [c.value for c in sheet[1]]
    assert header[:5] == ["Aciliyet", "Seviye", "Kategori", "Kaynak", "CVE / Açık"]  # mevcut konumlar degismez
    assert header[-2:] == ["Sorumlu", "Sorumlu e-posta"]
    rows = {r[3]: (r[-2], r[-1]) for r in sheet.iter_rows(min_row=2, values_only=True)}
    assert rows["acme/mine"] == ("Alice Yilmaz, bob", "alice@corp.example, bob@corp.example")
    assert rows["acme/theirs"] == ("atanmamış", "-")

    own = digest_counts(db, since, images=True, servers=True, access=scope_for_user(db, alice))
    assert "owners" not in own
    own_mail = build_digest(own, tz_name="UTC")
    assert "sorumlu:" not in own_mail["body"] and ">Sorumlu</th>" not in own_mail["html"]
    own_book = load_workbook(BytesIO(digest_list_xlsx(db, own)))
    own_sheet = next(own_book[n] for n in own_book.sheetnames if n.startswith("Açık bulgular"))
    assert "Sorumlu" not in [c.value for c in own_sheet[1]]


def test_digest_owner_marks_inactive_accounts(db):
    from core.digest import owner_text

    mine, _ = _seed(db)
    gone = _user(db, "gone")
    _assign(db, gone, mine)
    gone.is_active = False
    db.commit()
    counts = digest_counts(db, NOW - dt.timedelta(days=1), images=False, servers=False)
    assert owner_text(counts, "repos", 1) == "gone (pasif)"


def test_infra_alerts_go_to_owners_only_for_their_resources(db, monkeypatch):
    mine, theirs = _seed(db)
    viewer = _user(db, "v", email="v@corp.example")
    _assign(db, viewer, mine)
    db.query(ImageFinding).update({"baseline": False})
    db.query(HostFinding).update({"baseline": False})
    db.commit()
    box = []
    monkeypatch.setattr(infra_notifications, "send_email", lambda smtp, to, subject, body, html=None: box.append((to, body)))
    smtp = SmtpSettings("smtp.corp.example", 25, False, "scanner@corp.example")
    audience = Audience(["sec@corp.example"], owner_recipients(db, ["corp.example"]))
    notify_infra(db, smtp, audience, None, "https://panel.corp.example")
    db.commit()
    by = {to: body for to, body in box}
    assert set(by) == {"sec@corp.example", "v@corp.example"}
    assert "CVE-2099-0404" in by["sec@corp.example"] and "CVE-2099-0707" in by["sec@corp.example"]
    assert "CVE-2099-0303" in by["v@corp.example"] and "CVE-2099-0505" in by["v@corp.example"] \
        and "CVE-2099-0606" in by["v@corp.example"]
    assert "CVE-2099-0404" not in by["v@corp.example"] and "CVE-2099-0707" not in by["v@corp.example"]


def test_daily_digest_sends_a_scoped_digest_to_each_owner(db, monkeypatch):
    from core import notifications
    from orchestrator import main as orchestrator_main

    mine, _ = _seed(db)
    viewer = _user(db, "v", email="v@corp.example")
    _assign(db, viewer, mine)
    mails = []
    monkeypatch.setattr(notifications, "send_email",
                        lambda smtp, to, subject, body, attachments=None, html=None: mails.append((to, body)))
    for name, value in (("image_scan_enabled", True), ("host_scan_enabled", True)):
        monkeypatch.setattr(orchestrator_main.settings, name, value)
    smtp = SmtpSettings("smtp.corp.example", 25, False, "scanner@corp.example")
    audience = Audience(["sec@corp.example"], owner_recipients(db, ["corp.example"]))
    orchestrator_main._send_daily_digest(db, smtp, audience, None)
    db.commit()
    by = dict(mails)
    assert set(by) == {"sec@corp.example", "v@corp.example"}
    assert "acme/theirs" in by["sec@corp.example"]
    assert "acme/mine" in by["v@corp.example"] and "acme/theirs" not in by["v@corp.example"]
    assert "web-theirs" not in by["v@corp.example"] and "sorumlu olduğunuz kaynaklar" in by["v@corp.example"]

def test_asset_lists_display_all_assignees_for_visible_resources(db):
    mine, theirs = _seed(db)
    one = _user(db, "owner-one")
    two = _user(db, "owner-two")
    other = _user(db, "owner-other")
    _assign(db, one, mine)
    _assign(db, two, mine)
    set_owned(db, other.id, KIND_REPO, ["2"])
    set_owned(db, other.id, KIND_HOST, [str(theirs)])
    db.commit()
    viewer = _login("owner-one")
    for path in ("/repositories", "/infra/servers", "/infra/images"):
        page = viewer.get(path)
        assert page.status_code == 200
        assert "<th>Sorumlular</th>" in page.text
        assert "owner-one, owner-two" in page.text and "owner-other" not in page.text
    assert "<th>HEAD SHA</th>" not in viewer.get("/repositories").text
    assert ">3. parti paket</th>" not in viewer.get("/infra/servers").text


def test_directory_respects_resource_scope_and_profile_privacy(db):
    from core.models import RepoContributor
    admin = _user(db, "admin", "admin")
    alice = _user(db, "alice")
    bob = _user(db, "bob", email="bob@corp.example")
    bob.github_login = "Bob-Dev"
    mine, other = _seed(db)
    _assign(db, alice, mine)
    set_owned(db, bob.id, KIND_REPO, ["1", "2"])
    set_owned(db, bob.id, KIND_HOST, [str(other)])
    set_owned(db, bob.id, KIND_IMAGE, ["reg.corp/team/api"])
    db.add_all([RepoContributor(repo_id=1, login="bob-dev", contributions=1),
                RepoContributor(repo_id=2, login="BOB-dev", contributions=42)])
    db.commit()
    client = _login(alice.username)
    directory = client.get("/users").text
    path = f"/users/{bob.id}/profile"
    assert path in directory and "bob@corp.example" not in directory and "new-user" not in directory
    page = client.get(path).text
    assert "acme/mine" in page and "1 commit" in page and "Bob-Dev" in page
    assert "web-theirs" in page and "acme/theirs" in page and "reg.corp/team/api" in page
    assert page.index("42 commit") < page.index("1 commit")
    for private in ("bob@corp.example", "current_password", 'href="/findings?repo=',
                    'href="/infra/host-findings?host=', 'href="/infra/findings?image='):
        assert private not in page
    assert client.get(f"/users/{admin.id}/resources").status_code == 403
    assert client.get("/users/9999999/profile").status_code == 404
    page = _login("admin").get(path).text
    assert "bob@corp.example" in page and "web-theirs" in page
    assert 'href="/findings?repo=2' in page and 'href="/infra/host-findings?host=' in page
    assert page.index("42 commit") < page.index("1 commit")


def test_profile_upload_password_and_session_revocation(db):
    from io import BytesIO
    from PIL import Image
    person = _user(db, "tester")
    client, other = _login("tester"), _login("tester")
    data = {"csrf_token": _csrf(client), "full_name": "Ada Yılmaz", "email": "ada@corp.example",
            "github_login": "unverified", "role": "admin"}
    assert client.get("/profile").status_code == 200
    assert client.post("/profile", data={"full_name": "no csrf"}).status_code == 403
    assert client.post("/profile", data=data, files={"photo": ("file.png", b"invalid")}).status_code == 400
    db.refresh(person)
    assert person.full_name is None
    image = BytesIO()
    Image.new("RGB", (180, 320)).save(image, "PNG")
    response = client.post("/profile", data=data, files={"photo": ("ok.png", image.getvalue(), "image/png")})
    assert response.status_code == 200 and "Ada Yılmaz" in response.text
    db.refresh(person)
    assert person.role == "viewer" and not person.github_login
    path = f"/users/{person.id}/avatar"
    photo = client.get(path)
    assert photo.headers["content-type"] == "image/jpeg" and Image.open(BytesIO(photo.content)).size == (192, 192)
    assert TestClient(app).get(path, follow_redirects=False).status_code != 200
    large_path = path + "?large=1"
    assert TestClient(app).get(large_path, follow_redirects=False).status_code != 200
    assert Image.open(BytesIO(client.get(large_path).content)).size == (180, 320)
    _user(db, "observer")
    viewer = _login("observer")
    # Buyutme yalniz kullanicinin kendi profil sayfasinda; listede/menude kucuk resim, buyutme baglantisi yok.
    assert large_path in viewer.get(f"/users/{person.id}/profile").text
    listing = viewer.get("/users").text
    assert large_path not in listing and f"{path}?v=" in listing and "avatar-zoom" not in listing
    assert viewer.get(large_path).content == client.get(large_path).content
    # The pre-0023 thumbnail remains usable without a stored large photo.
    person.avatar_large = None
    db.commit()
    assert viewer.get(large_path).content == photo.content
    assert client.post("/profile", data={**data, "remove_photo": "true"}).status_code == 200
    assert client.get(path).status_code == 404
    assert viewer.get(large_path).status_code == 404
    new = "New-Profile-Pass2026!"
    fields = {"current_password": PASSWORD, "new_password": new, "confirmation": new, "csrf_token": data["csrf_token"]}
    for bad in ({"current_password": "bad"}, {"confirmation": "wrong"}, {"new_password": "x", "confirmation": "x"}):
        r = client.post("/profile/password", data={**fields, **bad})
        assert r.status_code == 400 and new not in r.text
    assert client.post("/profile/password", data=fields).status_code == 200
    db.refresh(person)
    assert auth.verify_password(new, person.password_hash)
    assert client.get("/profile").status_code == 200
    assert other.get("/profile", follow_redirects=False).status_code != 200


def test_resource_picker_and_assignment_sections(db):
    from core.models import RepoContributor
    _user(db, "admin", "admin")
    a, z = _user(db, "alice"), _user(db, "zeynep")
    a.github_login, z.github_login = "Alice", "Zeynep"
    mine, _ = _seed(db)
    db.add_all([RepoContributor(repo_id=1, login=login, contributions=n)
                for login, n in (("zeynep", 45), ("alice", 1), ("unmatched", 4))])
    db.commit()
    client = _login("admin")
    assert "unmatched" in client.get("/users").text
    repos = client.get("/owners").text
    assert "min_commits" not in repos and 'value="off"' not in repos and 'id="owner-mapping"' not in repos
    html = client.get("/users/resource-owners?resource=repo:1").text.split("owner-selection")[-1]
    modal = client.get("/users/resource-owners?resource=repo:1", headers={"X-Owner-Picker": "1"})
    assert modal.status_code == 200 and "owner-selection" in modal.text and "<aside" not in modal.text
    assert html.index("45 commit") < html.index("1 commit") < html.index("0 commit")
    for kind, key, label in (("host", str(mine), "web-mine"), ("image", "reg.corp/team/api", "reg.corp/team/api")):
        url = "/owners?kind=" + kind
        assert label in client.get(url).text
        form = {"resource": f"{kind}:{key}", "user_id": [a.id, z.id], "csrf_token": _csrf(client), "return_to": url}
        r = client.post("/users/resource-owners", data=form)
        assert r.status_code == 200 and "alice, zeynep" in r.text
        assert "commit" not in client.get("/users/resource-owners", params={"resource": form["resource"]}).text.split("owner-selection")[-1]


def test_active_navigation_after_settings_posts(db):
    _user(db, "admin", "admin")
    c = _login("admin")
    for path, section, values in (("viewer-trigger", "schedule", {"max_per_hour": 2}),
                                  ("viewer-trigger", "schedule", {"max_per_hour": 0}),
                                  ("panel-url", "notifications", {}), ("panel-url", "notifications", {"panel_url": "invalid"})):
        r = c.post("/settings/" + path, data={"csrf_token": _csrf(c), **values})
        assert f'href="/{section}" class="active"' in r.text and 'href="/settings" class="active"' not in r.text
        assert r.text.count('aria-current="page"') == 1


def test_admin_diagnostic_exports_and_retention(db, tmp_path, monkeypatch):
    from core import diagnostics

    monkeypatch.setenv("DIAGNOSTICS_DIR", str(tmp_path))
    diagnostics.record("app", "ERROR", "request_exception")
    _user(db, "admin", "admin")
    _user(db, "observer")
    admin, viewer = _login("admin"), _login("observer")
    assert 'id="diagnostics"' in admin.get("/health").text
    assert 'id="diagnostics"' not in viewer.get("/health").text
    for endpoint in ("retention", "download"):
        path = "/health/logs/" + endpoint
        assert viewer.post(path, data={"csrf_token": _csrf(viewer), "days": 7}).status_code == 403
        assert admin.post(path, data={"days": 7}).status_code == 403
    token = _csrf(admin)
    assert admin.post("/health/logs/retention", data={"csrf_token": token, "days": 200}).status_code == 422
    r = admin.post("/health/logs/retention", data={"csrf_token": token, "days": 7})
    assert r.status_code == 200 and diagnostics.snapshot()["retention_days"] == 7
    for fmt in ("json", "txt", "csv", "html"):
        r = admin.post("/health/logs/download", data={"csrf_token": token, "fmt": fmt, "hours": 24})
        if fmt == "html":
            assert r.status_code == 422
            continue
        assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
        assert r.headers["content-disposition"].endswith("." + fmt + '"')
        assert 'filename="stackguard-' in r.headers["content-disposition"]
        assert fmt != "txt" or r.text.startswith("StackGuard | UTC")
        assert "request_exception" in r.text and "repo_jobs" in r.text
        assert "observer" not in r.text and "admin" not in r.text and token not in r.text
        if fmt == "json":
            assert "failed_hosts" not in r.json()["health"]
            assert r.json()["retention_days"] == 7
    assert db.query(AuditLog).filter_by(action="diagnostics_exported").count() == 3
    assert db.query(AuditLog).filter_by(action="diagnostics_retention_changed").count() == 1


def test_asset_deletion_cleans_panel_data_and_checks_permissions(db):
    from core.models import FindingEvent, FindingSource, ImageFindingEvent, Job, RepoContributor, SecretFindingEvent

    mine, theirs = _seed(db)
    admin = _user(db, "operator", "admin")
    viewer = _user(db, "observer")
    set_owned(db, viewer.id, KIND_REPO, ["1", "2"])
    set_owned(db, viewer.id, KIND_HOST, [str(mine), str(theirs)])
    set_owned(db, viewer.id, KIND_IMAGE, ["reg.corp/team/api"])
    db.add(RepoContributor(repo_id=1, login="example", contributions=10))
    job = Job(repo_id=1, job_type="repo_check", status="running", idempotency_key="remove-demo")
    db.add(job)
    finding = db.scalar(select(Finding).where(Finding.repo_id == 1))
    secret = db.scalar(select(SecretFinding).where(SecretFinding.repo_id == 1))
    img_finding = db.scalar(select(ImageFinding).where(ImageFinding.image_digest == D_OWN))
    db.add_all([
        FindingEvent(finding_id=finding.id, event_type="created"),
        SecretFindingEvent(secret_finding_id=secret.id, event_type="created"),
        ImageFindingEvent(finding_id=img_finding.id, event_type="created"),
    ])
    run = ScanRun(repo_id=1, run_type="extraction", status="success", started_at=NOW)
    image_run = ScanRun(run_type="image_scan", status="success", started_at=NOW, details={"digest": D_OWN})
    db.add_all([run, image_run])
    db.flush()
    db.add(FindingSource(finding_id=finding.id, scan_run_id=run.id, raw_vulnerability_id="demo"))
    finding_id, secret_id, img_finding_id = finding.id, secret.id, img_finding.id
    run_id, image_run_id = run.id, image_run.id
    db.commit()

    root, guest = _login(admin.username), _login(viewer.username)
    paths = ("/repositories/1/delete", f"/infra/servers/{mine}/delete", f"/infra/images/{D_OWN}/delete")
    for path in paths:
        assert guest.post(path, data={"csrf_token": _csrf(guest)}).status_code == 403
        assert root.post(path).status_code == 403

    csrf = _csrf(root)
    blocked = root.post(paths[0], data={"csrf_token": csrf}, follow_redirects=False)
    assert blocked.headers["location"] == "/repositories?delete_busy=1"
    assert db.get(Repository, 1) is not None
    job.status = "done"
    db.commit()
    for path in paths:
        assert root.post(path, data={"csrf_token": csrf}, follow_redirects=False).status_code == 303
        assert root.post(path, data={"csrf_token": csrf}, follow_redirects=False).status_code == 404
    db.expire_all()

    assert db.get(Repository, 1) is None
    assert db.get(Repository, 2) is not None
    assert db.get(Host, mine) is None and db.get(Host, theirs) is not None
    assert db.get(Image, D_OWN) is None and db.get(Image, D_OTHER) is not None
    assert db.get(Finding, finding_id) is None
    assert db.get(SecretFinding, secret_id) is None
    assert db.get(ImageFinding, img_finding_id) is None
    assert db.get(ScanRun, run_id) is None and db.get(ScanRun, image_run_id) is None
    assert db.scalar(select(FindingEvent).filter_by(finding_id=finding_id)) is None
    assert db.scalar(select(SecretFindingEvent).filter_by(secret_finding_id=secret_id)) is None
    assert db.scalar(select(ImageFindingEvent).filter_by(finding_id=img_finding_id)) is None
    assert db.scalar(select(FindingSource).filter_by(finding_id=finding_id)) is None
    assert db.scalar(select(RepoContributor).filter_by(repo_id=1)) is None
    ref = db.scalar(select(RepoImageRef).filter_by(repo_id=2))
    assert ref.image_name and ref.platform_digest is None and ref.digest is None
    owners = list(db.scalars(select(ResourceOwner).filter_by(user_id=viewer.id)))
    assert {(o.resource_type, o.resource_key) for o in owners} == {
        ("repo", "2"), ("host", str(theirs)), ("image", "reg.corp/team/api")
    }
    assert {"repository_deleted", "host_deleted", "image_deleted"} <= set(db.scalars(select(AuditLog.action)))


def test_blast_pages_keep_totals_and_visibility(db):
    mine, _ = _seed(db)
    _user(db, "manager", "admin")
    _assign(db, _user(db, "member"), mine)
    manager, member = _login("manager"), _login("member")
    for i in range(501):
        f = _finding(1 if i < 500 else 2, f"CVE-2098-{i+1000}")
        f.package_name = "sample-pkg"
        db.add(f)
        if i >= 498:
            db.commit()
            response = manager.get("/blast-radius?q=sample-pkg&repo_page=6")
            assert response.context["repo_page"].total == i + 1
            assert response.context["repo_count"] == (2 if i == 500 else 1)
    assert len(response.context["results"]) == 1
    assert "acme/theirs" in response.text and "return_to=%2Fblast-radius" in response.text
    restricted = member.get("/blast-radius?q=sample-pkg&repo_page=6")
    assert restricted.context["repo_page"].total == 500 and restricted.context["repo_count"] == 1
    assert "acme/theirs" not in restricted.text


def test_image_inventory_and_container_last_page(db):
    mine, _ = _seed(db)
    _user(db, "manager", "admin")
    for index in range(500):
        digest = "sha256:" + f"{index:064x}"
        db.add(Image(digest=digest, status="ready", scan_excluded=index % 2 == 0))
        db.add(ImageInstance(host_id=mine, container_name=f"test-{index:03d}", runtime="docker",
                             image_ref=f"reg.corp/team/test-{index}:1", image_id=digest,
                             platform_digest=digest, origin="registry_verified", running=True))
    db.commit()
    client = _login("manager")
    inventory = client.get("/infra/images?image_page=6").context
    assert "scope" not in client.get("/schedule?image_page=6").context
    assert inventory["images_total"] == 503
    assert inventory["images_excluded"] == 250
    assert len(inventory["images"]) == 3
    filtered = client.get("/infra/images?image_q=test-498&running=yes&image_state=excluded").context
    assert filtered["image_page"].total == 1
    server = client.get(f"/infra/servers/{mine}?container_page=6")
    assert server.context["container_page"].total == 501 and "test-499" in server.text


def test_panel_decision_requires_intent_and_keeps_invalid_input(db):
    from core.models import HostFindingEvent

    _seed(db)
    _user(db, "manager", "admin")
    client = _login("manager")
    token = _csrf(client)
    finding = db.scalar(select(Finding))
    finding.lifecycle_status = "RESOLVED"
    db.commit()
    html = client.get(f"/findings/{finding.id}?return_to=%2Fanalytics%2Frepos").text
    assert 'href="/analytics/repos"' in html and '<option value="">Yeni durum seçin</option>' in html
    assert 'value="ACCEPTED_RISK" selected' not in html
    external = client.get(f"/findings/{finding.id}?return_to=https://example.org").text
    assert 'class="back-link" href="/findings"' in external
    host_id = db.scalar(select(HostFinding.id))
    url = f"/infra/host-findings/{host_id}/status"
    data = {"csrf_token": token, "new_status": "FALSE_POSITIVE", "reason": "  "}
    response = client.post(url, data=data, headers={"accept": "text/html"})
    assert response.status_code == 400 and 'value="FALSE_POSITIVE" selected' in response.text
    assert 'aria-invalid="true"' in response.text
    assert "detail" in client.post(url, data=data).json()
    for _ in range(2):
        assert client.post(url, data={**data, "reason": "test"}, follow_redirects=False).status_code == 303
    assert len(db.scalars(select(HostFindingEvent).where(HostFindingEvent.finding_id == host_id)).all()) == 1


def test_expiry_requires_a_valid_duration_or_explicit_opt_out(db):
    _user(db, "member")
    client = _login("member")
    data = {"name": "test", "validity": "limited", "csrf_token": _csrf(client)}
    for value in ("", "0", "-2", "1.5", "abc", "999999999999999999"):
        response = client.post("/tokens", data={**data, "expires_in_days": value}, headers={"accept": "text/html"})
        assert response.status_code == 400 and 'id="duration-error"' in response.text and 'value="test"' in response.text
    assert db.scalar(select(ApiToken)) is None
    assert client.post("/tokens", data={**data, "expires_in_days": "1"}).status_code == 200
    assert client.post("/tokens", data={**data, "validity": "unlimited"}).status_code == 200
    first, second = db.scalars(select(ApiToken).order_by(ApiToken.id)).all()
    assert first.expires_at > NOW and second.expires_at is None


def test_history_audit_and_secret_filters_match_downloads(db):
    _seed(db)
    _user(db, "manager", "admin")
    client = _login("manager")
    page = client.get("/scan-history?q=web-mine&status=success")
    assert page.context["total"] == 1 and "web-theirs" not in page.text
    filters = "?actor=manager&action=login_success"
    assert [row.action for row in client.get("/audit-log" + filters).context["entries"]] == ["login_success"]
    assert not client.get("/audit-log?actor=nobody").context["entries"]
    assert "login_success" in client.get("/audit-log/export.csv" + filters).text
    assert "login_success" not in client.get("/audit-log/export.csv?actor=nobody").text
    for path in ("/secrets", "/secrets/export.csv"):
        page = client.get(path + "?q=mine.env")
        assert "mine.env" in page.text and "theirs.env" not in page.text


def test_user_identity_and_assignment_forms_save_independently(db):
    mine, _ = _seed(db)
    _user(db, "manager", "admin")
    member = _user(db, "member")
    _assign(db, member, mine)
    client = _login("manager")
    url = f"/users/{member.id}/resources"
    csrf = _csrf(client)
    response = client.post(url, data={"section": "profile", "github_login": "demo", "csrf_token": csrf})
    assert response.status_code == 200
    db.refresh(member)
    assert member.github_login == "demo" and scope_for_user(db, member).can_repo(1)
    response = client.post(url, data={"section": "assignments", "repo": "2", "csrf_token": csrf})
    assert response.status_code == 200
    db.refresh(member)
    scope = scope_for_user(db, member)
    assert member.github_login == "demo" and scope.can_repo(2) and not scope.can_repo(1)


def test_inventory_summary_pagination_and_filtered_access(db):
    _user(db, "admin", "admin")
    viewer = _user(db, "viewer")
    mine, _ = _seed(db)
    _assign(db, viewer, mine)
    db.add(Image(digest="sha256:" + "4" * 64, status="pending"))
    for i in range(3, 101):
        db.add(Repository(github_repo_id=i, full_name=f"extra/repo-{i:03}", owner="extra",
                          name=f"repo-{i:03}", default_branch="main", visibility="private"))
    db.commit()
    admin = _login("admin")
    dashboard = admin.get("/")
    assert dashboard.context["images"]["images"] == admin.get("/infra/images").context["images_total"] == 4
    assert dashboard.context["images"]["scanned"] == 3
    assert "Repo bağla" not in dashboard.text.split('id="summary-images"')[1].split("</section>")[0]
    first = admin.get("/repositories").context
    assert len(first["repos"]) == 25 and first["repo_page"].total == 100
    assert len(admin.get("/repositories?size=100").context["repos"]) == 100
    last = admin.get("/repositories?q=EXTRA&page=99").context
    assert last["repo_page"].number == 4 and len(last["repos"]) == 23
    assert admin.get("/repositories?q=%25").context["repo_page"].total == 0
    other = _login("viewer")
    assert other.get("/repositories?q=extra").context["repo_page"].total == 0
    assert other.get("/").context["images"]["images"] == 2
    for path in ("/repositories", "/infra/servers", "/infra/images"):
        page = admin.get(path).text
        assert '<div class="asset-toolbar" hidden>' in page
        assert page.count("data-asset-start") == page.count("data-asset-select") > 0
        assert 'class="asset-check" hidden' in page
        viewer_page = other.get(path).text
        for marker in ("data-asset-select", "data-asset-start", 'id="asset-bulk"'):
            assert marker not in viewer_page


def test_atomic_bulk_assets_and_authorization(db):
    from core.access import owned_keys
    from core.models import Job

    admin = _user(db, "admin", "admin")
    person = _user(db, "person")
    inactive = _user(db, "inactive")
    inactive.is_active = False
    mine, theirs = _seed(db)
    _assign(db, admin, mine)
    client = _login("admin")
    viewer = _login("person")
    payload = {"action": "delete", "keys": ["1", "2"], "confirm_delete": "yes"}
    assert client.post("/assets/repo/bulk", data=payload).status_code == 403
    assert viewer.post("/assets/repo/bulk", data={**payload, "csrf_token": _csrf(viewer)}).status_code == 403
    csrf = _csrf(client)

    def apply(kind, keys, action, **params):
        response = client.post(f"/assets/{kind}/bulk", data={
            "csrf_token": csrf, "keys": keys, "action": action, **params,
        }, follow_redirects=False)
        assert response.status_code == 303
        db.expire_all()
        if "bulk_count" in response.headers["location"]:
            assert "flash-ok" in client.get(response.headers["location"]).text
        return response.headers["location"]

    repos = ["1", "2"]
    hosts = [str(mine), str(theirs)]
    images = [D_OWN, D_HOST]
    names = ["reg.corp/team/api", "reg.corp/infra/redis"]
    assert "bulk_error" in apply("repo", repos, "delete")
    assert "bulk_error" in apply("repo", ["1", "9999"], "delete", confirm_delete="yes")
    assert "bulk_error" in apply("repo", repos, "assign", owner_id=inactive.id)
    assert "bulk_error" in apply("image", images, "assign", owner_id=person.id, image_names=names[::-1])
    assert not any(owned_keys(db, person.id).values())
    for kind, keys in (("repo", repos), ("host", hosts), ("image", images)):
        extra = {"image_names": names} if kind == "image" else {}
        assert "bulk_count=2" in apply(kind, keys, "assign", owner_id=person.id, **extra)
        assert owned_keys(db, person.id)[kind] == set(names if kind == "image" else keys)
        assert len(owned_keys(db, admin.id)[kind]) == 1
        assert "bulk_error" in apply(kind, keys, "exclude", reason="  ")
        assert "bulk_count=2" in apply(kind, keys, "exclude", reason="Testing")
        model = {"repo": Repository, "host": Host, "image": Image}[kind]
        assets = [db.get(model, k if kind == "image" else int(k)) for k in keys]
        assert all(not a.enabled if kind == "host" else a.scan_excluded for a in assets)
        assert "bulk_count=2" in apply(kind, keys, "include")
        assert all(a.enabled if kind == "host" else not a.scan_excluded for a in assets)

    job = Job(repo_id=2, job_type="repo_check", status="running", idempotency_key="bulk-busy")
    db.add(job)
    db.commit()
    assert "bulk_error=busy" in apply("repo", repos, "delete", confirm_delete="yes")
    assert db.get(Repository, 1) and db.get(Repository, 2)
    assert db.scalar(select(Finding).where(Finding.repo_id == 1))
    assert not db.scalar(select(AuditLog).where(AuditLog.action == "repository_deleted"))
    job.status = "done"
    db.commit()
    for kind, keys in (("repo", repos), ("host", hosts), ("image", images)):
        assert "bulk_count=2" in apply(kind, keys, "delete", confirm_delete="yes")
    assert not db.scalar(select(Repository)) and not db.scalar(select(Host))
    assert db.get(Image, D_OTHER) and not db.get(Image, D_HOST) and not db.get(Image, D_OWN)
