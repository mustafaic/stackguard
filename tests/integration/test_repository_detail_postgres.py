"""Repo detay sayfasi (/repositories/{id}): liste satirindan acilir, yalniz bu reponun verisini gosterir, islemler ve
acilan kayitlar ayni sayfaya doner. Gercek Postgres gerekir."""

from __future__ import annotations

import datetime as dt
import html
import os
import re
import sys
from pathlib import Path
from urllib.parse import quote, urlencode

import pytest
from sqlalchemy import create_engine, event, select, text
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
    from core.access import KIND_REPO, set_owned
    from core.models import (
        ComponentSnapshot, Finding, GithubConnection, Image, Job, ManifestDependency, RepoCredential, RepoImageRef,
        Repository, ScanRun, ScanTrigger, SecretFinding, User,
    )
    from core.settings_store import VIEWER_TRIGGER_KEY, set_setting

PASSWORD = "Str0ng!Passw0rd#2026"
DAY = dt.datetime(2026, 12, 10, 9, 0, tzinfo=dt.timezone.utc)
KNOWN = "sha256:" + "a" * 64
UNKNOWN = "sha256:" + "b" * 64
HTML = {"accept": "text/html"}


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for table in ("jobs", "secret_finding_events", "secret_findings", "finding_events", "finding_sources", "findings",
                      "component_snapshots", "manifest_dependencies", "repo_image_refs", "image_findings", "images",
                      "scan_runs", "scan_triggers", "repo_credentials", "resource_owners", "api_tokens", "audit_log",
                      "sessions", "users", "repositories", "github_connections", "settings"):
            conn.execute(text(f"DELETE FROM {table}"))
    yield


@pytest.fixture()
def db(engine):
    s = sessionmaker(bind=engine, future=True, expire_on_commit=False)()
    yield s
    s.close()


def _login(db, name="admin", role="admin", repos=()):
    user = User(username=name, password_hash=auth.hash_password(PASSWORD), role=role, is_active=True)
    db.add(user)
    db.flush()
    if repos:
        set_owned(db, user.id, KIND_REPO, [str(r) for r in repos])
    db.commit()
    client = TestClient(app)
    client.get("/login")
    client.post("/login", data={"username": name, "password": PASSWORD, "csrf_token": client.cookies.get(CSRF_COOKIE_NAME)})
    assert client.get("/repositories", follow_redirects=False).status_code == 200
    return client


def _post(client, path, **data):
    return client.post(path, data={"csrf_token": client.cookies.get(CSRF_COOKIE_NAME), **data}, follow_redirects=False)


def _repo(rid, name, **kw):
    return Repository(github_repo_id=rid, full_name=f"acme/{name}", owner="acme", name=name, default_branch="main",
                      visibility="private", **kw)


def _finding(rid, vuln, score=9.1, **kw):
    values = {"lockfile_path": "package-lock.json", "package_name": f"pkg-{vuln}", "fix_status": "PATCH_AVAILABLE",
              "fix_version": "2.0.0", "lifecycle_status": "OPEN", **kw}
    return Finding(repo_id=rid, ecosystem="npm", version="1.0.0", purl=f"pkg:npm/{vuln}@1", aliases=[],
                   canonical_vulnerability_id=vuln, verification_status="VERIFIED", severity_cvss_score=score, **values)


def _secret(rid, path, tag, **kw):
    return SecretFinding(repo_id=rid, rule_id="generic-api-key", file_path=path, secret_content_hash="hash" + tag * 60,
                         custom_fingerprint="finger" + tag * 58, gitleaks_fingerprint="leak" + tag * 60, **kw)


def _component(rid, path, name, ref="@default", current=True, ecosystem="npm"):
    return ComponentSnapshot(repo_id=rid, lockfile_path=path, ref=ref, lockfile_blob_sha="s", scan_run_id=1,
                             ecosystem=ecosystem, name=name, version="1", is_current=current)


def _image_ref(rid, path, name, **kw):
    return RepoImageRef(repo_id=rid, path=path, blob_sha="s", kind="dockerfile", line_no=3, raw_ref=name, image_name=name,
                        **{"status": "resolved", **kw})


def _check(db, rid, at, secret="success"):
    runs = [ScanRun(run_type="extraction", repo_id=rid, status="success", started_at=at, details={"trigger_reason": "manual"}),
            ScanRun(run_type="immediate_match", repo_id=rid, status="success", started_at=at, lockfile_path="package-lock.json",
                    details={"trigger_reason": "manual", "created": 2, "resolved": 1})]
    db.add_all(runs)
    db.flush()
    db.add(ScanRun(run_type="secret_scan", repo_id=rid, status=secret, started_at=at + dt.timedelta(seconds=30),
                   details={"trigger_reason": "manual", "created": 1}))
    db.flush()
    return runs[0].id


def _seed(db):
    """1 = kendi repomuz, 2 = baskasinin: her tabloda ikisinin de kaydi var."""
    db.add_all([_repo(1, "mine", last_seen_sha="c" * 40), _repo(2, "theirs"), _repo(3, "empty")])
    for rid, name in ((1, "mine"), (2, "theirs")):
        db.add_all([
            _finding(rid, f"CVE-{name}-1"), _secret(rid, f"src/{name}.env", str(rid)),
            _component(rid, f"{name}/package-lock.json", "a"), _component(rid, f"{name}/package-lock.json", "b"),
            _image_ref(rid, f"{name}/Dockerfile", f"reg.corp/{name}:1", digest=KNOWN if rid == 1 else UNKNOWN),
        ])
    db.add(Image(digest=KNOWN, status="ready"))
    runs = {rid: _check(db, rid, DAY + dt.timedelta(hours=rid)) for rid in (1, 2)}
    db.commit()
    return runs


def test_row_opens_detail_for_admin_and_owner_only(db):
    _seed(db)
    anonymous = TestClient(app).get("/repositories/1", headers=HTML, follow_redirects=False)
    assert anonymous.status_code == 303 and anonymous.headers["location"] == "/login?next=%2Frepositories%2F1"
    admin, viewer = _login(db), _login(db, "viewer", "viewer", repos=(1,))
    for client in (admin, viewer):
        listing = client.get("/repositories").text
        assert 'class="row-link" data-href="/repositories/1"' in listing
        assert '<a class="row-link-target" href="/repositories/1">acme/mine</a>' in listing
        assert 'href="/findings?repo=1&amp;view=all"' in listing
        page = client.get("/repositories/1")
        assert page.status_code == 200 and "<h1>acme/mine</h1>" in page.text
        # Goruntuleyicinin menusunde "Tum varliklar" yok; varlik sayfasinda "Bana atananlar" etkin (2026-12-25).
        if client is admin:
            assert 'href="/repositories" class="active"' in page.text
        else:
            assert re.search(r'href="/my-resources"[^>]*class="active"', page.text)
    assert 'data-href="/repositories/2"' not in viewer.get("/repositories").text
    assert admin.get("/repositories/2").status_code == 200
    # Yetkisiz, bilinmeyen ve BigInteger'a sigmayan kimlik ayirt edilemez.
    answers = [viewer.get(f"/repositories/{rid}") for rid in (2, 999, 2**63, 10**40)]
    assert {a.status_code for a in answers} == {404} and len({a.text for a in answers}) == 1
    error = viewer.get("/repositories/2", headers=HTML)
    assert error.status_code == 404 and 'href="/repositories">Listeye dön' in error.text and "theirs" not in error.text


def test_detail_does_not_shadow_connection_and_post_routes(db):
    _seed(db)
    conn = GithubConnection(name="acme", encrypted_token="x", status="active", created_by_user_id=1)
    db.add(conn)
    db.commit()
    admin = _login(db)
    page = admin.get(f"/repositories/connections/{conn.id}")
    assert page.status_code == 200 and "acme" in page.text
    assert admin.get("/repositories/add").status_code == 422
    assert admin.get("/repositories/" + "9" * 5000).status_code == 422
    assert _post(admin, "/repositories/1/exclude", reason="x").headers["location"] == "/repositories"


def test_viewer_sees_no_admin_actions_and_trigger_only_when_allowed(db):
    _seed(db)
    admin, viewer = _login(db), _login(db, "viewer", "viewer", repos=(1,))
    page = admin.get("/repositories/1").text
    for action in ("trigger", "exclude", "delete"):
        assert f'action="/repositories/1/{action}"' in page
    assert "/users/resource-owners?resource=repo:1" in page and "remove-credential" not in page
    page = viewer.get("/repositories/1").text
    assert 'method="post" action="/repositories/' not in page and "/users/resource-owners" not in page
    assert "/remediation-brief.md?source=repo&amp;repo=1" in page
    set_setting(db, VIEWER_TRIGGER_KEY, {"enabled": True, "max_per_hour": 5})
    db.commit()
    page = viewer.get("/repositories/1").text
    assert 'action="/repositories/1/trigger"' in page and "/exclude" not in page and "/delete" not in page
    assert _post(viewer, "/repositories/1/remove-credential", next="/repositories/1").status_code == 403


def test_findings_filter_sort_paginate_and_count(db):
    _seed(db)
    db.add_all([_finding(1, f"CVE-bulk-{n:03d}", 5.0, package_name=f"bulk-{n:03d}", fix_status="NO_FIX_YET",
                         lockfile_path="web/yarn.lock") for n in range(120)])
    db.add_all([_finding(1, "CVE-blocked", 8.0, fix_status="CONSTRAINT_BLOCKED", ref="heads/release",
                         lockfile_path="a/pom.lock"),
                _finding(1, "CVE-closed", 9.9, lifecycle_status="RESOLVED")])
    db.commit()
    client = _login(db)
    default = client.get("/repositories/1")
    assert default.context["filters"].counts == {"actionable": 1, "risk": 2, "all": 122}
    assert "CVE-mine-1" in default.text and "CVE-bulk-000" not in default.text and "CVE-closed" not in default.text
    assert "hidden-findings-note" in default.text
    everything = client.get("/repositories/1?view=all&sort=package&dir=asc")
    assert everything.context["total"] == 122 and [f.package_name for f in everything.context["findings"]][:2] == ["bulk-000", "bulk-001"]
    assert "page=2" in everything.text
    second = client.get("/repositories/1?view=all&sort=package&dir=asc&page=2").context
    assert len(second["findings"]) == 22 and second["findings"][0].package_name == "bulk-100"
    assert client.get("/repositories/1?view=all&page=999").context["page"] == 2
    by_file = client.get("/repositories/1?view=all&sort=file&dir=asc")
    assert by_file.context["findings"][0].lockfile_path == "a/pom.lock"
    assert 'title="Varsayılan dal dışı ref">heads/release</span>' in by_file.text and 'aria-sort="ascending"' in by_file.text
    # SCA'ya ozgu yama durumlari da filtrelenir; arama kutusu ve gizli gorunum ayni sayfaya doner.
    blocked = client.get("/repositories/1?fix=CONSTRAINT_BLOCKED")
    assert [f.canonical_vulnerability_id for f in blocked.context["findings"]] == ["CVE-blocked"]
    assert 'action="/repositories/1#findings"' in blocked.text
    assert client.get("/repositories/1?q=CVE-theirs-1").context["total"] == 0


def test_only_this_repository_is_shown(db):
    runs = _seed(db)
    for client in (_login(db), _login(db, "viewer", "viewer", repos=(1, 3))):
        response = client.get("/repositories/1?view=all")
        page = response.text
        for own in ("CVE-mine-1", "src/mine.env", "mine/package-lock.json", "mine/Dockerfile:3", f"/scan-history/{runs[1]}?"):
            assert own in page, own
        assert "theirs" not in page and f"/scan-history/{runs[2]}" not in page
        assert [row["run"].repo_id for row in response.context["history"]] == [1]
        assert [(f.path, f.components, f.ecosystems) for f in response.context["files"]] == [("mine/package-lock.json", 2, "npm")]
        assert f'data-href="/infra/images/{KNOWN}"' in page
        empty = client.get("/repositories/3").text
        assert 'id="files"' not in empty and 'id="images"' not in empty
        assert "Bu görünümde bulgu yok." in empty and "Açık secret bulgusu yok." in empty and "Henüz tarama yok." in empty
        assert "Henüz taranmadı" in empty


def test_dependency_files_and_image_references(db):
    db.add(_repo(1, "mine"))
    db.add_all([_component(1, "web/package-lock.json", "old", current=False), _component(1, "web/package-lock.json", "a"),
                _component(1, "web/package-lock.json", "a", ref="tags/v1"), _component(1, "mixed.lock", "a"),
                _component(1, "mixed.lock", "b", ecosystem="PyPI"),
                ManifestDependency(repo_id=1, manifest_path="requirements.in", manifest_blob_sha="s", scan_run_id=1,
                                   ecosystem="PyPI", name="django", version_constraint=">=2")])
    db.add_all([_image_ref(1, "Dockerfile", "reg.corp/gone:1", digest=UNKNOWN),
                _image_ref(1, "compose.yml", "reg.corp/${TAG}", status="unresolved", note="unset_variable:TAG"),
                _image_ref(1, "Old.Dockerfile", "reg.corp/old:1", is_current=False)])
    db.commit()
    response = _login(db).get("/repositories/1")
    assert [(f.path, f.ref, set(f.ecosystems.split(", ")), f.components, f.locked) for f in response.context["files"]] == [
        ("mixed.lock", "@default", {"npm", "PyPI"}, 2, True), ("requirements.in", "@default", {"PyPI"}, 1, False),
        ("web/package-lock.json", "@default", {"npm"}, 1, True), ("web/package-lock.json", "tags/v1", {"npm"}, 1, True)]
    assert response.text.count("Lockfile yok") == 1
    # Panelde kaydi olmayan imajin satiri acilmaz.
    assert "reg.corp/gone:1" in response.text and "/infra/images/sha256" not in response.text
    assert "Değişken/ARG çözülemedi: TAG" in response.text and "reg.corp/old" not in response.text


def test_untrusted_text_is_escaped_and_secret_values_never_rendered(db):
    bad = "<script>alert(1)</script>"
    db.add(_repo(1, "mine", scan_excluded=True, scan_exclude_reason=bad + "reason"))
    db.add_all([_finding(1, "CVE-x", package_name=bad + "pkg", lockfile_path=bad + "lock"), _secret(1, bad + ".env", "7"),
                _component(1, bad + "file", "a"), _image_ref(1, bad + "Dockerfile", bad + "image")])
    db.commit()
    page = _login(db).get("/repositories/1").text
    assert bad not in page
    for part in ("reason", "pkg", "lock", ".env", "file", "Dockerfile", "image"):
        assert html.escape(bad) + part in page, part
    assert "7" * 20 not in page


def test_open_secrets_have_their_own_pagination(db):
    _seed(db)
    db.add_all([SecretFinding(repo_id=1, rule_id="r", file_path=f"bulk/{n:02d}.env", secret_content_hash="h", custom_fingerprint=f"b{n}",
                              present_in_current_code=False) for n in range(55)])
    db.add(_secret(1, "src/rotated.env", "8", lifecycle_status="ROTATED"))
    db.commit()
    client = _login(db)
    first = client.get("/repositories/1?view=all")
    assert first.context["secret_page"].total == 56 and "rotated.env" not in first.text
    assert "/repositories/1?view=all&amp;secret_page=2#secrets" in first.text
    assert len(client.get("/repositories/1?view=all&secret_page=2").context["secrets"]) == 6


def _back(page):
    return html.unescape(re.search(r'href="([^"]*)" data-list-return>([^<]*)<', page).group(1))


def test_records_opened_from_the_page_return_to_it(db):
    _seed(db)
    client = _login(db)
    here = "/repositories/1?view=all&sort=severity&dir=desc"
    page = client.get(here).text
    links = [html.unescape(m) for m in re.findall(r'data-href="(/(?:findings|secrets|scan-history)/[^"]+)"', page)]
    assert {link.split("/")[1] for link in links} == {"findings", "secrets", "scan-history"}
    for link in links:
        detail = client.get(link).text
        assert _back(detail) == here and "Repoya dön" in detail
    kind = {link.split("/")[1]: link.partition("?")[0] for link in links}
    for path, fallback in ((kind["findings"], "/findings"), (kind["secrets"], "/secrets"), (kind["scan-history"], "/scan-history")):
        for bad in ("https://evil.example/repositories/1", "//evil.example/repositories/1", "/\\evil.example", "/repositories/1/delete",
                    "/repositories/1/../../x", "/repositories/", "/repositories/abc", "/repositories/connections/1",
                    "/repositories/1\n", "/repositories/٣", "/repositories/1#x"):
            detail = client.get(f"{path}?return_to={quote(bad)}").text
            assert _back(detail) == fallback and "Repoya dön" not in detail, (path, bad)
    # Durum degisikligi donus adresini korur.
    saved = _post(client, kind["findings"] + "/status", new_status="IN_PROGRESS", return_to=here)
    assert saved.headers["location"] == kind["findings"] + "?" + urlencode({"return_to": here})
    # Diger listelerden gelis degismez.
    assert _back(client.get(kind["findings"] + "?return_to=%2Ffindings%3Fq%3Dx").text) == "/findings?q=x"


def test_actions_return_to_the_page_and_delete_to_the_list(db):
    _seed(db)
    db.get(Repository, 1).discovered_via = "manual_pat"
    client = _login(db)
    db.add(RepoCredential(github_repo_id=1, encrypted_token="x", added_by_user_id=db.scalar(select(User.id))))
    db.commit()
    here = "/repositories/1?view=all"
    page = client.get(here).text
    assert 'action="/repositories/1/remove-credential"' in page
    assert page.split('id="overview"')[1].count(f'name="next" value="{here}"') == 2
    assert 'name="next" value="/repositories/1?view=all&amp;checked=1"' in page
    assert _post(client, "/repositories/1/exclude", reason="r", next=here).headers["location"] == here
    excluded = client.get(here).text
    assert "Bu repo taramadan hariç tutuldu" in excluded and "/repositories/1/trigger" not in excluded
    assert _post(client, "/repositories/1/unexclude", next=here).headers["location"] == here
    assert _post(client, "/repositories/1/trigger", next=here).headers["location"] == here
    assert _post(client, "/repositories/1/remove-credential", next=here).headers["location"] == here
    assert "remove-credential" not in client.get(here).text
    for action, data in (("exclude", {"reason": "r"}), ("unexclude", {}), ("remove-credential", {})):
        assert _post(client, f"/repositories/1/{action}", next="https://evil.example", **data).headers["location"] == "/"
    assert _post(client, "/repositories/1/delete").headers["location"] == "/repositories"
    assert client.get("/repositories/1").status_code == 404


def test_trigger_shows_toast_and_live_refresh_until_the_scan_ends(db):
    _seed(db)
    client = _login(db)
    assert "data-auto-refresh" not in client.get("/repositories/1").text
    assert _post(client, "/repositories/1/trigger", next="/repositories/1?view=all&checked=1").status_code == 303
    url = "/repositories/1?view=all&checked=1"
    queued = client.get(url).text
    assert "acme/mine taranmak üzere sıraya alındı" in queued and "Sırada…" in queued
    assert "data-auto-refresh" in queued and "data-reload-when-done" in queued
    live = re.findall(r'data-live="([^"]+)"', queued)
    # Bildirim parametresi yalniz "Simdi tara" formunda kalir: linkler ve donus adresleri tasimaz.
    assert queued.count("checked=1") == 2 and "checked%3D1" not in queued
    trigger = db.scalar(select(ScanTrigger))
    trigger.consumed_at = dt.datetime.now(dt.timezone.utc)
    job = Job(job_type="repo_check", repo_id=1, idempotency_key="j1", status="running")
    db.add(job)
    db.commit()
    running = client.get(url).text
    assert "Taranıyor" in running and "data-auto-refresh" in running and re.findall(r'data-live="([^"]+)"', running) == live
    job.status = "done"
    db.commit()
    done = client.get(url).text
    assert "sıraya alındı" not in done and "data-auto-refresh" not in done and "Taranıyor" not in done


def test_warnings_reuse_list_wording(db):
    _seed(db)
    client = _login(db)
    assert 'id="repo-warning"' not in client.get("/repositories/1").text
    db.add(Job(job_type="repo_check", repo_id=1, idempotency_key="f1", status="failed", attempts=5, max_attempts=5))
    db.get(Repository, 3).is_active = False
    db.commit()
    assert "Son tarama denemesi başarısız oldu" in client.get("/repositories/1").text
    inactive = client.get("/repositories/3").text
    assert "Bu repo GitHub App kurulumunda artık görünmüyor" in inactive and "/repositories/3/trigger" not in inactive


def test_history_is_grouped_limited_and_links_to_the_filtered_list(db):
    db.add_all([_repo(1, "api"), _repo(2, "api-gateway")])
    ids = [_check(db, 1, DAY + dt.timedelta(hours=n)) for n in range(17)]
    last = _check(db, 1, DAY + dt.timedelta(days=2), secret="failed")
    other = _check(db, 2, DAY + dt.timedelta(days=3))
    db.add_all([Job(job_type="repo_check", repo_id=rid, idempotency_key=f"p{rid}", status="pending") for rid in (1, 2)])
    db.commit()
    client = _login(db)
    response = client.get("/repositories/1")
    assert [row["run"].id for row in response.context["history"]] == [last, *reversed(ids[3:])]
    # Iki kart ayni sonucu soyler: secret taramasi basarisizsa kontrol "Kismi"dir.
    assert response.context["last_status"] == "partial" == response.context["history"][0]["run"].status
    link = html.unescape(re.search(r'href="(/scan-history\?[^"]+)"', response.text).group(1))
    history = client.get(link)
    assert history.context["total"] == 18 and {row["run"].repo_id for row in history.context["rows"]} == {1}
    assert [job.target for job in history.context["pending"]] == ["acme/api"] and 'value="acme/api"' in history.text
    assert f"/scan-history/{other}" not in history.text
    # Sayfadaki form durum secilince de ayni repoda kalir ("acme/api-gateway" karismaz).
    form = re.search(r'<form method="get" class="filter-bar".*?</form>', history.text, re.S).group(0)
    fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form))
    assert client.get("/scan-history", params={**fields, "q": "acme/api", "status": "success"}).context["total"] == 17
    # Gorunmeyen filtre kalmaz: arama temizlenince tum liste gelir; kapsam disi repo filtre olamaz.
    assert client.get("/scan-history?category=repo&repo=1").context["total"] == 19
    viewer = _login(db, "viewer", "viewer", repos=(1,))
    assert viewer.get("/scan-history?repo=2&q=acme/api-gateway").context["total"] == 0
    for bad in ("x", "9" * 30, "٣"):
        assert client.get("/scan-history", params={"repo": bad, "q": "acme/api"}).status_code == 200


def test_page_renders_in_english(db):
    _seed(db)
    client = _login(db)
    client.cookies.set("lang", "en")
    page = client.get("/repositories/1").text
    assert '<html lang="en"' in page and "Scan history" in page and "Scan now" in page and "Tarama geçmişi" not in page


def test_query_count_does_not_grow_with_rows(db):
    _seed(db)
    client = _login(db)
    counter = []

    def count(*_args):
        counter.append(1)

    from core import db as core_db
    target = core_db.get_engine() if hasattr(core_db, "get_engine") else core_db._engine
    event.listen(target, "before_cursor_execute", count)
    try:
        client.get("/repositories/1?view=all")
        small = len(counter)
        db.add_all([_finding(1, f"CVE-n-{n}") for n in range(40)])
        db.add_all([_secret(1, f"n{n}.env", f"{n:02d}") for n in range(10, 40)])
        db.add_all([_component(1, f"n{n}/package-lock.json", "a") for n in range(30)])
        db.add_all([_image_ref(1, f"n{n}/Dockerfile", f"reg.corp/n{n}:1", digest=KNOWN) for n in range(30)])
        for n in range(12):
            _check(db, 1, DAY + dt.timedelta(days=1, hours=n))
        db.commit()
        counter.clear()
        assert client.get("/repositories/1?view=all").status_code == 200
        assert len(counter) == small
    finally:
        event.remove(target, "before_cursor_execute", count)


def test_image_detail_rows_open_the_repository(db):
    _seed(db)
    db.add(_image_ref(2, "theirs/compose.yml", "reg.corp/mine:1", digest=KNOWN))
    db.commit()
    admin, viewer = _login(db), _login(db, "viewer", "viewer", repos=(1,))
    page = admin.get(f"/infra/images/{KNOWN}").text
    assert 'data-href="/repositories/1"' in page and 'data-href="/repositories/2"' in page
    # Goruntuleyici baska reponun referansini hic gormez.
    page = viewer.get(f"/infra/images/{KNOWN}").text
    assert 'class="row-link-target" href="/repositories/1">acme/mine</a>' in page and "theirs" not in page


def test_connection_link_is_shown_to_admins_only(db):
    connection = GithubConnection(name="acme-platform", encrypted_token="x", status="active", created_by_user_id=1)
    db.add(connection)
    db.flush()
    db.add(_repo(1, "api", discovered_via="connection", connection_id=connection.id))
    db.commit()
    href = f'href="/repositories/connections/{connection.id}"'
    assert href in _login(db).get("/repositories/1").text
    page = _login(db, "viewer", "viewer", repos=(1,)).get("/repositories/1")
    assert page.status_code == 200 and href not in page.text
