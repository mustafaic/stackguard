"""Exercise PostgreSQL alias expansion, scoped counts and the panel's list queries."""

import datetime as dt
import os

import pytest
from sqlalchemy import String, case, cast, create_engine, func, insert, literal, select
from sqlalchemy.orm import Session

from core.access import AccessScope
from core.finding_dedupe import GROUP_FIELDS, clusters, distinct_only, grouped_counts, panel_clusters, shared_id_rows
from core.models import AuditLog, Finding, FindingEvent, HostFinding, HostFindingEvent, ImageFinding, ImageFindingEvent, Repository, User
from core.sla import DEFAULT_SLA_DAYS

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

OWN = 70421
OTHER = 70422
OWN_IMAGE = "sha256:" + "a" * 64
OTHER_IMAGE = "sha256:" + "b" * 64
OLD = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)


@pytest.fixture()
def db():
    engine = create_engine(DATABASE_URL)
    try:
        with Session(engine) as session:
            yield session
    finally:
        engine.dispose()


def _finding(model, advisory, aliases, *, own=True, **overrides):
    fields = dict(package_name="demo-package", version="1", canonical_vulnerability_id=advisory,
                  aliases=aliases, severity_cvss_score=8.0, fix_status="PATCH_AVAILABLE", first_seen_at=OLD)
    if model is Finding:
        fields.update(repo_id=OWN if own else OTHER, lockfile_path="example.lock", ecosystem="npm",
                      verification_status="VERIFIED", purl="pkg:npm/demo-package@1")
    else:
        fields.update(pkg_key="pkg:deb/demo-package@1", pkg_class="os-pkgs", pkg_type="debian")
        if model is HostFinding:
            fields.update(host_id=OWN if own else OTHER, source_package="demo-package")
        else:
            fields.update(image_digest=OWN_IMAGE if own else OTHER_IMAGE)
    return model(**(fields | overrides))


@pytest.mark.parametrize("model, separate_package, package", [
    (Finding, {"purl": "pkg:pypi/demo-package@1", "ecosystem": "PyPI"}, {}),
    (Finding, {"purl": None, "ecosystem": "PyPI"}, {"purl": None}),
    (ImageFinding, {"pkg_key": "pkg:deb/demo-package@1?arch=amd64"}, {}),
    (HostFinding, {"source_package": "demo-package-other"}, {}),
])
def test_sql_matches_mail_clusters_in_scope_and_filters_before_matching(db, model, separate_package, package):
    from app.category_stats import totals
    from app.finding_queries import finding_query

    cve_a, cve_b = "CVE-2099-70421", "CVE-2099-70422"
    a = _finding(model, cve_a, [cve_b], **package)
    copy = _finding(model, "GHSA-TEST-A", [cve_a, cve_a, None], **package)
    pysec = _finding(model, "PYSEC-2099-1", [cve_a], **package)
    b = _finding(model, cve_b, [], **package)
    bridge = _finding(model, "TEST-BRIDGE", [cve_a, cve_b], kev=True,
                      fix_status="FIX_UNKNOWN", lifecycle_status="IN_PROGRESS", **package)
    resolved = _finding(model, "TEST-RESOLVED", [cve_a], lifecycle_status="RESOLVED", **package)
    outside = _finding(model, "TEST-PRIVATE", [cve_a], own=False, kev=True, severity_cvss_score=10, **package)
    other_component = _finding(model, "TEST-OTHER", [cve_a], **separate_package)
    json_null = _finding(model, "TEST-JSON-NULL", None, severity_cvss_score=None, **package)
    db.add_all([a, copy, pysec, b, bridge, resolved, outside, other_component, json_null])
    db.flush()

    scope = AccessScope(False, repo_ids=frozenset({OWN}), host_ids=frozenset({OWN}), image_digests=frozenset({OWN_IMAGE}))
    access = scope.clause(model)
    candidates = shared_id_rows(db, model, access)
    assert {r.id for r in candidates} == {a.id, copy.id, pysec.id}
    assert [[r.id for r in group] for group in panel_clusters(model, candidates)] == [[a.id, copy.id, pysec.id]]
    open_where = (access, model.lifecycle_status != "RESOLVED")
    visible = db.scalars(select(model).where(*open_where)).all()
    mail = {members[0].id for members in clusters(visible, GROUP_FIELDS[model])}
    assert mail == {a.id, b.id, bridge.id, other_component.id, json_null.id}
    assert set(db.scalars(select(model.id).where(*open_where, distinct_only(db, model, *open_where)))) == mail

    stats = totals(db, model, DEFAULT_SLA_DAYS, access, today=dt.date(2026, 3, 1))
    assert (stats["open"], stats["actionable"], stats["patchable"], stats["kev"]) == (5, 3, 4, 1)
    for params, expected in [
        ({"view": "all"}, mail),
        ({"view": "actionable"}, {a.id, b.id, other_component.id}),
        ({"view": "all", "fix": "PATCHED"}, {a.id, b.id, other_component.id, json_null.id}),
        ({"view": "all", "kev": "1"}, {bridge.id}),
        ({"view": "all", "q": "GHSA-TEST-A"}, {copy.id}),
        ({"status": "all"}, mail | {resolved.id}),
    ]:
        query, filters, *_ = finding_query(db, model, scope, params)
        assert filters.counts[filters.view] == len(expected)
        pages = [db.scalar(query.offset(i).limit(1)).id for i in range(len(expected))]
        assert len(set(pages)) == len(pages) and set(pages) == expected
        export, *_ = finding_query(db, model, scope, {**params, "filtered": "1"}, export=True)
        assert {row.id for row in db.scalars(export)} == expected

    # The private alias must be excluded before comparing identifiers.
    restricted = (access, model.id.in_([a.id, b.id, outside.id]))
    assert {r.id for r in shared_id_rows(db, model, *restricted)} == set()
    assert set(db.scalars(select(model.id).where(*restricted, distinct_only(db, model, *restricted)))) == {a.id, b.id}

    per_status = grouped_counts(db, model, model.lifecycle_status, {"open": None}, *open_where)
    assert per_status == {"OPEN": {"open": 4}, "IN_PROGRESS": {"open": 1}}


def test_digest_scope_counts_multi_cve_advisory_as_a_separate_identity(db):
    from core.digest import category_items

    db.add(Repository(github_repo_id=OWN, full_name="example/demo", owner="example", name="demo",
                      default_branch="main", visibility="private"))
    cve_a, cve_b = "CVE-2099-70421", "CVE-2099-70422"
    db.add_all([_finding(Finding, cve_a, []), _finding(Finding, cve_b, []),
                _finding(Finding, "TEST-COVERAGE", [cve_a, cve_b], fix_status="FIX_UNKNOWN")])
    scope = AccessScope(False, repo_ids=frozenset({OWN}))
    all_items = category_items(db, "repos", OLD, False, access=scope)
    patch_only = category_items(db, "repos", OLD, True, access=scope)
    assert (len(all_items["open"]), len(all_items["hidden"])) == (3, 0)
    assert (len(patch_only["open"]), len(patch_only["hidden"])) == (2, 1)
    assert patch_only["hidden"][0].ids[0] == "TEST-COVERAGE"


@pytest.mark.parametrize("model,event_model,target", [
    (Finding, FindingEvent, "finding"),
    (ImageFinding, ImageFindingEvent, "image_finding"),
    (HostFinding, HostFindingEvent, "host_finding"),
])
def test_status_actions_and_undo_audit_each_member_without_reopening_separately_closed_copies(db, model, event_model, target):
    from app.finding_status import change_finding_status

    cve = "CVE-2099-70421"
    selected = _finding(model, cve, [])
    sibling = _finding(model, "GHSA-DEMO", [cve], lifecycle_status="IN_PROGRESS")
    previously_closed = _finding(model, "TEST-PREVIOUS", [cve], lifecycle_status="ACCEPTED_RISK")
    other_source = _finding(model, "TEST-OTHER-SOURCE", [cve], own=False)
    db.add_all([selected, sibling, previously_closed, other_source])
    db.flush()
    admin = User(username="test-admin", role="admin")
    assert change_finding_status(db, model, event_model, target, selected.id, "ACCEPTED_RISK", "demo", admin)
    db.flush()
    assert [selected.lifecycle_status, sibling.lifecycle_status, previously_closed.lifecycle_status,
            other_source.lifecycle_status] == ["ACCEPTED_RISK", "ACCEPTED_RISK", "ACCEPTED_RISK", "OPEN"]
    ids = [selected.id, sibling.id]
    audits = db.scalars(select(AuditLog).where(AuditLog.target_type == target,
                                             AuditLog.target_id.in_([str(i) for i in ids]))).all()
    assert len(audits) == 2 and len({row.detail["decision_id"] for row in audits}) == 1
    assert {row.detail["from"] for row in audits} == {"OPEN", "IN_PROGRESS"}

    assert change_finding_status(db, model, event_model, target, sibling.id, "OPEN", "", admin)
    db.flush()
    assert [selected.lifecycle_status, sibling.lifecycle_status, previously_closed.lifecycle_status,
            other_source.lifecycle_status] == ["OPEN", "OPEN", "ACCEPTED_RISK", "OPEN"]
    events = db.scalars(select(event_model).where(event_model.finding_id.in_(ids))).all()
    assert {(e.finding_id, e.to_status) for e in events} == {
        (finding_id, status) for finding_id in ids for status in ("ACCEPTED_RISK", "OPEN")
    }
    audits = db.scalars(select(AuditLog).where(AuditLog.target_type == target,
                                             AuditLog.target_id.in_([str(i) for i in ids]))).all()
    assert len(audits) == 4


def test_panel_downloads_and_brief_use_list_rows_but_machine_api_keeps_stored_rows(db, monkeypatch):
    import csv
    import io
    import json

    from starlette.requests import Request

    from app import finding_export, remediation_brief, routes_export, routes_hosts, routes_infra
    from app.finding_queries import finding_query

    scope = AccessScope(False, repo_ids=frozenset({OWN}), host_ids=frozenset({OWN}), image_digests=frozenset({OWN_IMAGE}))
    for module in (routes_export, routes_hosts, routes_infra):
        monkeypatch.setattr(module, "scope_for_user", lambda *_: scope)
    db.add(Repository(github_repo_id=OWN, full_name="example/demo", owner="example", name="demo",
                      default_branch="main", visibility="private"))
    for model in (Finding, HostFinding, ImageFinding):
        cve = "CVE-2099-70421"
        db.add_all([_finding(model, cve, []), _finding(model, "GHSA-TEST", [cve])])
    db.flush()
    actor = User(role="viewer")
    for model, csv_route, json_route in (
        (Finding, routes_export.export_findings_csv, routes_export.export_findings_json),
        (ImageFinding, routes_infra.export_image_findings_csv, routes_infra.export_image_findings_json),
        (HostFinding, routes_hosts.export_host_findings_csv, routes_hosts.export_host_findings_json),
    ):
        query, filters, *_ = finding_query(db, model, scope, {"view": "all"})
        listed = db.scalars(query).one()
        assert filters.counts["all"] == 1
        for query_string in (b"", b"view=all&filtered=1"):
            request = Request({"type": "http", "query_string": query_string})
            csv_rows = list(csv.DictReader(io.StringIO(csv_route(request, db, actor).body.decode())))
            json_rows = json.loads(json_route(request, db, actor).body)
            assert [int(row["id"]) for row in csv_rows] == [listed.id]
            assert [int(row["id"]) for row in json_rows] == [listed.id]
    panel_rows = json.loads(routes_infra.export_all_findings_json("", "", db, actor).body)
    assert {row["source_type"] for row in panel_rows} == {"repo", "image", "host"}
    assert len(panel_rows) == 3
    raw = finding_export.unified_rows(db, scope=scope)
    assert len(raw) == 6
    assert remediation_brief.collect(db, "repo", scope).finding_count == 1


@pytest.mark.skipif(os.environ.get("STACKGUARD_BENCHMARK") != "1", reason="Opt-in PostgreSQL timing test")
def test_panel_benchmark_50000_synthetic_findings(db, monkeypatch, record_property):
    from time import perf_counter

    from starlette.requests import Request

    from app import routes_dashboard, routes_findings
    from app.main import app
    from core.models import User

    columns = ("repo_id", "lockfile_path", "ecosystem", "package_name", "version",
               "canonical_vulnerability_id", "verification_status", "severity_cvss_score", "aliases")
    series = func.generate_series(1, 50000).table_valued("n").render_derived(name="series")
    n = cast(series.c.n, String)
    alias_copy = series.c.n % 1000 == 0
    package = case((series.c.n % 5 == 2, literal("demo-single-") + n), else_="demo-scale")
    advisory = case((alias_copy, literal("GHSA-ROW-") + n), else_=literal("CVE-2099-") + n)
    first_alias = case((alias_copy, literal("CVE-2099-") + cast(series.c.n - 1, String)), else_="ADVISORY-SHARED")
    rows = select(literal(OWN), literal("scale.lock"), literal("npm"), package, literal("1"),
                  advisory, literal("VERIFIED"), literal(8),
                  func.jsonb_build_array(first_alias, literal("GHSA-") + n,
                                         literal("PYSEC-") + n, literal("OSV-") + n))
    db.execute(insert(Finding).from_select(columns, rows))
    scope = AccessScope(False, repo_ids=frozenset({OWN}))
    monkeypatch.setattr(routes_findings, "scope_for_user", lambda *_: scope)
    monkeypatch.setattr(routes_dashboard, "scope_for_user", lambda *_: scope)
    user = User(username="demo-viewer", role="viewer")

    def request(path, query=b""):
        return Request({"type": "http", "method": "GET", "path": path, "query_string": query,
                        "headers": [], "app": app, "router": app.router})

    measurements = {}
    for name, call in (
        ("page_1", lambda: routes_findings.list_findings(request("/findings", b"view=all"), 1, db, user)),
        ("page_2", lambda: routes_findings.list_findings(request("/findings", b"view=all&page=2"), 2, db, user)),
        ("dashboard", lambda: routes_dashboard.dashboard(request("/"), db, user)),
    ):
        started = perf_counter()
        response = call()
        measurements[name] = perf_counter() - started
        assert response.status_code == 200
        if name == "dashboard":
            assert response.context["overall"]["vulns"] == 49_950
        else:
            assert response.context["total"] == 49_950
        record_property(f"{name}_seconds", measurements[name])
    print({name: round(seconds, 3) for name, seconds in measurements.items()})
    assert all(seconds < 1.0 for seconds in measurements.values()), measurements


def test_panel_shows_and_filters_by_the_group_deadline_of_the_mail():
    from app.category_stats import DISPLAY_TZ, totals
    from app.finding_queries import finding_query
    from app.routes_findings import _sla_by_id
    from core.digest import earliest_finding_due
    from core.sla import compute_due_date

    engine = create_engine(DATABASE_URL)
    now = dt.datetime.now(dt.timezone.utc)
    with Session(engine) as db:
        try:
            # Same group: a low score seen long ago (far deadline) and a high score seen today (near deadline).
            slow = _finding(Finding, "TEST-SLOW", ["CVE-2099-70431"], severity_cvss_score=7.0, first_seen_at=now - dt.timedelta(days=6))
            fast = _finding(Finding, "TEST-FAST", ["CVE-2099-70431"], severity_cvss_score=9.2, first_seen_at=now)
            db.add_all([slow, fast])
            db.flush()
            scope = AccessScope(False, repo_ids=frozenset({OWN}), host_ids=frozenset(), image_digests=frozenset())
            sla = _sla_by_id(db, [slow, fast], scope, DEFAULT_SLA_DAYS)
            want = earliest_finding_due([slow, fast], sla_days=DEFAULT_SLA_DAYS, tz_name=DISPLAY_TZ)
            own = [compute_due_date(kev=f.kev, cvss_score=f.severity_cvss_score, first_seen_at=f.first_seen_at,
                                    sla_days=DEFAULT_SLA_DAYS, tz_name=DISPLAY_TZ) for f in (slow, fast)]
            assert want == min(own) and min(own) != max(own)
            assert sla[slow.id]["due_date"] == sla[fast.id]["due_date"] == want
        finally:
            db.rollback()
    engine.dispose()


def test_overdue_tile_and_list_count_a_group_once_when_an_on_time_alias_links_two_late_rows():
    from app.category_stats import totals
    from app.finding_queries import finding_query

    engine = create_engine(DATABASE_URL)
    now = dt.datetime.now(dt.timezone.utc)
    with Session(engine) as db:
        try:
            late_a = _finding(Finding, "TEST-LATE-A", ["GHSA-70441-a"], first_seen_at=OLD)
            late_b = _finding(Finding, "TEST-LATE-B", ["GHSA-70441-b"], first_seen_at=OLD)
            bridge = _finding(Finding, "TEST-ONTIME", ["GHSA-70441-a", "GHSA-70441-b"], first_seen_at=now)
            db.add_all([late_a, late_b, bridge])
            db.flush()
            scope = AccessScope(False, repo_ids=frozenset({OWN}), host_ids=frozenset(), image_digests=frozenset())
            stats = totals(db, Finding, DEFAULT_SLA_DAYS, scope.clause(Finding))
            assert (stats["open"], stats["overdue"]) == (1, 1)
            query, filters, *_ = finding_query(db, Finding, scope, {"sla": "overdue", "view": "all"})
            assert db.scalars(query).all() and len(db.scalars(query).all()) == 1
        finally:
            db.rollback()
    engine.dispose()
