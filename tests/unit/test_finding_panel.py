from types import SimpleNamespace

from sqlalchemy.dialects.postgresql import psycopg

from app.finding_queries import finding_query
from app.routes_findings import update_finding_status
from core.access import FULL_ACCESS
from core.finding_dedupe import shared_id_rows
from core.models import AuditLog, Finding


def _alias(finding_id, advisory):
    return Finding(id=finding_id, repo_id=10, lockfile_path="demo.lock", package_name="demo", version="1",
                   ecosystem="npm", purl="pkg:npm/demo@1", lifecycle_status="OPEN",
                   canonical_vulnerability_id=advisory, aliases=["CVE-2099-1001"])


def test_accepting_a_disclosed_finding_applies_to_both_open_rows():
    a, b = _alias(1, "GHSA-demo"), _alias(2, "PYSEC-2099-1")
    entries = []

    class Session:
        def get(self, model, finding_id, **kwargs):
            return a

        def scalars(self, statement):
            return iter([a, b])

        def add(self, entry):
            entries.append(entry)

    update_finding_status(a.id, "ACCEPTED_RISK", "demo", Session(),
                          SimpleNamespace(id=1, username="test-admin", role="admin"), return_to="")
    assert [a.lifecycle_status, b.lifecycle_status] == ["ACCEPTED_RISK", "ACCEPTED_RISK"]
    assert {entry.target_id for entry in entries if isinstance(entry, AuditLog)} == {"1", "2"}


def test_unfiltered_panel_download_excludes_the_other_alias():
    a, b = _alias(1, "GHSA-demo"), _alias(2, "PYSEC-2099-1")
    for row in (a, b):
        row.dedupe_state = "OPEN"

    class Session:
        def execute(self, statement):
            return SimpleNamespace(all=lambda: [a, b])

    query, *_ = finding_query(Session(), Finding, FULL_ACCESS, {}, export=True)
    compiled = query.compile(dialect=psycopg.dialect())
    assert "ALL (" in str(compiled)
    assert [2] in compiled.params.values()


def test_candidate_query_discards_single_package_rows_and_coverage_aliases_before_grouping():
    class Session:
        def execute(self, statement):
            sql = str(statement.compile(dialect=psycopg.dialect()))
            assert "HAVING count(*)" in sql
            assert "jsonb_path_query_array" in sql
            assert "OVER (PARTITION BY" not in sql
            return SimpleNamespace(all=lambda: [])

    shared_id_rows(Session(), Finding, Finding.repo_id == 10)
