"""R4 entegrasyon: manifest kisitlari -> POSSIBLY_AFFECTED (Needs Review), yasam dongusu, guvenlik kurallari."""

from __future__ import annotations

import base64
import io
import json
import os
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.models import DEFAULT_REF, Finding, ManifestDependency, Repository, ScanRun  # noqa: E402
from orchestrator.manifest_extract import sync_manifest_dependencies  # noqa: E402
from orchestrator.manifest_match import REASON_PREFIX, run_manifest_match  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")


def _advisory(adv_id, pkg, introduced, fixed, eco="npm", aliases=(), withdrawn=False):
    rec = {"id": adv_id, "aliases": list(aliases), "summary": "s",
           "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
           "affected": [{"package": {"ecosystem": eco, "name": pkg},
                         "ranges": [{"type": "SEMVER" if eco == "npm" else "ECOSYSTEM",
                                     "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}
    if withdrawn:
        rec["withdrawn"] = "2024-01-01T00:00:00Z"
    return rec


def _write_db(root: Path, eco: str, records) -> None:
    d = root / "osv-scalibr" / eco
    d.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for r in records:
            z.writestr(f"{r['id']}.json", json.dumps(r))
    (d / "all.zip").write_bytes(buf.getvalue())


@pytest.fixture()
def engine():
    eng = create_engine(DATABASE_URL, future=True)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def _clean(engine):
    with engine.begin() as conn:
        for t in ("finding_sources", "finding_events", "findings", "manifest_dependencies", "scan_runs", "repositories"):
            conn.execute(text(f"DELETE FROM {t}"))
    yield


def _dep(session, name, constraint, path="package.json", eco="npm", sha="b1", ref=DEFAULT_REF, repo_id=1, current=True):
    session.add(ManifestDependency(repo_id=repo_id, ref=ref, manifest_path=path, manifest_blob_sha=sha, scan_run_id=1,
                                   ecosystem=eco, name=name, version_constraint=constraint, scope="prod", is_current=current))


def test_overlap_and_undetermined_become_needs_review_never_verified_and_disjoint_is_silent(engine, tmp_path):
    _write_db(tmp_path, "npm", [
        _advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0", aliases=["CVE-2099-0001"]),
        _advisory("RUSTSEC-LIKE-1", "withdrawn-pkg", "0", "9.9.9", withdrawn=True),
    ])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")            # kesisir
        _dep(s, "other-pkg", "^1.0.0")           # advisory yok
        _dep(s, "withdrawn-pkg", "*")            # geri cekilmis advisory yok sayilir
        _dep(s, "left-pad", "latest", path="web/package.json")  # kisit degil ama (testte dogrudan yazildi) -> belirsiz
        s.commit()
        run, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
    assert (stats.overlap, stats.undetermined) == (1, 1)
    with sf() as s:
        rows = s.query(Finding).order_by(Finding.lockfile_path).all()
    assert len(rows) == 2
    for f in rows:
        assert f.verification_status == "NEEDS_REVIEW" and f.needs_review_reason.startswith(REASON_PREFIX)
        assert f.canonical_vulnerability_id == "GHSA-aaaa-bbbb-cccc" and f.fix_status == "FIX_UNKNOWN"
        assert f.ref == DEFAULT_REF and f.purl == "pkg:npm/left-pad"
    by_path = {f.lockfile_path: f for f in rows}
    assert by_path["package.json"].needs_review_reason.endswith("overlap") and by_path["package.json"].version == "^1.2.0"
    assert by_path["web/package.json"].needs_review_reason.endswith("undetermined")


def test_matchers_only_close_their_own_findings_on_a_shared_path(engine, tmp_path):
    from core.finding_model import ingest_lockfile_findings

    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    with sessionmaker(bind=engine)() as s:
        _dep(s, "left-pad", "^1.2.0")
        exact = Finding(repo_id=1, lockfile_path="package.json", ecosystem="npm", package_name="other",
                        purl="pkg:npm/other@1", version="1", canonical_vulnerability_id="CVE-2099-1234",
                        verification_status="VERIFIED", lifecycle_status="OPEN")
        s.add(exact)
        s.commit()
        _, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        assert stats.findings_created == 1 and stats.resolved == 0 and exact.lifecycle_status == "OPEN"
        run = ScanRun(run_type="daily_match", scanner_name="osv-scanner", status="success")
        s.add(run)
        s.flush()
        result, _ = ingest_lockfile_findings(s, 1, "package.json", run.id, "success", [], False)
        assert result["resolved"] == 1 and exact.lifecycle_status == "RESOLVED"
        _, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        assert stats.reopened == stats.resolved == 0


def test_lifecycle_resolves_only_when_safe(engine, tmp_path):
    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        # kisit guvenli surume yukseltildi AMA advisory DB bayat -> kapanmaz
        s.query(ManifestDependency).update({"is_current": False})
        _dep(s, "left-pad", "^2.1.0", sha="b2")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=False)
        s.commit()
        assert s.query(Finding).one().lifecycle_status == "OPEN"
        # taze DB -> kapanir
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        assert s.query(Finding).one().lifecycle_status == "RESOLVED"


def test_lockfile_added_closes_manifest_findings(engine, tmp_path):
    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        s.query(ManifestDependency).update({"is_current": False})   # extraction: artik aday degil (lockfile geldi)
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        assert s.query(Finding).one().lifecycle_status == "RESOLVED"


def test_missing_db_never_resolves_and_marks_run_needs_review(engine, tmp_path):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    _write_db(tmp_path, "npm", [_advisory("GHSA-aaaa-bbbb-cccc", "left-pad", "0", "2.0.0")])
    with sf() as s:
        _dep(s, "left-pad", "^1.2.0")
        s.commit()
        run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        empty = tmp_path / "empty"
        empty.mkdir()
        run, _ = run_manifest_match(s, empty, db_is_fresh=True)      # DB dosyasi YOK
        s.commit()
        assert run.status == "needs_review"
        assert s.query(Finding).one().lifecycle_status == "OPEN"


def test_pypi_name_normalization_in_manifest_match(engine, tmp_path):
    _write_db(tmp_path, "PyPI", [_advisory("PYSEC-2099-1", "django", "0", "2.2.4", eco="PyPI")])
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    with sf() as s:
        _dep(s, "Django", ">=2.0,<3", path="requirements.txt", eco="PyPI")
        s.commit()
        _, stats = run_manifest_match(s, tmp_path, db_is_fresh=True)
        s.commit()
        f = s.query(Finding).one()
    assert stats.overlap == 1 and f.canonical_vulnerability_id == "PYSEC-2099-1" and f.package_name == "Django"


# --- extraction tarafi --------------------------------------------------------

class _Auth:
    def get_token(self):
        return "t"


def _client(blobs):
    def handler(req: httpx.Request):
        sha = req.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(blobs[sha]).decode()})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_sync_writes_rows_for_lockfileless_manifest_and_closes_them_when_lockfile_appears(engine):
    sf = sessionmaker(bind=engine, future=True, expire_on_commit=False)
    pj = json.dumps({"dependencies": {"left-pad": "^1.2.0", "tagdep": "latest"}}).encode()
    repo = Repository(github_repo_id=1, full_name="a/r", owner="a", name="r", default_branch="main", visibility="private")
    with sf() as s:
        s.add(repo)
        s.commit()
        run = ScanRun(run_type="extraction", repo_id=1, status="success")
        s.add(run)
        s.flush()
        tree = [{"type": "blob", "path": "package.json", "sha": "pj1"}]
        summary = sync_manifest_dependencies(s, "https://api.github.com", _Auth(), repo, DEFAULT_REF, run.id, tree, [], {}, False,
                                              _client({"pj1": pj}))
        s.commit()
        assert summary["manifests"] == 1 and summary["dependencies"] == 1 and any("tagdep" in x for x in summary["skipped_specs"])
        assert [(d.name, d.version_constraint) for d in s.query(ManifestDependency).filter_by(is_current=True)] == [("left-pad", "^1.2.0")]
        # ayni blob tekrar: yeniden indirme/yazma YOK
        before = s.query(ManifestDependency).count()
        sync_manifest_dependencies(s, "https://api.github.com", _Auth(), repo, DEFAULT_REF, run.id, tree, [], {}, False, _client({}))
        s.commit()
        assert s.query(ManifestDependency).count() == before
        # lockfile eklendi -> artik aday degil -> kapanir
        tree2 = tree + [{"type": "blob", "path": "package-lock.json", "sha": "pl1"}]
        sync_manifest_dependencies(s, "https://api.github.com", _Auth(), repo, DEFAULT_REF, run.id, tree2, ["package-lock.json"], {}, False, _client({}))
        s.commit()
        assert s.query(ManifestDependency).filter_by(is_current=True).count() == 0
