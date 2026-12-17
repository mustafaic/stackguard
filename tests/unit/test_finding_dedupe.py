from types import SimpleNamespace

import pytest

from core.finding_dedupe import GROUP_FIELDS, clusters
from core.models import Finding, HostFinding, ImageFinding


def _finding(row_id, advisory, aliases, *, kev=False, cvss=None, fix_status="FIX_UNKNOWN"):
    return SimpleNamespace(id=row_id, canonical_vulnerability_id=advisory, aliases=aliases, kev=kev,
                           severity_cvss_score=cvss, fix_status=fix_status, package="demo")


def test_multi_cve_advisory_does_not_join_cves_and_ties_break_by_id():
    low = _finding(1, "ADV-A", ["CVE-2099-1001", None, {}], fix_status="PATCH_AVAILABLE")
    tied = _finding(2, "ADV-A", ["CVE-2099-1001"], fix_status="PATCH_AVAILABLE")
    bridge = _finding(3, "ADV-B", ["CVE-2099-1001", "CVE-2099-1002"])
    kev = _finding(4, "ADV-C", ["CVE-2099-1002"], kev=True)

    assert {tuple(f.id for f in group) for group in clusters([tied, kev, bridge, low], ("package",))} == {
        (1, 2), (3,), (4,),
    }
    assert [[f.id for f in group] for group in clusters([tied, low], ("package",))] == [[1, 2]]


def test_cve_matching_ignores_shared_distribution_advisory_and_keeps_fallback_ids_exact():
    a = _finding(1, "CVE-2099-1001", ["DSA-EXAMPLE"])
    b = _finding(2, "CVE-2099-1002", ["DSA-EXAMPLE"])
    c = _finding(3, "ADV-C", ["ADV-D"])
    d = _finding(4, "ADV-D", None)
    e = _finding(5, "ADV-E", "ADV-D")
    f = _finding(6, "ADV-F", [""])
    g = _finding(7, "ADV-G", [""])

    assert [[r.id for r in group] for group in clusters([a, b, c, d, e, f, g], ("package",))] == [
        [1], [2], [3, 4], [5], [6], [7],
    ]


@pytest.mark.parametrize("model, identities", [
    (Finding, [{"purl": "pkg:npm/demo@1", "ecosystem": "npm"}, {"purl": "pkg:pypi/demo@1", "ecosystem": "PyPI"}]),
    (Finding, [{"purl": None, "ecosystem": "npm"}, {"purl": None, "ecosystem": "PyPI"}]),
    (ImageFinding, [{"pkg_key": "pkg:deb/example/demo@1?arch=arm64"}, {"pkg_key": "pkg:deb/example/demo@1?arch=amd64"}]),
    (HostFinding, [{"source_package": "demo"}, {"source_package": "demo-other"}]),
])
def test_package_identity_and_explicit_cve_match(model, identities):
    cve = "CVE-2099-1001"
    rows = [_finding(1, "GHSA-example", [cve]), _finding(2, cve, []), _finding(3, "PYSEC-2099-1", [cve]),
            _finding(4, "PYSEC-2099-2", [cve])]
    for i, row in enumerate(rows):
        vars(row).update(repo_id=1, lockfile_path="demo.lock", image_digest="sha256:demo", host_id=1,
                         version="1", package_name="demo", pkg_type="debian", **identities[int(i == 3)])
    assert {frozenset(row.id for row in group) for group in clusters(rows, GROUP_FIELDS[model])} == {
        frozenset({1, 2, 3}), frozenset({4}),
    }
