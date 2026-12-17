"""core/finding_model.py testleri. Gercek golden fixture'lar (lodash/gin)
ile adapters.osv_scanner.parse() cikisindan NormalizedPackageMatch'ler
alinip finding_model fonksiyonlarina verilir -- ucten uca gercek veri."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adapters.osv_scanner import parse  # noqa: E402
from core.finding_model import (  # noqa: E402
    FIX_NO_FIX_YET,
    FIX_PATCH_AVAILABLE,
    FIX_UNKNOWN,
    NEEDS_REVIEW,
    VERIFIED,
    build_findings_for_component,
    compute_fix_recommendation,
    compute_severity,
    determine_verification,
    normalize_version_for_ecosystem,
)
from core.lockfile_parser import ParsedComponent

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "osv_scanner"


def _lodash_match():
    raw = (FIXTURES / "golden_npm_lodash_output.json").read_bytes()
    return parse(raw)[0]


def _gin_match():
    raw = (FIXTURES / "golden_go_gin_output.json").read_bytes()
    matches = parse(raw)
    return next(m for m in matches if m.name == "github.com/gin-gonic/gin")


# --- severity -----------------------------------------------------------------

def test_compute_severity_real_cvss_vector_gives_numeric_score():
    match = _lodash_match()
    proto_pollution = next(v for v in match.vulnerabilities if v.canonical_id == "GHSA-p6mc-m468-83gw")
    severity = compute_severity(proto_pollution)
    assert severity.source == "cvss_v3"
    assert severity.cvss_score is not None
    assert 7.0 <= severity.cvss_score <= 8.0  # bilinen HIGH araligi
    assert severity.conflict is None


def test_compute_severity_missing_everything_is_empty():
    from adapters.osv_scanner import NormalizedVulnerability

    vuln = NormalizedVulnerability(canonical_id="FAKE-1", raw={})
    severity = compute_severity(vuln)
    assert severity.cvss_score is None
    assert severity.source is None


def test_compute_severity_conflicting_cvss_entries_flagged():
    from adapters.osv_scanner import NormalizedVulnerability

    vuln = NormalizedVulnerability(
        canonical_id="FAKE-2",
        raw={"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                           {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"}]},
    )
    severity = compute_severity(vuln)
    assert severity.conflict is not None


# --- verification ---------------------------------------------------------

def test_determine_verification_verified_when_score_present():
    match = _lodash_match()
    vuln = next(v for v in match.vulnerabilities if v.canonical_id == "GHSA-p6mc-m468-83gw")
    severity = compute_severity(vuln)
    status, reason = determine_verification(severity)
    assert status == VERIFIED
    assert reason is None


def test_determine_verification_needs_review_when_no_severity():
    from core.finding_model import SeverityResult

    status, reason = determine_verification(SeverityResult())
    assert status == NEEDS_REVIEW
    assert reason == "no_severity_data"


def test_determine_verification_needs_review_on_conflict():
    from core.finding_model import SeverityResult

    status, reason = determine_verification(SeverityResult(conflict={"x": 1}))
    assert status == NEEDS_REVIEW
    assert reason == "severity_conflict"


# --- fix recommendation -----------------------------------------------------

def test_compute_fix_recommendation_without_range_data_keeps_the_highest_fix():
    # Araliklar bilinmiyorsa daha kucuk bir esigin yettigi dogrulanamaz.
    rec = compute_fix_recommendation("npm", "3.7.0", ["4.17.19", "4.17.21", "4.17.11"])
    assert rec.status == FIX_PATCH_AVAILABLE
    assert rec.version == "4.17.21"


def test_compute_fix_recommendation_no_candidates_is_no_fix_yet():
    rec = compute_fix_recommendation("npm", "1.0.0", [])
    assert rec.status == FIX_NO_FIX_YET
    assert rec.version is None


def test_compute_fix_recommendation_unsupported_ecosystem_is_unknown():
    rec = compute_fix_recommendation("SomeWeirdEcosystem", "1.0.0", ["2.0.0"])
    assert rec.status == FIX_UNKNOWN


def test_compute_fix_recommendation_detects_major_bump():
    rec = compute_fix_recommendation("npm", "3.9.0", ["4.0.0"])
    assert rec.status == FIX_PATCH_AVAILABLE
    assert rec.is_major_bump is True


def test_compute_fix_recommendation_minor_bump_not_flagged_major():
    rec = compute_fix_recommendation("npm", "4.17.11", ["4.17.21"])
    assert rec.is_major_bump is False


def _ranges(*ranges, versions=()):
    """("0", "11.1.1") -> introduced 0, fixed 11.1.1; ucuncu oge "last" ise ikinci deger last_affected."""
    out = [{"events": [], "versions": list(versions)}] if versions else []
    for r in ranges:
        events = [{"introduced": r[0]}]
        if r[1]:
            events.append({"last_affected" if r[2:] == ("last",) else "fixed": r[1]})
        out.append({"events": events, "versions": []})
    return out


def _fix(ecosystem, current, *ranges, versions=()):
    fixed = [r[1] for r in ranges if r[1] and r[2:] != ("last",)]
    rec = compute_fix_recommendation(ecosystem, current, fixed, _ranges(*ranges, versions=versions))
    return rec.status, rec.version, rec.is_major_bump


BRANCHES = (("0", "11.1.1"), ("12.0.0", "12.0.1"), ("13.0.0", "13.0.1"))


@pytest.mark.parametrize("current, expected, major", [
    ("10.0.0", "11.1.1", True), ("11.0.0", "11.1.1", False), ("12.0.0", "12.0.1", False), ("13.0.0", "13.0.1", False)])
def test_fix_recommendation_is_the_lowest_fix_of_the_branch(current, expected, major):
    assert _fix("npm", current, *BRANCHES) == (FIX_PATCH_AVAILABLE, expected, major)


def test_fix_recommendation_skips_a_fix_that_is_still_affected():
    # 2.0.5 bir araligi kapatir ama 2.1.0'a kadar suren digerinin icindedir: bulguyu kapatmaz.
    assert _fix("npm", "1.5.0", ("1.0.0", "2.0.5"), ("2.0.0", "2.1.0")) == (FIX_PATCH_AVAILABLE, "2.1.0", True)
    assert _fix("npm", "1.5.0", ("1.0.0", "2.0.5"), ("2.0.0", "2.1.0", "last"), ("3.0.0", "3.0.1"))[1] == "3.0.1"
    assert _fix("PyPI", "1.0", ("0", "1.2"), ("1.9", "2.0"), versions=("1.0", "1.1", "1.2"))[1] == "2.0"


def test_fix_recommendation_has_no_fix_when_only_older_branches_are_fixed():
    assert _fix("npm", "5.0.0", ("0", "4.1.0"), ("5.0.0", None)) == (FIX_NO_FIX_YET, None, False)


def test_fix_recommendation_prefers_a_stable_release_to_a_prerelease():
    assert _fix("npm", "4.0.0", ("0", "5.0.0-beta.3"), ("5.1.0", "5.1.2"))[1] == "5.1.2"
    assert _fix("npm", "4.0.0", ("0", "5.0.0-beta.3"))[1] == "5.0.0-beta.3", "baska secenek yoksa on surum de yamadir"
    assert _fix("PyPI", "1.0", ("0", "2.0rc1"), ("2.1", "2.1.1"))[1] == "2.1.1"
    assert _fix("Maven", "30.0-jre", ("0", "31.1-jre"), ("32.0-jre", "32.1-jre"))[1] == "31.1-jre", "-jre on surum degildir"


def test_fix_recommendation_prefers_stable_unless_installed_is_a_prerelease_of_the_same_version():
    assert _fix("PyPI", "2.0rc1", ("0", "2.0rc2"), ("2.1", "2.1.1"))[1] == "2.0rc2"
    assert _fix("PyPI", "2.0rc1", ("0", "2.1rc2"), ("2.2", "2.2.1"))[1] == "2.2.1"
    assert _fix("npm", "2.0.0-beta.1", ("0", "2.0.0-rc.2"), ("2.1.0", "2.1.1"))[1] == "2.0.0-rc.2"
    assert _fix("Maven", "2.0-RC1", ("0", "2.0-RC2"), ("2.1", "2.1.1"))[1] == "2.0-RC2"


def _osv_fix(versions, *events):
    package = {"name": "ornek", "ecosystem": "PyPI"}
    raw = {"results": [{"packages": [{
        "package": {**package, "version": "1.0"},
        "vulnerabilities": [{"id": "TEST-1", "affected": [{
            "package": package, "versions": versions,
            "ranges": [{"type": "ECOSYSTEM", "events": e} for e in events],
        }]}],
    }]}]}
    match = parse(json.dumps(raw).encode())[0]
    component = ParsedComponent(ecosystem="PyPI", name="ornek", version="1.0",
                                scope="prod", relation="direct", purl=None)
    return match.vulnerabilities[0].fixed_versions, build_findings_for_component(1, component, match)[0].fix


def test_osv_fix_excludes_equivalent_versions_in_the_explicit_affected_list():
    _, fix = _osv_fix(["2.0.0"], [{"introduced": "0"}, {"fixed": "2.0"}],
                      [{"introduced": "2.5"}, {"fixed": "3.0"}])
    assert (fix.status, fix.version) == (FIX_PATCH_AVAILABLE, "3.0")


def test_osv_limit_ends_range_exclusively_without_providing_a_fix_candidate():
    _, fix = _osv_fix([], [{"introduced": "0"}, {"fixed": "2.0"}],
                      [{"introduced": "1.5"}, {"limit": "2.0.0"}])
    assert (fix.status, fix.version) == (FIX_PATCH_AVAILABLE, "2.0")
    candidates, fix = _osv_fix([], [{"introduced": "0"}, {"limit": "2.0"}])
    assert candidates == []
    assert (fix.status, fix.version) == (FIX_NO_FIX_YET, None)


def test_fix_recommendation_invents_nothing_when_a_version_is_unreadable():
    assert _fix("PyPI", "bilinmiyor", ("0", "2.0"))[:2] == (FIX_UNKNOWN, None)
    assert _fix("npm", "", ("0", "2.0.0"))[:2] == (FIX_UNKNOWN, None)
    assert _fix("PyPI", "1.0", ("0", "2.0"), ("okunamaz surum", "3.0"))[:2] == (FIX_UNKNOWN, None)
    assert compute_fix_recommendation("npm", "2.0.0", ["1.5.0"]).status == FIX_UNKNOWN


def test_osv_branches_reach_the_stored_finding():
    """Adaptor araliklari tasir; GIT araligindaki commit kimligi surum sanilmaz."""
    from adapters.osv_scanner import parse

    events = [{"type": "SEMVER", "events": [{"introduced": a}, {"fixed": b}]} for a, b in BRANCHES]
    events.append({"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "9f1c2d3e4a5b"}]})
    raw = {"results": [{"packages": [{"package": {"name": "ornek", "version": "10.0.0", "ecosystem": "npm"}, "vulnerabilities": [
        {"id": "GHSA-ornek", "affected": [{"package": {"name": "ornek", "ecosystem": "npm"}, "ranges": events}]}]}]}]}
    match = parse(json.dumps(raw).encode())[0]
    assert match.vulnerabilities[0].fixed_versions == ["11.1.1", "12.0.1", "13.0.1"]
    component = ParsedComponent(ecosystem="npm", name="ornek", version="10.0.0", scope="prod", relation="direct", purl="p")
    assert build_findings_for_component(1, component, match)[0].fix.version == "11.1.1"


def test_compute_fix_recommendation_real_lodash_vulnerability():
    match = _lodash_match()
    proto_pollution = next(v for v in match.vulnerabilities if v.canonical_id == "GHSA-p6mc-m468-83gw")
    rec = compute_fix_recommendation(match.ecosystem, match.version, proto_pollution.fixed_versions)
    assert rec.status == FIX_PATCH_AVAILABLE
    assert rec.version == "4.17.19"


# --- Go version normalization -------------------------------------------

def test_normalize_version_for_ecosystem_strips_go_v_prefix():
    assert normalize_version_for_ecosystem("Go", "v1.2.3") == "1.2.3"
    assert normalize_version_for_ecosystem("npm", "1.2.3") == "1.2.3"


def test_gin_component_and_match_correlate_after_go_normalization():
    match = _gin_match()
    hat_a_version = "v1.6.3"  # core/lockfile_parser.py'nin go.mod'dan okudugu hal
    assert normalize_version_for_ecosystem("Go", hat_a_version) == match.version


# --- build_findings_for_component (ucten uca) -------------------------------

def test_build_findings_for_component_real_lodash():
    match = _lodash_match()
    component = ParsedComponent(
        ecosystem="npm", name="lodash", version="4.17.15", scope="prod", relation="direct",
        purl="pkg:npm/lodash@4.17.15",
    )
    findings = build_findings_for_component(repo_id=1, component=component, match=match)
    assert len(findings) == 5
    ids = {f.canonical_vulnerability_id for f in findings}
    assert "GHSA-p6mc-m468-83gw" in ids
    proto = next(f for f in findings if f.canonical_vulnerability_id == "GHSA-p6mc-m468-83gw")
    assert proto.verification_status == VERIFIED
    assert proto.fix.status == FIX_PATCH_AVAILABLE
    assert proto.fix.version == "4.17.19"
    assert proto.package_name == "lodash"
    assert proto.repo_id == 1


def test_build_findings_for_component_no_vulnerabilities_is_empty():
    from adapters.osv_scanner import NormalizedPackageMatch

    component = ParsedComponent(ecosystem="npm", name="left-pad", version="1.3.0")
    match = NormalizedPackageMatch(ecosystem="npm", name="left-pad", version="1.3.0", purl=None, vulnerabilities=[])
    findings = build_findings_for_component(repo_id=1, component=component, match=match)
    assert findings == []
