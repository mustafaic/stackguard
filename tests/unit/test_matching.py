import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from orchestrator.matching import build_synthetic_sbom  # noqa: E402


def test_patch_only_repo_alerts_only_send_new_non_baseline_kev_or_patched_findings(monkeypatch):
    from core.models import Finding
    from core.notifications import EVENT_CRITICAL_SCA_FINDING, SmtpSettings, TeamsSettings
    from orchestrator import matching

    monkeypatch.setattr(matching, "load_settings", lambda: SimpleNamespace(panel_base_url=None, display_timezone="UTC"))
    monkeypatch.setattr(matching, "notification_rules", lambda _: {"critical_min_cvss": 9.0, "kev_always": True})
    monkeypatch.setattr(matching, "effective_panel_url", lambda *_: None)
    mail, teams = Mock(), Mock()
    monkeypatch.setattr(matching, "record_and_maybe_send", mail)
    monkeypatch.setattr(matching, "record_and_maybe_send_teams", teams)
    smtp = SmtpSettings("smtp.example.test", 25, False, "scanner@example.test", scope="patchable")
    webhook = TeamsSettings("https://teams.example.test/hook", {EVENT_CRITICAL_SCA_FINDING: True}, scope="patchable")
    session = Mock()
    session.get.return_value.full_name = "example/service"
    kev = Finding(id=1, repo_id=1, canonical_vulnerability_id="CVE-2099-1234", package_name="sample", version="1",
                  kev=True, baseline=False, severity_cvss_score=None, fix_status="FIX_UNKNOWN")
    ordinary = Finding(id=2, repo_id=1, kev=False, baseline=False, severity_cvss_score=9.8, fix_status="NO_FIX_YET")
    baseline = Finding(id=3, repo_id=1, kev=True, baseline=True, fix_status="NO_FIX_YET")
    patched = Finding(id=4, repo_id=1, canonical_vulnerability_id="CVE-2099-1235", package_name="other", version="1",
                      kev=False, baseline=False, severity_cvss_score=9.8, fix_status="PATCH_AVAILABLE", fix_version="2")
    recipients = ["alerts@example.test"]
    matching._notify_critical_sca_findings(session, [kev, ordinary, baseline, patched], smtp, recipients, webhook)
    for delivery in (mail, teams):
        assert [call.kwargs["dedup_key"] for call in delivery.call_args_list] == ["finding:1", "finding:4"]
        delivery.reset_mock()
    assert "CVE-2099-1234" not in str(teams.call_args_list)

    # Matching an existing finding yields no newly created row to alert on.
    matching._notify_critical_sca_findings(session, [], smtp, recipients, webhook)
    mail.assert_not_called()
    teams.assert_not_called()


def test_build_synthetic_sbom_shape():
    sbom = build_synthetic_sbom([("npm", "lodash", "4.17.15", "pkg:npm/lodash@4.17.15")])
    doc = json.loads(sbom)
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.5"
    assert doc["components"] == [{"type": "library", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"}]


def test_build_synthetic_sbom_without_purl_omits_field():
    sbom = build_synthetic_sbom([("Go", "example.com/foo", "1.2.3", None)])
    doc = json.loads(sbom)
    assert "purl" not in doc["components"][0]


def test_build_synthetic_sbom_empty_list():
    sbom = build_synthetic_sbom([])
    doc = json.loads(sbom)
    assert doc["components"] == []
