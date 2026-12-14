"""Dongu saglik kurallari (watchdog ve panel ortak)."""

from core.config import Settings
from core.health import STATUS_DISABLED, STATUS_NEVER, STATUS_OK, STATUS_STALE, component_status, components


def _settings(**kw):
    return Settings(database_url="postgresql://unused", **kw)


def test_enabled_flags_follow_the_orchestrator_start_conditions():
    off = {c.name: c.enabled for c in components(_settings())}
    assert off["hat_b"] and not off["image_scan"] and not off["host_scan"] and not off["mirror_trivy"]
    dry = {c.name: c.enabled for c in components(_settings(host_scan_enabled=True, host_dry_inventory=True))}
    assert dry["host_scan"] and dry["executor"] and not dry["mirror_trivy"]
    matching = {c.name: c.enabled for c in components(_settings(host_scan_enabled=True, host_dry_inventory=False))}
    assert matching["mirror_trivy"] and matching["mirror_grype"]
    no_grype = {c.name: c.enabled for c in components(_settings(image_scan_enabled=True, grype_enabled=False))}
    assert no_grype["mirror_trivy"] and not no_grype["mirror_grype"] and no_grype["image_scan"]


def test_status_uses_two_periods_plus_one_hour():
    component = next(c for c in components(_settings()) if c.name == "hat_b")
    assert component.stale_after_seconds == 49 * 3600
    assert component_status(component, None) == STATUS_NEVER
    assert component_status(component, 49 * 3600) == STATUS_OK
    assert component_status(component, 49 * 3600 + 1) == STATUS_STALE
    disabled = next(c for c in components(_settings()) if c.name == "image_scan")
    assert component_status(disabled, 10**9) == STATUS_DISABLED
