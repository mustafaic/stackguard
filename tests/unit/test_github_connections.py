"""GitHub baglantilari (2026-12-11) ve repo tarama politikasi: saf yardimcilar (DB/HTTP yok)."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.github_connections import (  # noqa: E402
    connection_busy, default_selected, expires_soon, group_by_owner, parse_owner_filter, parse_repo_list,
    parse_repo_ref, parse_token_expiration,
)
from core.repo_scan_policy import next_scheduled_check, normalize_policy, scheduled_check_due  # noqa: E402

UTC = dt.timezone.utc


def test_parse_repo_ref_accepts_names_and_urls_of_any_github_host():
    assert parse_repo_ref("acme/api") == "acme/api"
    assert parse_repo_ref("  acme/api/ ") == "acme/api"
    assert parse_repo_ref("https://github.com/acme/api.git") == "acme/api"
    assert parse_repo_ref("https://acme.ghe.com/Acme-Platform/web") == "Acme-Platform/web"
    assert parse_repo_ref("https://ghes.internal/acme/api") == "acme/api"
    for bad in ("", "acme", "acme/api/tree/main", "acme/ap i", "acme/<script>", "https://github.com/acme"):
        assert parse_repo_ref(bad) is None, bad


def test_parse_repo_list_splits_dedupes_case_insensitively_and_reports_invalid():
    valid, invalid = parse_repo_list("acme/api\nACME/API, acme/web;https://github.com/acme/cli\n\nnot-a-repo")
    assert valid == ["acme/api", "acme/web", "acme/cli"]
    assert invalid == ["not-a-repo"]
    assert parse_repo_list("") == ([], [])


def test_owner_filter_and_default_selection_rules():
    assert parse_owner_filter("Acme-Platform, acme-mobile ;") == {"acme-platform", "acme-mobile"}
    assert parse_owner_filter("  ") == set()
    assert default_selected(archived=False, fork=False, skip_archived=True, skip_forks=True)
    assert not default_selected(archived=True, fork=False, skip_archived=True, skip_forks=True)
    assert not default_selected(archived=False, fork=True, skip_archived=True, skip_forks=True)
    assert default_selected(archived=True, fork=True, skip_archived=False, skip_forks=False)


def test_token_expiration_header_formats():
    assert parse_token_expiration("2027-02-01 12:00:00 UTC") == dt.datetime(2027, 2, 1, 12, tzinfo=UTC)
    assert parse_token_expiration("2027-02-01 15:00:00 +0300") == dt.datetime(2027, 2, 1, 12, tzinfo=UTC)
    assert parse_token_expiration("yarin") is None and parse_token_expiration(None) is None
    now = dt.datetime(2027, 1, 20, tzinfo=UTC)
    assert expires_soon(dt.datetime(2027, 2, 1, tzinfo=UTC), now)
    assert not expires_soon(dt.datetime(2027, 3, 1, tzinfo=UTC), now)
    assert not expires_soon(None, now)


def test_group_by_owner_and_busy_flag():
    assert group_by_owner(["b/x", "a/y", "b/z"]) == [("b", 2), ("a", 1)]
    assert connection_busy(SimpleNamespace(status="pending", sync_requested_at=None))
    assert connection_busy(SimpleNamespace(status="active", sync_requested_at=dt.datetime.now(UTC)))
    assert not connection_busy(SimpleNamespace(status="active", sync_requested_at=None))


def test_policy_normalization():
    daily = {"mode": "scheduled", "interval_hours": 24, "hour_utc": 0}
    for old in (None, {"mode": "on_commit"}, {"interval_hours": 6}, {"hour_utc": True}, {"hour_utc": 24}):
        assert normalize_policy(old) == daily
    assert normalize_policy({"interval_hours": 48, "hour_utc": 5}) == {**daily, "hour_utc": 5}


def test_scheduled_check_due_and_next_estimate():
    policy = normalize_policy(None)
    slot = dt.datetime(2026, 12, 14, 0, tzinfo=UTC)
    last = slot - dt.timedelta(hours=23, minutes=1)
    before, late = slot - dt.timedelta(seconds=1), slot + dt.timedelta(minutes=59)
    assert not scheduled_check_due(policy, last, before)
    assert next_scheduled_check(policy, last, before) == slot
    assert scheduled_check_due(policy, last, slot)
    assert scheduled_check_due(policy, None, late)
    assert next_scheduled_check(policy, None, late) == late
    assert not scheduled_check_due(policy, slot, late)
    assert not scheduled_check_due(policy, None, slot + dt.timedelta(hours=1))
    assert next_scheduled_check(policy, slot, late) == slot + dt.timedelta(days=1)
