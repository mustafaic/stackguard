"""Tarama/bildirim plani (2026-12-06): etkin periyot cozumlemesi, saglik esikleri, Turkiye saati <-> UTC
donusumleri, gunluk ozet tahmini ve e-posta olay secimi. Saf fonksiyonlar: DB yok."""

import datetime as dt
from types import SimpleNamespace
from zoneinfo import ZoneInfo

from core.config import Settings
from core.health import components
from core.notifications import SmtpSettings, record_and_maybe_send
from core.schedule import SOURCE_DEFAULT, SOURCE_PANEL, effective_scan_schedule, parse_schedule_field

IST = ZoneInfo("Europe/Istanbul")
UTC = dt.timezone.utc


class _FakeSession:
    """core.settings_store.get_setting yalniz session.get(Setting, key).value kullanir."""

    def __init__(self, values):
        self.values = values

    def get(self, _model, key):
        return SimpleNamespace(value=self.values[key]) if key in self.values else None


def _settings(**kw):
    return Settings(database_url="postgresql://x", **kw)


def test_defaults_come_from_env_and_panel_values_override():
    s = _settings(mirror_sync_interval_hours=6)
    defaults = effective_scan_schedule(None, s)
    assert defaults["mirror_sync_interval_hours"].hours == 6
    panel = effective_scan_schedule(_FakeSession({"scan_schedule": {
        "hat_b_interval_hours": 6, "repo_poll_interval_minutes": 5, "mirror_sync_interval_hours": 12,
    }}), s)
    assert "hat_b_interval_hours" not in panel and "repo_poll_interval_minutes" not in panel
    assert panel["mirror_sync_interval_hours"].value == 12 and panel["mirror_sync_interval_hours"].source == SOURCE_PANEL


def test_out_of_range_stored_value_falls_back_to_default():
    s = _settings(mirror_sync_interval_hours=6)
    sched = effective_scan_schedule(_FakeSession({"scan_schedule": {"mirror_sync_interval_hours": 9999}}), s)
    assert sched["mirror_sync_interval_hours"].value == 6 and sched["mirror_sync_interval_hours"].source == SOURCE_DEFAULT


def test_parse_schedule_field_bounds_and_empty():
    assert parse_schedule_field("mirror_sync_interval_hours", "") == (None, True)
    assert parse_schedule_field("mirror_sync_interval_hours", "5") == (5, True)
    assert parse_schedule_field("mirror_sync_interval_hours", "337") == (None, False)
    assert parse_schedule_field("mirror_sync_interval_hours", "1,5") == (1.5, True)
    assert parse_schedule_field("image_cycle_interval_hours", "abc") == (None, False)


def test_health_thresholds_follow_panel_schedule():
    s = _settings(image_scan_enabled=True, image_cycle_interval_hours=6)
    default = {c.name: c for c in components(s)}
    panel = {c.name: c for c in components(s, effective_scan_schedule(
        _FakeSession({"scan_schedule": {"image_cycle_interval_hours": 48}}), s))}
    assert default["image_scan"].stale_after_seconds == (2 * 6 + 1) * 3600
    assert panel["image_scan"].stale_after_seconds == (2 * 48 + 1) * 3600


def test_window_and_hour_conversions_between_turkey_time_and_utc():
    from app.time_display import local_hour_to_utc, local_window_to_utc, utc_hour_to_local, utc_window_to_local

    assert local_window_to_utc("01:00-07:00", IST) == "22:00-04:00"  # gece yarisini asar
    assert utc_window_to_local("22:00-04:00", IST) == "01:00-07:00"
    assert local_window_to_utc("", IST) == "" and local_window_to_utc("25:00-01:00", IST) is None
    assert utc_window_to_local("bozuk", IST) == "bozuk" and utc_window_to_local(None, IST) == ""
    assert local_hour_to_utc(10, IST) == 7 and local_hour_to_utc(1, IST) == 22
    assert utc_hour_to_local(7, IST) == 10 and utc_hour_to_local(22, IST) == 1


def test_next_digest_is_anchored_to_send_hour():
    from app.routes_notifications import next_digest_at

    now = dt.datetime(2026, 12, 6, 9, 30, tzinfo=UTC)
    last = dt.datetime(2026, 12, 6, 7, 2, tzinfo=UTC)
    assert next_digest_at(last, 24, 7, now) == dt.datetime(2026, 12, 7, 7, 0, tzinfo=UTC)
    # Esik 1 saat erken dolar: dun 07:55'te gonderilmisse bugun 07:00'de (kayma yok, gun atlanmaz).
    assert next_digest_at(dt.datetime(2026, 12, 5, 7, 55, tzinfo=UTC), 24, 7, dt.datetime(2026, 12, 6, 6, 0, tzinfo=UTC)) == \
        dt.datetime(2026, 12, 6, 7, 0, tzinfo=UTC)
    assert next_digest_at(last, 24, None, now) == last + dt.timedelta(hours=24)
    assert next_digest_at(None, 24, None, now) == now


def test_first_digest_after_choosing_send_hour_is_not_skipped():
    """2026-12-25 sunucu: kurulumda (saat secilmeden) heartbeat 10:00'da yazildi, saat sonra 04 UTC secildi.
    Eski kural esigi 23 sa yapiyordu (ertesi gun 09:00) -> ertesi sabah 04:00 atlaniyor, ilk ozet 2. gun gidiyordu."""
    from app.routes_notifications import next_digest_at
    from core.schedule import digest_due_after_hours

    install = dt.datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
    assert digest_due_after_hours(24, 4, install) == 1.0
    assert next_digest_at(install, 24, 4, dt.datetime(2026, 12, 24, 15, 0, tzinfo=UTC)) == \
        dt.datetime(2026, 12, 25, 4, 0, tzinfo=UTC)
    # Hedef saatte gonderilmis ozetten sonra kural degismez: esik 23 sa, ertesi gun ayni saat.
    sent = dt.datetime(2026, 12, 25, 4, 3, tzinfo=UTC)
    assert digest_due_after_hours(24, 4, sent) == 23
    assert next_digest_at(sent, 24, 4, dt.datetime(2026, 12, 25, 4, 20, tzinfo=UTC)) == \
        dt.datetime(2026, 12, 26, 4, 0, tzinfo=UTC)
    assert digest_due_after_hours(24, None, install) == 24


def test_email_event_selection():
    smtp = SmtpSettings("smtp.example", 25, False, "scanner@example")
    assert smtp.wants("daily_digest")  # None = hepsi acik (eski davranis)
    smtp.events = {"daily_digest": False}
    assert not smtp.wants("daily_digest") and smtp.wants("new_secret_finding")

    class _NoDb:
        def execute(self, *_a, **_k):
            raise AssertionError("kapali olayda DB'ye yazilmamali")

    sent = record_and_maybe_send(
        _NoDb(), event_type="daily_digest", dedup_key="x", channel="email", recipients=["a@example"],
        subject="s", body="b", smtp_settings=smtp)
    assert sent == 0


def test_calendar_slots_for_all_periods_restart_and_weekday():
    import datetime as dt
    from zoneinfo import ZoneInfo
    from core.scan_plan import make_plan, due_slot, next_check, normalized_clock

    zone = ZoneInfo("Europe/Istanbul")
    monday = dt.datetime(2026, 12, 14, 0, 0, tzinfo=zone)
    original = normalized_clock({}, hour=0)
    for hours in (6, 12, 24, 48, 168):
        plan = make_plan(original, hours, 1, 0, monday, zone, True)
        start = monday + dt.timedelta(hours=1)
        assert next_check(plan, None, monday) == start
        assert due_slot(plan, None, start + dt.timedelta(minutes=57)) == start
        assert due_slot(plan, start, start + dt.timedelta(minutes=57)) is None
        assert next_check(plan, start + dt.timedelta(minutes=50), start + dt.timedelta(hours=1)) == start + dt.timedelta(hours=hours)
        assert next_check({**plan, "enabled": False}, None, start) is None
    plan = make_plan(original, 48, 3, 0, monday + dt.timedelta(hours=10), zone, True)
    tomorrow = monday + dt.timedelta(days=1, hours=3)
    assert next_check(plan, None, monday + dt.timedelta(hours=10)) == tomorrow
    assert make_plan(plan, 48, 3, 5, tomorrow + dt.timedelta(hours=4), zone, True) == plan
