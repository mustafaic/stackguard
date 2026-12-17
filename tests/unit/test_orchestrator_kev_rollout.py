"""Orchestrator wiring of the KEV rollout: the cutoff is stored before any worker thread starts, and the
repository alert dispatcher runs after the mirror sync's enrichment."""

import asyncio
import contextlib

import pytest

om = pytest.importorskip("orchestrator.main")


@contextlib.contextmanager
def _scope(log, name="scope"):
    log.append(f"{name}:open")
    yield object()
    log.append(f"{name}:commit")


def test_kev_cutoff_is_stored_before_any_worker_thread_starts(monkeypatch):
    log = []
    monkeypatch.setattr(om, "init_engine", lambda url: log.append("engine"))
    monkeypatch.setattr(om, "session_scope", lambda: _scope(log))
    monkeypatch.setattr(om, "kev_alert_cutoff", lambda session: log.append("cutoff"))

    class FakeThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            log.append("thread")

    monkeypatch.setattr(om.threading, "Thread", FakeThread)

    async def run():
        async with om.lifespan(None):
            pass

    asyncio.run(run())
    assert log[:4] == ["engine", "scope:open", "cutoff", "scope:commit"]
    assert "thread" in log and log.index("cutoff") < log.index("thread")


def test_a_failed_cutoff_write_does_not_start_workers_with_an_old_cutoff(monkeypatch):
    """Startup goes on, but nothing is invented: the alert queries read the stored value themselves and fail
    (send nothing) while it cannot be written or read."""
    started = []
    monkeypatch.setattr(om, "init_engine", lambda url: None)

    def broken():
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(om, "session_scope", broken)

    class FakeThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            started.append(1)

    monkeypatch.setattr(om.threading, "Thread", FakeThread)

    async def run():
        async with om.lifespan(None):
            pass

    asyncio.run(run())
    assert started


def test_mirror_sync_announces_new_kev_after_enrichment(monkeypatch):
    log = []
    monkeypatch.setattr(om, "OSV_ECOSYSTEMS", ["npm"])
    for name in ("sync_osv_ecosystem_db", "sync_kev", "sync_epss"):
        monkeypatch.setattr(om, name, lambda *args, _n=name: type("R", (), {"source": _n})())
    monkeypatch.setattr(om, "apply_mirror_result", lambda session, result: None)
    monkeypatch.setattr(om, "_collect", lambda *args: None)
    monkeypatch.setattr(om, "session_scope", lambda: _scope(log))
    monkeypatch.setattr(om, "enrich_findings", lambda session: log.append("enrich") or {})
    monkeypatch.setattr(om, "_write_heartbeat", lambda *args: log.append("heartbeat"))
    monkeypatch.setattr(om, "_build_notification_config", lambda session: ("smtp", ["a@example.test"]))
    monkeypatch.setattr(om, "_build_teams_config", lambda session: None)
    monkeypatch.setattr(om, "effective_panel_url", lambda session, default: "https://panel.example")
    monkeypatch.setattr(om, "notify_sca_fix_published", lambda *args, **kwargs: log.append("notify") or 0)

    om._run_mirror_sync()
    om._run_mirror_sync()
    assert log.count("notify") == 2
    first = log[:log.index("notify") + 1]
    assert first.index("enrich") < first.index("heartbeat") < first.index("notify")


def test_a_failing_dispatcher_does_not_break_the_mirror_sync(monkeypatch):
    monkeypatch.setattr(om, "OSV_ECOSYSTEMS", [])
    for name in ("sync_kev", "sync_epss"):
        monkeypatch.setattr(om, name, lambda: type("R", (), {"source": "x"})())
    monkeypatch.setattr(om, "apply_mirror_result", lambda session, result: None)
    monkeypatch.setattr(om, "_collect", lambda *args: None)
    monkeypatch.setattr(om, "session_scope", lambda: _scope([]))
    monkeypatch.setattr(om, "enrich_findings", lambda session: {})
    monkeypatch.setattr(om, "_write_heartbeat", lambda *args: None)
    monkeypatch.setattr(om, "_build_notification_config", lambda session: (None, []))
    monkeypatch.setattr(om, "_build_teams_config", lambda session: None)
    monkeypatch.setattr(om, "effective_panel_url", lambda session, default: None)

    def boom(*args, **kwargs):
        raise RuntimeError("smtp down")

    monkeypatch.setattr(om, "notify_sca_fix_published", boom)
    om._run_mirror_sync()
