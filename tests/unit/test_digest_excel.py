import datetime as dt
from io import BytesIO
from contextlib import nullcontext
from dataclasses import replace
from email import policy
from email.parser import BytesParser
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from types import SimpleNamespace

from openpyxl import load_workbook
import pytest

from core import config, daily_digest, db, digest, digest_report, logging_setup, schedule
from core.access import SourceOwner
from core.digest import DigestItem
from tools import export_daily_digest, send_daily_digest


NOW = dt.datetime(2026, 12, 16, 12, 30, tzinfo=dt.timezone.utc)
PACKAGE = "W" * 150 + "-paket"
DESCRIPTION = " ".join(["WWW-yanlış yapılandırma nedeniyle örnek bağımlılık dizini"] * 4)
FORMULA_PREFIXES = ("=1+2", "+SUM(1,2)", "-1+2", "@SUM(1,2)")
OWNERS = [
    SourceOwner(1, "ozge", "Özge Çınar", "ozge.cinar@example.test", True),
    SourceOwner(2, "ugur", "Uğur Güneş", "ugur.gunes@example.test", True),
    SourceOwner(3, "isigin", "Işığın Yıldırım", "isigin.yildirim@example.test", False),
]


def sample_counts(*, example):
    findings = [
        DigestItem(
            source=1,
            ids=[f"CVE-2099-{1000 + i}"],
            package=PACKAGE if i == 0 else f"@örnek/dağıtım-doğrulaması-uzun-paket-adı-{i:02}",
            version=FORMULA_PREFIXES[i % len(FORMULA_PREFIXES)],
            where=DESCRIPTION,
            fix_status="PATCH_AVAILABLE",
            fix_version="2.1.1",
            cvss=9.2,
            kev=False,
            first_seen=NOW,
            days_open=0,
        )
        for i in range(60 if example else 0)
    ]
    closed = [replace(findings[0], resolved_at=NOW), replace(findings[1], resolved_at=None)] if example else []
    counts = {
        "since": NOW - dt.timedelta(days=1),
        "now": NOW,
        "repos": {"open": len(findings), "closed": len(closed)},
        "items": {"repos": {"open": findings, "closed": closed}},
        "sources": {"repos": [{"id": 1, "name": "örnek/deneme", "last": NOW, "checked": True}]} if example else {},
        "names": {"repos": {1: "örnek/deneme"}} if example else {},
    }
    if example:
        counts["owners"] = {"repos": {1: OWNERS}}
    return counts


def stub_workbook_queries(monkeypatch):
    monkeypatch.setattr(digest_report, "workbook_counts", lambda session, counts, tz: counts)
    monkeypatch.setattr(digest_report, "_source_names", lambda *_: {1: "örnek/deneme"})
    monkeypatch.setattr(digest_report, "_not_scanned", lambda *_, **__: [])


def make_workbook(monkeypatch, path, *, example):
    stub_workbook_queries(monkeypatch)
    path.write_bytes(digest_report.digest_list_xlsx(object(), sample_counts(example=example), tz_name="Europe/Istanbul"))
    return load_workbook(path)


def test_sample_workbook_layout_and_literal_cells(tmp_path, monkeypatch):
    book = make_workbook(monkeypatch, tmp_path / "ornek.xlsx", example=True)
    opened = book["Açık bulgular (60)"]
    closed = book["Kapananlar (2)"]
    assert opened.max_row == 61
    assert opened.freeze_panes == "B2"
    assert closed.freeze_panes == "A2"
    assert book["Kapsam"].freeze_panes == "A3"
    assert opened.auto_filter.ref == "A1:N61"
    headers = [cell.value for cell in opened[1]]
    assert headers == ["Seviye", "Kategori", "Kaynak", "CVE / Açık", "Paket", "Kurulu sürüm",
                       "Düzeltilmiş sürüm (yama)", "CVSS", "Açık kalma (gün)", "İlk görülme",
                       "Konum (dosya / paket türü / kurulu paketler)", "Diğer kimlikler", "Sorumlu", "Sorumlu e-posta"]
    for sheet in book:
        assert sheet.page_setup.orientation == "landscape"
        assert sheet.page_setup.fitToWidth == 1
        assert sheet.page_setup.fitToHeight == 0
        assert sheet.sheet_properties.pageSetUpPr.fitToPage

    package_row = next(cell.row for cell in opened["E"] if cell.value == PACKAGE)
    assert opened["K2"].value == DESCRIPTION
    assert opened["M2"].value == "Özge Çınar, Uğur Güneş, Işığın Yıldırım (pasif)"
    assert opened["N2"].value == ", ".join(owner.email for owner in OWNERS)
    # Columns follow their content up to a limit; only longer text wraps, and only its row grows.
    assert opened.column_dimensions["E"].width == opened.column_dimensions["K"].width == 70
    assert opened.row_dimensions[package_row].height >= 4 * 18, "150 W need at least 4 lines at width 70"
    assert all(opened.row_dimensions[row].height >= 4 * 18 for row in range(2, 62)), "the long location fits"
    assert opened["K2"].alignment.wrap_text and not opened["D2"].alignment.wrap_text
    assert opened.row_dimensions[1].height == 36
    for sheet in book:
        for row in sheet.iter_rows():
            # Written on every row: Excel shrinks an unwritten row on opening and cuts the tails of g, p, y.
            assert sheet.row_dimensions[row[0].row].height >= 18, (sheet.title, row[0].row)
            for cell in row:
                if cell.value is not None:
                    assert cell.alignment.vertical == "center", cell.coordinate
                if isinstance(cell.value, str):
                    assert cell.data_type == "s", cell.coordinate
    time_cell = opened["J2"]
    assert time_cell.value == dt.datetime(2026, 12, 16, 15, 30)
    assert time_cell.number_format == "dd.mm.yyyy hh:mm"
    assert opened.column_dimensions["J"].width >= 18
    versions = opened["F"][1:]
    assert {cell.value for cell in versions} == set(FORMULA_PREFIXES)
    assert all(cell.data_type == "s" and cell.quotePrefix for cell in versions)
    assert closed["C2"].value == "CVE-2099-1000"
    assert closed["C3"].value == "CVE-2099-1001"


def test_workbook_keeps_all_cves_and_aliases_of_an_advisory(monkeypatch):
    stub_workbook_queries(monkeypatch)
    counts = sample_counts(example=True)
    cves = [f"CVE-2099-{i}" for i in range(1000, 1040)]
    aliases = [f"GHSA-alias-{i}" for i in range(8)]
    counts["items"]["repos"]["open"][0].ids = [*aliases, *cves]
    book = load_workbook(BytesIO(digest_report.digest_list_xlsx(object(), counts)))
    rows = book["Açık bulgular (60)"].iter_rows(min_row=2, values_only=True)
    row = next(row for row in rows if row[4] == PACKAGE)
    assert row[3].split(", ") == cves and row[11].split(", ") == aliases


def test_rows_with_short_values_stay_one_line_high(monkeypatch):
    stub_workbook_queries(monkeypatch)
    counts = sample_counts(example=True)
    counts["items"]["repos"]["open"] = [replace(i, package="pkg", where="npm") for i in counts["items"]["repos"]["open"][:5]]
    counts["owners"] = {"repos": {1: OWNERS[:1]}}
    book = load_workbook(BytesIO(digest_report.digest_list_xlsx(object(), counts, tz_name="UTC")))
    assert [book["Açık bulgular (5)"].row_dimensions[n].height for n in range(2, 7)] == [18] * 5


def test_empty_and_merged_workbook_rows(tmp_path, monkeypatch):
    book = make_workbook(monkeypatch, tmp_path / "empty.xlsx", example=False)
    summary = book["Özet"]
    assert "A1:G1" in summary.merged_cells
    assert summary.row_dimensions[1].height >= 24
    assert book["Açık bulgular (0)"]["A2"].value == "Açık bulgu yok."
    assert book["Kapananlar (0)"]["A2"].value == "Dönem içinde kapanan açık yok."
    assert book["Açık bulgular (0)"].auto_filter.ref == "A1:L2"
    assert book["Kapsam"]["A3"].value == "Kayıtlı kaynak yok."


@pytest.mark.parametrize("email_format", ["both", "text"])
def test_sender_export_and_preview_use_panel_interval_and_attachment_format(tmp_path, monkeypatch, capsys, email_format):
    class Clock(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz)

    tz_name = "Europe/Istanbul"
    panel_url = "https://panel.example.test"
    counts = sample_counts(example=True)
    counts["since"] = NOW - dt.timedelta(hours=48)
    opened = counts["items"]["repos"]["open"]
    opened[0] = replace(opened[0], first_seen=NOW - dt.timedelta(hours=36))
    settings = SimpleNamespace(
        database_url="unused",
        display_timezone=tz_name,
        daily_jobs_interval_hours=24,
        image_scan_enabled=False,
        host_image_scan_enabled=False,
        host_scan_enabled=False,
        panel_base_url=panel_url,
        smtp_from_address="bildirim@example.test",
        log_level="INFO",
        github_app_id=None,
    )

    def counts_for_export(_session, since, *, now, scope, **kwargs):
        assert (since, now, scope, kwargs["tz_name"]) == (counts["since"], NOW, "all", tz_name)
        opened[0] = replace(opened[0], new=opened[0].first_seen >= since)
        counts["repos"]["new"] = int(opened[0].new)
        return counts

    stub_workbook_queries(monkeypatch)
    monkeypatch.setattr(config, "load_settings", lambda: settings)
    monkeypatch.setattr(db, "init_engine", lambda _: None)
    monkeypatch.setattr(db, "session_scope", lambda: nullcontext(object()))
    monkeypatch.setattr(daily_digest, "digest_counts", counts_for_export)
    monkeypatch.setattr(daily_digest, "effective_panel_url", lambda _, url: url)
    monkeypatch.setattr(schedule, "get_setting", lambda _, key: {"interval_hours": 48})
    monkeypatch.setattr(daily_digest, "notification_rules", lambda _: {"scope": "all", "email_format": email_format})
    monkeypatch.setattr(send_daily_digest, "load_settings", config.load_settings)
    monkeypatch.setattr(send_daily_digest, "init_engine", db.init_engine)
    monkeypatch.setattr(send_daily_digest, "session_scope", db.session_scope)
    clock = SimpleNamespace(datetime=Clock, timezone=dt.timezone, timedelta=dt.timedelta)
    monkeypatch.setattr(send_daily_digest, "dt", clock)
    monkeypatch.setattr(export_daily_digest, "dt", clock)
    monkeypatch.setattr(logging_setup, "configure_logging", lambda *_: None)
    monkeypatch.chdir(tmp_path)
    main_path = Path(__file__).resolve().parents[2] / "orchestrator/main.py"
    spec = spec_from_file_location("orchestrator._test_digest_sender", main_path)
    sender = module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, sender)
    spec.loader.exec_module(sender)
    monkeypatch.setattr(sender, "dt", clock)
    sent = {}
    monkeypatch.setattr(sender, "record_and_maybe_send", lambda _session, **msg: sent.update(msg))
    sender._send_daily_digest(object(), SimpleNamespace(wants=lambda _: False), ["alici@example.test"])
    assert counts["repos"]["new"] == 1

    out = tmp_path / "örnek mail"
    assert export_daily_digest.main(["--out", out.name]) == 0
    assert str(out / "gunluk-ozet.eml") in capsys.readouterr().out
    eml = BytesParser(policy=policy.default).parsebytes((out / "gunluk-ozet.eml").read_bytes())
    filename = digest_report.digest_list_filename(NOW, tz_name) if email_format == "both" else None
    expected = digest.build_digest(counts, panel_url=panel_url, tz_name=tz_name, attachment_name=filename)
    assert eml["X-Unsent"] == "1"
    assert eml["To"] == ""
    assert eml["Subject"] == expected["subject"] == sent["subject"]
    assert sent["body"] == expected["body"]
    assert sent["html"] == expected["html"]
    assert eml.get_body(("plain",)).get_content().splitlines() == expected["body"].splitlines()
    assert eml.get_body(("html",)).get_content().splitlines() == expected["html"].splitlines()
    assert (out / "gunluk-ozet.html").read_text(encoding="utf-8") == expected["html"]
    if filename:
        attachment, = eml.iter_attachments()
        assert attachment.get_filename() == filename
        assert attachment.get_payload(decode=True) == (out / filename).read_bytes()
        assert load_workbook(out / filename)["Açık bulgular (60)"].max_row == 61
        assert [name for name, _ in sent["attachments"]] == [filename]
    else:
        assert sent["attachments"] is None
        assert not list(eml.iter_attachments())
        assert not list(out.glob("*.xlsx"))
    assert send_daily_digest.main([]) == 0
    preview = capsys.readouterr().out
    assert expected["subject"] in preview
    assert expected["body"] in preview
