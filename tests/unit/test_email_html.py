"""E-posta HTML'i masaustu Outlook'ta (Word motoru) bozulmasin diye yapisal kurallar (core/email_html.py).
Gercek gorunum Word motoruyla elle dogrulandi (Outlook ile ayni render motoru); bu testler kurallarin geri
alinmasini engeller."""

import datetime as dt
import re
from dataclasses import replace

from core import email_html as eh
from core.access import SourceOwner
from core.digest import DigestItem, OpenRow, _high_counts, _item_cols, _item_html, _name_html, build_digest
from core.infra_notifications import _batch_email_html, sca_email_html
from core.models import Finding

_BAD_CSS = ("display:flex", "display:grid", "display:inline-block", "calc(", "var(--", "position:", "float:")


def assert_outlook_safe(page: str) -> None:
    body = page.split("<body", 1)[1]
    for bad in _BAD_CSS:
        assert bad not in page.replace(" ", ""), f"Outlook'ta calismaz: {bad}"
    # Yerlesim div'le kurulmaz (margin/padding/arka plan/kenarlik Word'te yok sayilir); tek istisna gizli on izleme metni.
    for div in re.findall(r"<div[^>]*>", body):
        assert "mso-hide:all" in div, f"div yerlesimde kullanilamaz: {div}"
    for table in re.findall(r"<table[^>]*>", page):
        assert 'role="presentation"' in table, table
        assert "width=" in table or "cellpadding" in table, table
    # Her baslik hucresi kendi yazi tipini tasir (Word ic ice tabloda Times'a duser).
    for th in re.findall(r"<th[^>]*>", page):
        assert "font-family" in th, th
    # Ic bosluk genislige dahil: yoksa Gmail/tarayicida tablo kartin sagindan tasar (Outlook bu kurali yok sayar).
    for cell in re.findall(r'<t[dh] width="\d+" align=[^>]*>', page):
        assert "box-sizing:border-box" in cell, cell
    # Arka plan renkleri `bgcolor` ile de verilir (Word CSS arka plani her zaman cizmez).
    assert page.count("bgcolor=") >= 3
    assert "<script" not in page.lower()


def test_building_blocks_are_outlook_safe_and_escape_untrusted_text():
    rows = [
        eh.stat_cards([("Açık", 3, eh.C["text"], eh.C["head"]), ("Yeni", 1, eh.C["amber"], eh.C["amber_bg"])]),
        eh.heading("Başlık", "meta"),
        eh.data_table((("Kaynak", 60, "left"), ("Açık", 40, "right")), [["<b>x</b>", "1"]]),
        eh.callout("uyarı", eh.C["red"], eh.C["red_bg"]),
        *eh.footer_rows(link="https://panel.example/", link_label="Panelde aç", notes=["not"]),
    ]
    page = eh.document(rows, title="T <x>", preheader="özet", header_title="Başlık")
    assert_outlook_safe(page)
    assert "T &lt;x&gt;" in page and "<title>T <x>" not in page
    assert "v:roundrect" in page and 'href="https://panel.example/"' in page, "Outlook icin VML dugme"
    assert ">StackGuard</span>" in page, "bantta ad yazildigi gibi (buyuk harfe cevrilmez)"
    assert "mso-hide:all" in page, "on izleme metni Outlook'ta gizlenir"
    # Sutun genislikleri piksele cevrilir ve icerik genisligine tam oturur (sag kenarda kirpilma olmasin).
    widths = [int(w) for w in re.findall(r'<th width="(\d+)"', page)]
    assert sum(widths) == eh.INNER


def test_button_is_omitted_without_an_http_link():
    page = eh.document(eh.footer_rows(link="javascript:alert(1)", link_label="Aç", notes=[]), title="t")
    assert "javascript:" not in page and "roundrect" not in page


def test_alert_emails_are_outlook_safe():
    finding = Finding(id=7, repo_id=1, lockfile_path="package-lock.json", ecosystem="npm", purl="pkg:npm/x@1",
                      package_name="x<y>", version="1.0", canonical_vulnerability_id="CVE-2026-1", aliases=[],
                      severity_cvss_score=9.8, fix_status="PATCH_AVAILABLE", fix_version="2.0", kev=True,
                      first_seen_at=dt.datetime(2026, 1, 10, 6, 0, tzinfo=dt.timezone.utc))
    page = sca_email_html(finding, "acme/pay", "https://panel.example", tz_name="Europe/Istanbul")
    assert_outlook_safe(page)
    assert "x&lt;y&gt;" in page and "KEV" in page and ">Var<" in page and "/findings/7" in page

    batch = _batch_email_html("[Kritik] Altyapıda 2 yeni kritik bulgu", "Yeni kritik bulgular:", "10.01.2026 09:00 (TSİ)", 48,
                              ["[sunucu] db-01 (prod): CVE-2026-2 bash 5.1 (CVSS 9.8)", "[imaj] nginx: CVE-2026-3"], 3,
                              "https://panel.example/infra")
    assert_outlook_safe(batch)
    assert "… ve 3 kayıt daha" in batch and "db-01" in batch


def test_long_repo_name_stays_inside_its_column():
    """"DSC-RDI-Projects/ohs_image_processing" tek parca yazilinca Sorumlu sutununa tasiyordu (2026-12-15)."""
    name = "DSC-RDI-Projects/ohs_image_processing"
    item = DigestItem(source=1, ids=["CVE-2026-112398"], package="pillow", version="9.0", where="requirements.txt (PyPI)",
                      fix_status="PATCH_AVAILABLE", fix_version="10.0", cvss=9.8, kev=True, first_seen=None, days_left=2)
    row = OpenRow("repos", "CVE-2026-112398", name, item, owners="atanmamış")
    html = eh.table(_item_cols(True), _item_html([row], True), stack=True)
    assert name not in html and "DSC-RDI-Projects/</span><br>ohs_image_processing</td>" in html
    assert "overflow-wrap:break-word" in html
    assert "pillow" not in html and "10.0" not in html, "package and version are in the Excel file only"
    assert sum(int(w) for w in re.findall(r'<th width="(\d+)"', html)) == eh.INNER
    # Imaj adinda kayit yolu bolunmez; guvenilmeyen ad kacislanir.
    assert _name_html("ghcr.io/acme/app:1 (2e26275ed7a4)").startswith("ghcr.io/acme/app:1 ")
    assert "<b>" not in _name_html("a<b>/c<b>")


def _digest_item(n, **changes):
    item = DigestItem(source=1, ids=[f"CVE-2099-{n:04d}"], package=f"package-{n}", version="1.0", where="npm",
                      fix_status="PATCH_AVAILABLE", fix_version="2.0", cvss=8.2, kev=False, first_seen=None,
                      days_left=8)
    return replace(item, **changes)


def _digest_counts(items, *, hidden=(), names=None, owners=None):
    names = names or {1: "example/service"}
    parts = {"open": items, "closed": [], "stale": [], "hidden": list(hidden)}
    return {"repos": _high_counts(parts), "items": {"repos": parts}, "scope": "patchable", "names": {"repos": names},
            "owners": {"repos": owners or {}},
            "sources": {"repos": [{"id": key, "name": name, "checked": True} for key, name in names.items()]}}


def test_digest_body_limits_utf8_bytes_and_counts_omitted_findings_in_both_formats():
    items = [_digest_item(n, package=f"paket-ş-{n}", cvss=8.9 if n % 2 == 0 else 7.1) for n in range(398)]
    items += [_digest_item(398), _digest_item(399, kev=True, fix_status="FIX_UNKNOWN")]
    mail = build_digest(_digest_counts(items), attachment_name="digest.xlsx")
    ids = r"CVE-2099-\d{4}"
    html_ids = re.findall(ids, mail["html"])
    text_ids = re.findall(ids, mail["body"])
    assert len(mail["html"].encode("utf-8")) < 90_000
    assert html_ids == text_ids and html_ids[0] == "CVE-2099-0399"
    assert len(html_ids) == len(set(html_ids)) and 1 < len(html_ids) < len(items)
    assert [int(v.rsplit("-", 1)[1]) % 2 for v in text_ids[1:]] == sorted(
        int(v.rsplit("-", 1)[1]) % 2 for v in text_ids[1:])
    for part in ("html", "body"):
        assert re.findall(r"… ve (\d+) açık daha ekteki Excel dosyasında\.", mail[part]) == [str(400 - len(text_ids))]


def test_digest_keeps_distinct_findings_with_the_same_display_id():
    prefix = "GHSA-" + "x" * 63
    counts = _digest_counts([_digest_item(1, days_left=-1), _digest_item(1, kev=True, package="affected-library"),
                             _digest_item(2, ids=[prefix + "a"]), _digest_item(3, ids=[prefix + "b"])])
    mail = build_digest(counts)
    for part in ("html", "body"):
        assert mail[part].count("CVE-2099-0001") == 2
        assert mail[part].count("GHSA-") == 2
    overdue, kev = [line for line in mail["body"].splitlines() if line.startswith("CVE-2099-0001")]
    assert "1 gün gecikti" in overdue and "aktif istismar" not in overdue
    assert "aktif istismar" in kev


def test_digest_shows_owners_with_and_without_in_scope_findings_and_escapes_values():
    item = _digest_item(1, ids=['CVE-X<id>&"'], package="pkg<name>", version="installed<version>",
                        fix_version="fixed<version>")
    hidden = _digest_item(2, source=2, fix_status="FIX_UNKNOWN")
    kev = _digest_item(3, cvss=7.2, kev=True, fix_status="FIX_UNKNOWN", fix_version=None)
    names = {1: "example/service<repo>", 2: "example/quiet"}
    owners = {1: [SourceOwner(1, "one", "Owner<one>", None, True)],
              2: [SourceOwner(2, "two", "Owner Two", None, True)]}
    mail = build_digest(_digest_counts([item, kev], hidden=[hidden], names=names, owners=owners))
    assert_outlook_safe(mail["html"])
    assert "example/quiet: açık 0, yeni 0, kapanan 0 · sorumlu: Owner Two" in mail["body"]
    assert "Owner Two</td>" in mail["html"]
    assert "example/service<repo>: açık 2, yeni 0, kapanan 0 · sorumlu: Owner<one>" in mail["body"]
    for value in (item.ids[0], "service<repo>", "Owner<one>"):
        assert value not in mail["html"] and eh.esc(value) in mail["html"]
    for part in ("html", "body"):
        assert "1 açık kapsam ayarı nedeniyle listede yok." in mail[part]
        assert "CVE-2099-0002" not in mail[part]
        for value in ("pkg<", "pkg&lt;", "installed", "fixed<", "fixed&lt;"):
            assert value not in mail[part], "no package or version in the mail"
    no_hidden = build_digest(_digest_counts([item]))
    assert "listede yok" not in no_hidden["body"] and "listede yok" not in no_hidden["html"]


def test_same_id_in_several_packages_is_one_row_only_when_everything_shown_is_equal():
    alpha = _digest_item(4, package="alpha", days_left=3)
    mail = build_digest(_digest_counts([alpha, replace(alpha, package="beta")]))
    line, = [line for line in mail["body"].splitlines() if line.startswith("CVE-2099-0004")]
    assert "example/service (2 paket)" in line and mail["html"].count("CVE-2099-0004") == 1 and "2 paket" in mail["html"]
    assert "Açık: 2 ·" in mail["body"], "the number still counts findings"
    for change in ({"days_left": 6}, {"fix_status": "FIX_UNKNOWN"}, {"cvss": 8.3}, {"kev": True}):
        mail = build_digest(_digest_counts([alpha, replace(alpha, package="beta", **change)]))
        assert mail["body"].count("CVE-2099-0004") == mail["html"].count("CVE-2099-0004") == 2, change
        assert "paket" not in mail["body"] and "paket" not in mail["html"]


def test_patch_word_is_bold_and_coloured_in_its_own_column():
    items = [_digest_item(n, fix_status=s) for n, s in enumerate(("PATCH_AVAILABLE", "NO_FIX_YET", "FIX_UNKNOWN"))]
    html = build_digest(_digest_counts(items))["html"]
    assert re.findall(r"<th[^>]*>([^<]+)</th>", html)[:6] == ["CVE", "Kaynak", "Sorumlu", "CVSS", "Yama", "Durum"]
    for word, color in (("Var", "green"), ("Yok", "red"), ("Belirsiz", "muted")):
        assert f'<b class="y" style="color:{eh.C[color]};">{word}</b>' in html


def test_overflow_names_only_actual_excel_rows(monkeypatch):
    from openpyxl import Workbook

    from core import digest_report

    monkeypatch.setattr(digest_report, "MAX_ROWS", 3)
    # The body prefers CVSS within the non-urgent section. Excel prefers the nearest deadline.
    items = [_digest_item(n, cvss=8.9 if n < 100 else 7.0, days_left=20 if n < 100 else 4) for n in range(400)]
    counts = _digest_counts(items)
    monkeypatch.setattr(digest_report, "_source_names", lambda session, key, items: counts["names"][key])
    workbook = Workbook()
    attachment_rows = digest_report.digest_list_rows(None, counts)["open"]
    digest_report._open_sheet(workbook.active, attachment_rows, "UTC", counts)
    excel_ids = {row[4] for row in workbook.active.iter_rows(min_row=2, values_only=True) if row[4]}
    mail = build_digest(counts, attachment_name="digest.xlsx")
    visible = set(re.findall(r"CVE-2099-\d{4}", mail["body"]))
    assert len(excel_ids) == 3 and visible and not (excel_ids & visible)
    for part in ("body", "html"):
        assert f"{len(excel_ids - visible)} açık daha ekteki Excel dosyasında" in mail[part]
        assert f"{len(items) - len(visible | excel_ids)} açık daha panelde" in mail[part]
        assert "Tüm açıklar ekteki Excel dosyasında" not in mail[part]
