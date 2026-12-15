"""E-posta HTML'i masaustu Outlook'ta (Word motoru) bozulmasin diye yapisal kurallar (core/email_html.py).
Gercek gorunum Word motoruyla elle dogrulandi (Outlook ile ayni render motoru); bu testler kurallarin geri
alinmasini engeller."""

import datetime as dt
import re

from core import email_html as eh
from core.digest import CriticalRow, DigestItem, _critical_rows_html, _name_html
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
    assert "x&lt;y&gt;" in page and "KEV" in page and "Güncelle → 2.0" in page and "/findings/7" in page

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
    html = "".join(_critical_rows_html([CriticalRow("repos", "CVE-2026-112398", name, item, packages=2, owners="atanmamış")]))
    assert name not in html and "DSC-RDI-Projects/</span><br>ohs_image_processing<br>" in html
    assert "2 paket" in html and "overflow-wrap:break-word" in html
    assert sum(int(w) for w in re.findall(r'<th width="(\d+)"', html)) == eh.INNER
    # Imaj adinda kayit yolu bolunmez; guvenilmeyen ad kacislanir.
    assert _name_html("ghcr.io/acme/app:1 (2e26275ed7a4)").startswith("ghcr.io/acme/app:1 ")
    assert "<b>" not in _name_html("a<b>/c<b>")
