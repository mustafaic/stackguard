"""Profil menusu araligi ve cekmece perdesi, GERCEK tarayicida (Chromium) olculur: iki kusur salt CSS metnine bakilarak
yakalanamaz (aralik, bitisik kardes kurali + form sarmalinin birlesiminden; serit, scrollbar-gutter'in ayirdigi alandan
gelir). Sayfa gercek uygulamadan (TestClient) uretilir, tarayici isteklerini ona yonlendirilir; sunucu/port gerekmez.

Gerekenler: DATABASE_URL (gercek Postgres) + `playwright` paketi + kurulu Chromium. Test imajinda ikisi de yoktur, orada
atlanir; calistirmak icin: `pip install playwright && playwright install --with-deps chromium`."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")
sync_api = pytest.importorskip("playwright.sync_api", reason="playwright kurulu degil")

if DATABASE_URL:
    os.environ.setdefault("SESSION_COOKIE_SECURE", "false")
    from fastapi.testclient import TestClient

    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from core import auth
    from core.models import User

PASSWORD = "Str0ng!Passw0rd#2026"
ORIGIN = "http://testserver"
SKIP_HEADERS = {"content-length", "content-encoding", "transfer-encoding", "connection"}


@pytest.fixture()
def client():
    engine = create_engine(DATABASE_URL, future=True)
    with engine.begin() as conn:
        for table in ("api_tokens", "audit_log", "sessions", "users"):
            conn.execute(text(f"DELETE FROM {table}"))
    with sessionmaker(bind=engine, future=True)() as s:
        s.add(User(username="admin1", password_hash=auth.hash_password(PASSWORD), role="admin", is_active=True))
        s.commit()
    c = TestClient(app)
    c.get("/login")
    resp = c.post("/login", data={"username": "admin1", "password": PASSWORD,
                                  "csrf_token": c.cookies.get(CSRF_COOKIE_NAME)}, follow_redirects=False)
    assert resp.status_code in (302, 303), resp.text
    yield c
    engine.dispose()


@pytest.fixture()
def browser():
    with sync_api.sync_playwright() as p:
        try:
            # Gercek (15px) kaydirma cubugu: playwright'in varsayilani onu gizler, kusur da gorunmez olur.
            b = p.chromium.launch(ignore_default_args=["--hide-scrollbars"])
        except Exception as exc:  # Chromium kurulu degil
            pytest.skip(f"Chromium acilamadi: {exc}")
        yield b
        b.close()


def _page(browser, client, width, height, scheme):
    ctx = browser.new_context(viewport={"width": width, "height": height}, color_scheme=scheme, locale="tr-TR")
    page = ctx.new_page()

    def forward(route):
        req = route.request
        resp = client.request(req.method, req.url.removeprefix(ORIGIN), follow_redirects=False)
        headers = {k: v for k, v in resp.headers.items() if k.lower() not in SKIP_HEADERS}
        route.fulfill(status=resp.status_code, headers=headers, body=resp.content)

    page.route(f"{ORIGIN}/**", forward)
    page.goto(f"{ORIGIN}/audit-log")
    page.evaluate("document.querySelector('main').style.minHeight = '3000px'")  # sayfa kayabilsin: scrollbar gorunur
    return ctx, page


def _until(page, expression, timeout_ms=3000):
    """wait_for_function sayfanin CSP'sine (script-src 'self', eval yok) takilir; protokol uzerinden yoklariz."""
    waited = 0
    while not page.evaluate(expression):
        assert waited < timeout_ms, f"zaman asimi: {expression}"
        page.wait_for_timeout(50)
        waited += 50


def _dimmed_background(page):
    """--bg'nin uzerine --overlay (yari saydam) bindirilmis renk, (r, g, b)."""
    bg, overlay = page.evaluate("""() => {
        const read = v => { const e = document.createElement('div'); e.style.background = `var(${v})`;
            document.body.append(e); const c = getComputedStyle(e).backgroundColor; e.remove();
            return c.match(/[\\d.]+/g).map(Number); };
        return [read('--bg'), read('--overlay')];
    }""")
    alpha = overlay[3]
    return tuple(b * (1 - alpha) + o * alpha for b, o in zip(bg[:3], overlay[:3]))


def _pixel(page, x, y):
    from PIL import Image

    return Image.open(io.BytesIO(page.screenshot())).convert("RGB").getpixel((x, y))


@pytest.mark.parametrize("width,height", [(1440, 900), (360, 700)])
def test_account_menu_items_are_evenly_spaced(browser, client, width, height):
    ctx, page = _page(browser, client, width, height, "light")
    if width < 1100:
        page.click("#sidebar-toggle")
    page.click("summary.account-row")
    page.wait_for_selector(".account-panel .menu-option")
    page.wait_for_timeout(450)  # acilis animasyonu (olcek) bitsin; yoksa araliklar kuculmus olculur
    boxes = page.evaluate("""() => {
        const probe = document.createElement('div');
        probe.style.cssText = 'position:absolute;width:var(--space-1)';
        document.body.append(probe);
        const token = probe.getBoundingClientRect().width;
        probe.remove();
        const rows = [...document.querySelectorAll('.account-panel .menu-option')].map(e => e.getBoundingClientRect());
        return {token, gaps: rows.slice(1).map((r, i) => r.top - rows[i].bottom), heights: rows.map(r => r.height)};
    }""")
    ctx.close()
    assert len(boxes["gaps"]) == 2
    assert boxes["gaps"][0] == pytest.approx(boxes["gaps"][1], abs=0.01), boxes   # eskiden 5px ve 1px
    assert boxes["gaps"][0] == pytest.approx(boxes["token"], abs=0.01), boxes      # bosluk tokeninden
    assert max(boxes["heights"]) - min(boxes["heights"]) < 0.5, boxes


@pytest.mark.parametrize("scheme", ["dark", "light"])
@pytest.mark.parametrize("width", [1099, 768, 360])
def test_drawer_backdrop_covers_scrollbar_strip_without_layout_shift(browser, client, width, scheme):
    ctx, page = _page(browser, client, width, 700, scheme)
    gutter = page.evaluate("innerWidth - document.documentElement.clientWidth")
    assert gutter > 0, "gorunur kaydirma cubugu yok: bu test bir sey olcmez"
    page.mouse.move(width // 2, 300)
    page.mouse.wheel(0, 500)
    _until(page, "scrollY > 0")
    scrolled = page.evaluate("scrollY")
    main_left = lambda: page.evaluate("document.querySelector('main').getBoundingClientRect().left")  # noqa: E731
    before = main_left()

    page.click("#sidebar-toggle")
    page.wait_for_timeout(450)
    assert main_left() == before                                  # sayfa yana kaymadi
    assert page.evaluate("scrollY") == scrolled                   # dikey konum korundu
    expected = _dimmed_background(page)                           # sayfa zemini + perde, tokenlerden hesaplanir
    for x in (width - 1, width - gutter // 2, width - gutter):    # serit: her noktada karartilmis zemin tonu
        got = _pixel(page, x, 400)
        assert all(abs(g - e) <= 2 for g, e in zip(got, expected)), (x, got, expected)

    page.mouse.click(width - gutter - 4, 300)                     # perdeye tikla: kapanir
    _until(page, "!document.getElementById('sidebar').classList.contains('open')")
    assert main_left() == before
    assert page.evaluate("scrollY") == scrolled
    page.mouse.move(width // 2, 300)
    page.mouse.wheel(0, 300)                                      # kilit kalkti: kaydirma calisir
    _until(page, f"scrollY > {scrolled}")
    ctx.close()


def test_drawer_strip_is_darker_than_page_background(browser, client):
    """Olcumun kendisini sinar: perde kapaliyken serit sayfa zemininde, acikken karanlik olmali."""
    ctx, page = _page(browser, client, 1099, 700, "light")
    gutter = page.evaluate("innerWidth - document.documentElement.clientWidth")
    closed = sum(_pixel(page, 1099 - 2, 400))
    page.click("#sidebar-toggle")
    page.wait_for_timeout(450)
    opened = sum(_pixel(page, 1099 - 2, 400))
    ctx.close()
    assert gutter > 0 and opened < closed * 0.75, (closed, opened)
