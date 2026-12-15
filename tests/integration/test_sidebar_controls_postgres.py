"""Uygulama adi (sekme, sidebar, giris) ve sidebar altindaki tema/dil anahtarlari.
Gercek Postgres gerekir (bkz. test_app_panel_postgres.py'deki ayni kurallar)."""

from __future__ import annotations

import os
import re
import sys
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

DATABASE_URL = os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL ayarli degil (gercek Postgres gerekir)")

if DATABASE_URL:
    os.environ.setdefault("SESSION_COOKIE_SECURE", "false")
    from fastapi.testclient import TestClient

    from app.csrf import CSRF_COOKIE_NAME
    from app.main import app
    from core import auth
    from core.models import User

PASSWORD = "Str0ng!Passw0rd#2026"


@pytest.fixture()
def client():
    engine = create_engine(DATABASE_URL, future=True)
    with engine.begin() as conn:
        for table in ("api_tokens", "audit_log", "sessions", "users"):
            conn.execute(text(f"DELETE FROM {table}"))
    with sessionmaker(bind=engine, future=True)() as s:
        s.add(User(username="admin1", password_hash=auth.hash_password(PASSWORD), role="admin", is_active=True))
        s.commit()
    yield TestClient(app)
    engine.dispose()


def _login(client):
    client.get("/login")
    resp = client.post("/login", data={"username": "admin1", "password": PASSWORD,
                                       "csrf_token": client.cookies.get(CSRF_COOKIE_NAME)}, follow_redirects=False)
    assert resp.status_code in (302, 303), resp.text


def _prefs(html):
    """Tema + dil dugmeleri: (kutunun tamami, dil formunun gizli alanlari, dil dugmesinin degeri)."""
    assert html.count('class="prefs"') == 1
    box = re.search(r'<div class="prefs">.*?</form>\s*</div>', html, re.S).group(0)
    form = re.search(r'<form method="post" action="/lang">.*?</form>', box, re.S).group(0)
    hidden = {k: unescape(v) for k, v in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form)}
    return box, hidden, re.findall(r'<button type="submit" name="lang" value="(\w+)"', form)


class _Nesting(HTMLParser):
    """Dugme/link icinde dugme var mi, tema ve dil dugmeleri hangi kapsayicilarin icinde?"""

    VOID = {"input", "img", "br", "meta", "link", "hr"}

    def __init__(self, html):
        super().__init__()
        self.stack, self.parents, self.nested = [], [], []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        classes = (dict(attrs).get("class") or "").split()
        if tag in ("button", "a", "summary") and any(t in ("button", "a", "summary") for t, _c in self.stack):
            self.nested.append(tag)
        if "pref-btn" in classes:
            self.parents.append(list(self.stack))
        if tag not in self.VOID:
            self.stack.append((tag, classes))

    def handle_endtag(self, tag):
        while self.stack and self.stack.pop()[0] != tag:
            pass


def test_app_name_in_title_sidebar_and_login(client):
    login = client.get("/login").text
    _login(client)
    page = client.get("/users").text
    for html in (login, page):
        assert "<title>StackGuard</title>" in html
        assert "Scanner Panel" not in html
    assert re.search(r'class="auth-brand">.*?</span> StackGuard</span>', login, re.S)
    assert login.count("auth-brand") == 1
    # Mobil ust cubuk + sidebar
    assert len(re.findall(r'<div class="brand">.*?</span> StackGuard</div>', page, re.S)) == 2


@pytest.mark.parametrize("path", ["/findings?view=all&q=a%26b", "/login?next=%2Fusers"])
def test_language_form_returns_to_same_page_and_query(client, path):
    if not path.startswith("/login"):
        _login(client)
    _box, hidden, target = _prefs(client.get(path).text)
    assert target == ["en"]
    # Formun kendi alanlari yeter: JS gerekmez.
    resp = client.post("/lang", data={**hidden, "lang": "en"}, follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == path
    html = client.get(path).text
    assert '<html lang="en">' in html
    _box, hidden, target = _prefs(html)
    assert target == ["tr"]
    resp = client.post("/lang", data={**hidden, "lang": "tr"}, follow_redirects=False)
    assert resp.headers["location"] == path
    assert '<html lang="tr">' in client.get(path).text


LABELS = {
    "tr": ("Açık temaya geç", "Koyu temaya geç", "EN", "İngilizceye geç (English)"),
    "en": ("Switch to light theme", "Switch to dark theme", "TR", "Switch to Turkish (Türkçe)"),
}


@pytest.mark.parametrize("lang", ["tr", "en"])
def test_theme_and_language_buttons_are_labelled(client, lang):
    client.cookies.set("lang", lang)
    login = client.get("/login").text
    _login(client)
    light, dark, text_, label = LABELS[lang]
    for html in (login, client.get("/users").text):
        box = _prefs(html)[0]
        assert box.count('class="pref-btn') == 2
        assert re.search(rf'<button type="button" class="pref-btn js-theme-toggle"[^>]* data-label-light="{light}" data-label-dark="{dark}">', box)
        assert "theme-icon-sun" in box and "theme-icon-moon" in box
        assert re.search(rf'class="pref-btn" title="{re.escape(label)}" aria-label="{re.escape(label)}">{text_}</button>', box)


def test_rendered_theme_button_is_wired_to_the_served_script(client):
    """Sayfadaki dugme ile sayfanin yukledigi betik ayni sinif ve etiket adlarini kullanmali.
    Davranisin kendisi: tests/unit/test_theme_toggle.py."""
    login = client.get("/login").text
    _login(client)
    for html in (login, client.get("/users").text):
        sources = [unescape(src) for src in re.findall(r'<script\b[^>]*\bsrc="([^"]*/theme\.js[^"]*)"', html)]
        assert len(sources) == 1, "sayfa theme.js'i yuklemiyor"
        served = client.get(sources[0])
        assert served.status_code == 200
        script = re.sub(r"^\s*//.*$", "", served.text, flags=re.M)
        selector = re.search(r"""querySelectorAll\('\.([\w-]+)'\)""", script).group(1)
        prefix = re.search(r"""getAttribute\('(data-[\w-]+-)' \+ next\)""", script).group(1)
        buttons = [b for b in re.findall(r"<button\b[^>]*>", html)
                   if selector in re.search(r'class="([^"]*)"', b).group(1).split()]
        assert len(buttons) == 1 and buttons[0] in _prefs(html)[0]
        for theme in ("light", "dark"):
            assert re.search(rf' {prefix}{theme}="[^"]+"', buttons[0])


def test_buttons_sit_in_profile_row_outside_the_menu(client):
    _login(client)
    page = client.get("/users").text
    tree = _Nesting(page)
    assert tree.nested == []
    assert len(tree.parents) == 2
    for parents in tree.parents:
        assert "account-identity" in [c for _t, cs in parents for c in cs]
        assert not {"details", "summary"} & {t for t, _cs in parents}
    # Eski, boydan boya satir yok: .account icinde yalniz profil satiri var.
    assert not re.search(r"seg-theme|seg-lang|js-theme-set|prefs-floating", page)
    assert re.search(r'<div class="account">\s*<div class="account-identity">', page)
    assert re.search(r'<div class="prefs">.*?</form>\s*</div>\s*</div>\s*</div>\s*</aside>', page, re.S)


def test_signed_out_pages_show_buttons_in_brand_line(client):
    for path, status in (("/login", 200), ("/boyle-bir-sayfa-yok", 404)):
        resp = client.get(path, headers={"accept": "text/html"})
        assert resp.status_code == status
        tree = _Nesting(resp.text)
        assert tree.nested == [] and len(tree.parents) == 2
        assert all(["auth-brand"] in [cs for _t, cs in parents] for parents in tree.parents)


def test_long_user_name_stays_readable(client):
    name = "Örnek Çok Uzun Adlı <Deneme> Kullanıcısı Soyadıuzun"
    engine = create_engine(DATABASE_URL, future=True)
    with engine.begin() as conn:
        conn.execute(text("UPDATE users SET full_name = :n"), {"n": name})
    engine.dispose()
    _login(client)
    title, shown = re.search(r'<span class="who-name" title="([^"]*)">([^<]*)</span>', client.get("/users").text).groups()
    assert unescape(title) == unescape(shown) == name
