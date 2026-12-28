"""Guvenlik response header'lari (master_prompt.md 5 "CSRF/CSP").

Sadece YANIT header'i ekler, istek govdesine dokunmaz -- CSRF'teki
(app/csrf.py) govde-yeniden-oynatma sorunuyla karsilasilmaz.

CSP `script-src 'self'`: panelin TUM JavaScript'i kendi kodumuzdur ve
`app/static/` altindan servis edilir -- hicbir CDN veya ucuncu taraf
kutuphane YOK (2026-11-11: daha once vendor edilen htmx hicbir sayfada
kullanilmadigi icin kaldirildi). Inline <script> KULLANILMAZ (nonce
gerektirmeden 'self' yeterli)."""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "base-uri 'self'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        if not request.url.path.startswith("/static/") and response.headers.get("content-type", "").startswith("text/html"):
            # Sayfalar tarayici onbellegine / geri-ileri bellegine yazilmaz (2026-12-28): cikistan sonra geri tusu
            # oturum acik bir sayfa gostermesin, geri gelinen sayfa guncel veriyle sunucudan gelsin (app/static/history.js).
            response.headers["Cache-Control"] = "no-store"
        if request.url.path.startswith("/static/"):
            # Surumlu adres (?v=<icerik ozeti>, app/deps.py asset_url) degismez: uzun onbellek guvenli. Surumsuz
            # istek her seferinde sunucuya sorulur (ETag ile 304) -- tarayici eski CSS/JS'i sezgisel olarak gunlerce
            # tutmasin (2026-12-11: Chrome yeni kurulumda eski menus.js'i kullaniyordu, "..." menusu acilmiyordu).
            response.headers["Cache-Control"] = (
                "public, max-age=31536000, immutable" if request.query_params.get("v") else "no-cache")
        return response
