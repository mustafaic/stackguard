"""Ayarlar (yalniz admin): entegrasyonlar (GitHub, NetBox).

Tarama zamanlamasi `app/routes_schedule.py` ("Tarama plani"), bildirim kanallari/olaylari ve gunluk ozet
`app/routes_notifications.py` ("Bildirimler") sayfalarina tasindi (2026-12-06). Form adresleri
(`/settings/...`) geriye uyum icin degismedi. `_settings` bu uc modulde ORTAK nesnedir."""

from __future__ import annotations

import logging
from typing import Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Form
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.i18n import gettext as _
from app.auth_service import record_audit
from app.csrf import require_csrf
from app.deps import get_db, render_page, require_admin
from core.backup_crypto import InvalidToken, decrypt_bytes, encrypt_bytes, load_fernet_key
from core.config import load_settings
from core.models import User
from core.netbox_client import NetboxError, check_connection
from core.settings_store import (
    DEFAULT_GITHUB,
    DEFAULT_NETBOX,
    GITHUB_KEY,
    NETBOX_KEY,
    get_setting,
    set_setting,
)

LOG = logging.getLogger(__name__)
router = APIRouter()

_settings = load_settings()

def _netbox_fernet_key() -> Optional[bytes]:
    if not _settings.netbox_encryption_key_path:
        return None
    try:
        return load_fernet_key(_settings.netbox_encryption_key_path)
    except OSError:
        LOG.error("NETBOX_ENCRYPTION_KEY_PATH okunamadi: %s", _settings.netbox_encryption_key_path)
        return None


def _encrypt_netbox_key(api_key: str) -> str:
    key = _netbox_fernet_key()
    if key is None:
        raise RuntimeError("netbox_encryption_key_path yapilandirilmamis")
    return encrypt_bytes(api_key.encode("utf-8"), key).decode("ascii")


def _decrypt_netbox_key(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    key = _netbox_fernet_key()
    if key is None:
        return None
    try:
        return decrypt_bytes(token.encode("ascii"), key).decode("utf-8")
    except InvalidToken:
        LOG.error("NetBox API key'i cozulemedi (anahtar degismis olabilir)")
        return None


def _settings_context(db: DbSession) -> dict:
    netbox = {**DEFAULT_NETBOX, **(get_setting(db, NETBOX_KEY) or {})}
    github = {**DEFAULT_GITHUB, **(get_setting(db, GITHUB_KEY) or {})}
    return {
        "netbox": {**netbox, "configured": bool(netbox.get("api_key_encrypted"))},
        "netbox_crypto_ready": _settings.netbox_encryption_key_path is not None,
        "github": github,
        "github_base_url_default": _settings.github_api_base_url,
        "github_app_configured": bool(
            _settings.github_app_id and _settings.github_app_installation_id and _settings.github_app_private_key_path),
    }


@router.get("/settings")
def settings_page(request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    return render_page(request, "settings.html", _settings_context(db), user=user)


@router.post("/settings/netbox")
def update_netbox(
    request: Request,
    base_url: str = Form(""),
    api_key: str = Form(""),
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    existing = {**DEFAULT_NETBOX, **(get_setting(db, NETBOX_KEY) or {})}
    base_url = base_url.strip().rstrip("/")
    api_key = api_key.strip()
    api_key_encrypted = existing.get("api_key_encrypted")
    if base_url:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("NetBox adresi geçerli bir URL olmalı (http(s)://...).")},
                user=user, status_code=400,
            )
    if api_key:
        if _settings.netbox_encryption_key_path is None:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("Sunucuda NETBOX_ENCRYPTION_KEY_PATH yapılandırılmamış -- RUNBOOK.md'ye bakın.")},
                user=user, status_code=400,
            )
        api_key_encrypted = _encrypt_netbox_key(api_key)
    value = {"base_url": base_url, "api_key_encrypted": api_key_encrypted}
    set_setting(db, NETBOX_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_netbox_updated", "settings", NETBOX_KEY, {"base_url": base_url, "configured": bool(api_key_encrypted)})
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("NetBox ayarları kaydedildi.")},
        user=user,
    )


@router.post("/settings/netbox/test")
def test_netbox(
    request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    netbox = {**DEFAULT_NETBOX, **(get_setting(db, NETBOX_KEY) or {})}
    api_key = _decrypt_netbox_key(netbox.get("api_key_encrypted"))
    if not netbox.get("base_url") or not api_key:
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("Önce NetBox adresini ve API key'ini kaydedin.")},
            user=user, status_code=400,
        )
    try:
        check_connection(netbox["base_url"], api_key)
    except NetboxError:
        LOG.exception(_("NetBox bağlantı testi başarısız"))
        return render_page(
            request, "settings.html",
            {**_settings_context(db), "error": _("NetBox'a bağlanılamadı (sunucu loglarına bakın).")},
            user=user, status_code=502,
        )
    record_audit(db, user, "settings_netbox_test_ok", "settings", NETBOX_KEY, {})
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": _("NetBox bağlantısı doğrulandı.")},
        user=user,
    )


@router.post("/settings/github")
def update_github(
    request: Request, api_base_url: str = Form(""), db: DbSession = Depends(get_db),
    user: User = Depends(require_admin), _csrf: None = Depends(require_csrf),
):
    """GitHub App icin API adresi (GHE kullanan sirketler icin -- ör. https://ghe.sirket.local/api/v3).
    Bos deger = env varsayilanina (core/config.py GITHUB_API_BASE_URL) don. Uygulamanin KIMLIGI
    (app id/installation id/private key) env'de kalir -- GHE'ye gecis icin onlarin da guncellenip
    orchestrator'in yeniden baslatilmasi gerekir, bu form sadece adresi degistirir."""
    api_base_url = api_base_url.strip().rstrip("/")
    if api_base_url:
        parts = urlsplit(api_base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return render_page(
                request, "settings.html",
                {**_settings_context(db), "error": _("GitHub API adresi geçerli bir URL olmalı (https://host/api/v3 gibi).")},
                user=user, status_code=400,
            )
    value = {"api_base_url": api_base_url}
    set_setting(db, GITHUB_KEY, value, updated_by_user_id=user.id)
    record_audit(db, user, "settings_github_updated", "settings", GITHUB_KEY, value)
    return render_page(
        request, "settings.html",
        {**_settings_context(db), "flash_ok": "GitHub adresi kaydedildi."},
        user=user,
    )
