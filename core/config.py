"""Paylaşılan ortam değişkeni tabanlı config (master_prompt.md kural 6:
bilinmeyenleri varsayma, konfigürasyona çevir).

Tüm servisler (orchestrator/app/watchdog) bu modülü kullanır. Hiçbir alan
koda gömülü sabit değer taşımaz; test/gelistirme varsayilanlari acikca
isaretlenmistir.
"""

from __future__ import annotations

from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", case_sensitive=False, extra="ignore")

    service_name: str = "service"

    database_url: str

    github_api_base_url: str = "https://api.github.com"
    github_app_id: Optional[str] = None
    github_app_installation_id: Optional[str] = None
    # Docker secret/dosya yolu (master_prompt.md 5. Guvenlik: private key
    # yalnizca orchestrator'da, 0400). Gercek key degeri ASLA burada/env'de
    # duz metin olarak tutulmaz, sadece dosya yolu tutulur.
    github_app_private_key_path: Optional[str] = None

    poll_interval_seconds: int = 60
    claim_loop_interval_seconds: float = 2.0
    job_lock_duration_seconds: int = 120
    job_max_attempts: int = 5
    debounce_window_seconds: int = 20

    # Asama 2: Hat A/B + worker staging (master_prompt.md 3.2, 3.3).
    staging_dir: str = "/staging"
    db_cache_dir: str = "/dbs"
    # Secret taramasi (gitleaks): repolarin kalici bare mirror'lari (worker'a salt-okunur baglanir).
    # Kapatilirsa repo kontrolunde secret taramasi atlanir (mirror tutulmaz). Bkz. orchestrator/secret_scan.py.
    secret_scan_enabled: bool = True
    git_mirrors_dir: str = "/mirrors"
    # deploy/Dockerfile.worker ARG GITLEAKS_VERSION ile AYNI tutulmali: surum degisince secret taramasi
    # tum gecmisi bastan tarar (yeni kurallar eski commit'lere de uygulansin).
    gitleaks_version: str = "8.30.1"
    # GitHub baglantilari (2026-12-11): token'in gordugu repo listesinin yenilenme araligi (yeni repo / erisimi
    # kalkan repo bu aralikla fark edilir; panelden "Simdi senkronize et" her zaman hemen calistirir).
    connection_sync_interval_hours: float = 6
    # Ayna ve ozet periyotlari gunluk repo kontrolunden bagimsizdir.
    daily_jobs_interval_hours: int = 24  # gunluk ozet periyodu (geriye uyum icin ad korundu)
    mirror_sync_interval_hours: int = 24
    # V3 R2: ek branch/tag taramasi. Varsayilan KAPALI (hicbir ek GitHub cagrisi yok).
    #   EXTRA_REFS_BRANCH_PATTERNS="release/*,production"   EXTRA_REFS_LAST_TAGS=3
    extra_refs_branch_patterns: str = ""
    extra_refs_last_tags: int = 0
    extra_refs_max_per_repo: int = 10
    # V3 R7: uctan uca canary periyodu (saat).
    canary_interval_hours: int = 24
    # master_prompt.md 3.3/4.6: taze olmayan DB hicbir bulguyu kapatamaz.
    advisory_max_age_seconds: int = 48 * 3600

    # V3-2: imaj CVE taramasi (D1, D3-D6). Varsayilan KAPALI: acilana kadar Dockerfile/
    # compose referansi toplanmaz, registry'ye/Trivy DB mirror'ina baglanilmaz.
    image_scan_enabled: bool = False
    # Baglanilabilecek registry alan adlari (virgullu; egress allowlist'in uygulama tarafi karsiligi,
    # SSRF korumasi). BOS = hicbir registry'ye baglanilmaz (varsayilan): imaj adini public bir
    # registry'ye gondermek ops'un bilincli karari olmali. Kurum ici registry buraya yazilir.
    # Panelden DEGISTIRILEMEZ.
    image_registry_allowlist: str = ""
    # `DOCKER_CONFIG` dizini (icinde config.json, PULL-ONLY kimlik). Bos = anonim cekim.
    image_registry_docker_config_dir: Optional[str] = None
    image_platform: str = "linux/amd64"
    image_max_compressed_bytes: int = 1536 * 1024 * 1024  # manifestteki katman toplami; asilirsa CEKILMEZ
    image_max_layers: int = 120
    image_min_free_bytes: int = 3 * 1024**3  # image_store'ta bu kadar bos yer yoksa cekim ertelenir
    image_store_dir: str = "/images"
    trivy_db_dir: str = "/trivy_db"
    trivy_db_repository: str = ""  # bos = Trivy varsayilani (mirror.gcr.io -> ghcr.io); ic mirror icin doldurulur
    trivy_db_max_age_seconds: int = 72 * 3600  # DB'nin YAYIN (UpdatedAt) yasi bundan eskiyse hicbir imaj bulgusu kapanmaz
    trivy_binary: str = "/usr/local/bin/trivy"
    # K4: OS paketlerinde ikinci motor (Grype), imaj ve sunucu taramasinda birlesim. Kapatilirsa Grype'in
    # bildirdigi bulgular otomatik KAPANMAZ. DB ~3.5 GB (2 surum tutulur); dis alan adi grype.anchore.io.
    grype_enabled: bool = True
    grype_binary: str = "/usr/local/bin/grype"
    grype_db_dir: str = "/grype_db"
    grype_db_update_url: str = ""  # bos = https://grype.anchore.io/databases; ic mirror icin doldurulur
    grype_db_max_age_seconds: int = 120 * 3600  # DB'nin YAYIN yasi; asilirsa hicbir bulgu kapanmaz
    # RHEL KAPISI: gercek RHEL lab dogrulamasi onaylanmadan prod RHEL sunucularinda eslestirme YOK.
    rhel_validated: bool = False
    image_cycle_interval_hours: float = 6
    trivy_db_sync_interval_hours: float = 12  # NextUpdate gelmediyse indirme ATLANIR (ucuz); basarisizlikta en az 1 saat ara
    image_resolve_interval_hours: float = 24  # etiket -> digest yeniden cozum (etiketler hareket eder)
    image_max_resolutions_per_cycle: int = 300
    image_max_pulls_per_cycle: int = 5
    image_pull_timeout_seconds: int = 900
    image_scan_timeout_seconds: int = 600
    image_unreferenced_sbom_retention_days: int = 14
    # A2: hostta CALISAN imajlar da registry'den cekilip taransin (IMAGE_SCAN_ENABLED ile birlikte). Host paket
    # taramasindan (HOST_DRY_INVENTORY) bagimsizdir; hosta hicbir ek komut gitmez.
    host_image_scan_enabled: bool = False
    # A2: hosttan `docker save` arsivi alma/ice aktarma (elle, sunucu basina kurulum). VARSAYILAN KAPALI.
    host_image_save_enabled: bool = False
    image_import_dir: str = "/import"
    image_save_max_bytes: int = 3 * 1024**3  # sikistirilmamis arsiv ust siniri
    image_save_timeout_seconds: int = 900

    # V3-3: sunucu host OS CVE taramasi (S1-S7). VARSAYILAN KAPALI.
    host_scan_enabled: bool = False
    executor_key_dir: str = "/run/ssh-keys"  # SSH ozel anahtarlari: YALNIZ executor servisinde mount edilir
    executor_max_concurrency: int = 2  # ayni anda en fazla bu kadar SSH oturumu (dusuk varsayilan)
    executor_poll_seconds: int = 15
    executor_ssh_timeout_seconds: int = 90
    executor_retry_delay_seconds: int = 30
    executor_max_output_bytes: int = 9 * 1024 * 1024  # asilirsa oturum kesilir (bellek siniri)
    executor_ssh_proxy: str = ""  # 'ssh-gate:3128' (HTTP CONNECT); compose'ta zorunlu, bos = dogrudan
    executor_db_password_file: str = "/run/executor-db/password"
    # A1: kuru envanter (VARSAYILAN): yalniz envanter toplanir/ayristirilir; eslestirme, bulgu, imaj cekimi YOK.
    host_dry_inventory: bool = True
    host_min_collect_interval_hours: float = 24  # host basina bu surede en fazla 1 toplama
    host_jitter_seconds: int = 900  # zamanlanmis toplamalar bu araliga rastgele yayilir
    host_package_min_ratio: float = 0.5  # S6: onceki kabul edilen envantere gore paket sayisi alt/ust siniri
    host_package_max_ratio: float = 2.0
    host_image_checks_per_cycle: int = 100  # registry manifest dogrulamasi ust siniri
    host_cycle_interval_minutes: int = 2  # orchestrator: is zamanlama + toplanan ciktiyi isleme
    host_match_interval_hours: float = 6
    host_sbom_keep_scans: int = 3  # host basina saklanan envanter (SBOM) sayisi

    log_level: str = "INFO"

    # Bos ise devre disi (varsayilan): heartbeat sadece acikca konfigure
    # edilen, sirket ici bir izleyiciye gider (kural 12/18).
    heartbeat_url: Optional[str] = None
    heartbeat_stale_threshold_seconds: int = 1800
    watchdog_check_interval_seconds: int = 60

    metrics_enabled: bool = True

    # Asama 4: ic SMTP (master_prompt.md 5 "SMTP sunucu parametreleri
    # sunucu config'inde kalir" -- DB'deki Setting tablosunda SADECE
    # kanal ac/kapat + alici listesi tutulur, sunucu adresi/kimlik
    # bilgisi BURADA, env/Docker secret'tan okunur). Bos ise (varsayilan)
    # e-posta gonderimi devre disi kalir (orchestrator/app bunu kontrol eder).
    smtp_host: Optional[str] = None
    smtp_port: int = 587
    smtp_use_tls: bool = True
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = None
    smtp_password_file: Optional[str] = None  # tercih edilen yol (Docker secret/dosya); doluysa SMTP_PASSWORD yok sayilir
    smtp_from_address: Optional[str] = None
    smtp_implicit_tls: bool = False  # true = baglanti bastan TLS (genelde 465); false = SMTP_USE_TLS ile STARTTLS
    smtp_ca_file: Optional[str] = None  # kurum ici CA (PEM); bos = sistem CA'lari. Sertifika dogrulamasi KAPATILAMAZ.
    # Virgullu alan adlari (tam eslesme). BOS = e-posta GONDERILMEZ: bildirim varlik/paket/CVE adi tasir ve
    # yalniz kurum adreslerine gidebilir. Panelden degistirilemez.
    smtp_allowed_recipient_domains: str = ""

    # Asama 3: panel oturum cerezi (master_prompt.md 5 "Oturum cerezi
    # HttpOnly + Secure + SameSite"). `Secure` HTTPS gerektirir -- yerel
    # docker-compose dev ortami duz HTTP sundugu icin KAPATILABILIR
    # (bilinen/belgelenmis sinirlama, bkz. deploy/docker-compose.yml app
    # servisi; prod'da TLS terminasyonunun onunde bu DAIMA true olmali).
    session_cookie_secure: bool = True

    # Asama 5: sifreli yedekleme (master_prompt.md 5: "Yedekler sifreli ve
    # sunucu disinda"). Anahtar Docker secret/dosya yolundan okunur (ayni
    # desen: github_app_private_key_path) -- DB'ye veya env'e duz metin
    # YAZILMAZ. Bos ise backup script'i acik bir hata ile durur (sessizce
    # sifresiz yedek ALMAZ).
    backup_encryption_key_path: Optional[str] = None
    backup_dir: str = "/backups"
    backup_retention_days: int = 14

    # Teams webhook bildirimleri (docs/THREAT_MODEL.md madde 9,
    # docs/LIMITATIONS.md madde 3: "webhook URL'si DB'de sifreli saklanmali").
    # URL'nin KENDISI admin panelden (DB, core.models.Setting) girilir --
    # SMTP host'un aksine burada env'de tutulmaz, cunku kullanici karari
    # URL'nin panelden kolayca degistirilebilir olmasi. Sadece SIFRELEME
    # ANAHTARI (Fernet, core/backup_crypto.py ile ayni mekanizma) burada,
    # Docker secret/dosya yolundan okunur -- DB'ye asla duz metin yazilmaz.
    teams_encryption_key_path: Optional[str] = None

    # NetBox entegrasyonu (2026-12-05 kullanici karari): sunucu ekleme formunda
    # NetBox'tan cihaz arayip ad/IP'yi onceden doldurmak icin. API key'i Teams
    # webhook ile AYNI mekanizma (Fernet, core/backup_crypto.py), AYRI bir anahtar
    # dosyasi -- DB'ye asla duz metin yazilmaz. Bos ise NetBox entegrasyonu
    # ayarlar sayfasindan acilamaz ("sunucuda yapilandirilmamis" hatasi verir).
    netbox_encryption_key_path: Optional[str] = None

    # Panelden GitHub token ile repo ekleme (hibrit model, 2026-11-10
    # kullanici karari). Teams webhook anahtariyla AYNI mekanizma
    # (Fernet, core/backup_crypto.py), AYRI bir anahtar dosyasi -- admin'in
    # /repositories sayfasindan girdigi PAT'ler bununla sifrelenir/cozulur.
    # Bos ise onboarding formu token kaydetmeyi reddeder.
    repo_token_encryption_key_path: Optional[str] = None

    # Teams/panel baglantilari icin "detaylar icin panele bakin: <url>"
    # seklinde minimal baglanti eklemek icin (THREAT_MODEL.md 9: "icerik
    # SADECE minimal -- sayilar + panel linki"). Bos ise link eklenmez.
    panel_base_url: Optional[str] = None

    # Panelde tarih/saatlerin GOSTERILDIGI saat dilimi (IANA adi). Sunucular, container'lar ve
    # veritabani UTC calismaya devam eder; zamanlar DB'de saat dilimli (timestamptz) kesin an
    # olarak saklanir, yalniz arayuzde bu dilime cevrilir (2026-12-06 kullanici karari).
    display_timezone: str = "Europe/Istanbul"


def load_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # pydantic-settings env'den doldurur
