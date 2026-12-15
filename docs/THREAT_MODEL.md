# THREAT_MODEL.md

master_prompt.md 5'in belirttiği saldırgan modelleri üzerinden yazılmıştır.
Her madde: varlık/tehdit → mevcut kontroller (kod referanslı) → kalan risk.

## Varlıklar

- **Kod/bağımlılık envanteri** (repo listesi, lockfile içerikleri, bileşen
  adları/sürümleri) — şirketin saldırı yüzeyinin haritası, dışarı çıkarsa
  hedefli saldırı planlamasını kolaylaştırır.
- **Secret bulguları** (kural ID, dosya, hash) — ham değer hiçbir yerde
  tutulmaz, ama "nerede bir secret var" bilgisinin kendisi değerlidir.
- **GitHub App private key** — tüm organizasyon reposuna okuma erişimi
  verir.
- **Kullanıcı hesapları** (parola hash'leri, API token hash'leri) ve audit
  log.
- **Şifreli yedekler** — tüm yukarıdakilerin tarihsel kopyası.

## Saldırgan modelleri

### 1. Kötü niyetli repo içeriği (worker'a verilen güvenilmeyen girdi)

Taranan repo'nun kendisi (lockfile, kod) kötü niyetli olabilir (ör. XSS
payload'lı paket adı, path traversal'lı dosya yolu, komut enjeksiyonu
hedefleyen paket adı).

**Kontroller:**
- Worker **hiçbir repo kodu çalıştırmaz** — sadece statik parse/scan
  (`worker/main.py`, `adapters/osv_scanner.py`, `adapters/gitleaks.py`).
- Panel **hiçbir yerde kopyala-yapıştır kurulum komutu üretmez**
  (2026-11-11, kullanıcı kararı): komut ipucu gösteren tek yer olan A1
  Aksiyon Grupları sayfası ve onu besleyen `build_install_hint` /
  `is_safe_package_name` / `is_safe_version_string` fonksiyonları
  `core/lockfile_parser.py`'den tamamen kaldırıldı. Böylece "paket adı
  (`lodash; rm -rf /`) kullanıcının terminaline sızar" saldırı sınıfı
  ortadan kalktı — artık doğrulanacak bir komut üretimi yok.
- Jinja2 otomatik HTML escape (varsayılan, `|safe` kullanılmıyor) — XSS
  payload'lı paket adı HTML'de düz metin olarak görünür.
- Parametreli SQL (SQLAlchemy ORM/Core, hiçbir yerde string-interpolasyonlu
  SQL yok).

**Kalan risk:** Paket adı/sürüm hâlâ panelde METİN olarak gösterilir (bulgu
listeleri, detay sayfası) — buradaki savunma tek başına Jinja2 escape'idir.
Kullanıcı bu metni kendi isteğiyle kopyalayıp bir terminale yapıştırırsa
sistemin uyarabileceği bir nokta yok; eskiden bu senaryo için ekosistem
grameri doğrulaması vardı, komut ipucu özelliği kaldırıldığı için bu
doğrulama katmanı da kaldırıldı.

### 2. Symlink / zip-bomb tuzakları

Kötü niyetli bir lockfile veya repo yapısı, worker'ı disk/bellek
tükenmesine zorlamaya veya dosya sistemi dışına (`/run/secrets/...`)
symlink ile çıkmaya çalışabilir.

**Kontroller:**
- Worker `read_only: true`, `network_mode: none`, `cap_drop: [ALL]`,
  `no-new-privileges`, non-root, `tmpfs /tmp` (`deploy/docker-compose.yml`).
- Blob boyutu sınırlı (`MAX_LOCKFILE_BLOB_BYTES`, `orchestrator/extraction.py`)
  — aşırı büyük lockfile indirilmeden reddedilir.
- GitHub Blobs API zaten 100MB blob sınırı koyar (VERIFIED_FACTS.md).

**Kalan risk:** Gerçek bir symlink-tuzağı/zip-bomb fixture'ıyla ampirik
test yapılmadı (worker'ın ağsız çalıştığı, VERIFIED_FACTS.md madde 9'da
gerçek container ile doğrulandı, ama bu spesifik saldırı sınıfı ayrıca
test edilmedi).

### 3. Çalınmış token/key

GitHub App private key, API token'lar, oturum çerezleri veya SMTP/backup
şifreleme anahtarları çalınırsa.

**Kontroller:**
- GitHub App private key SADECE orchestrator'da, Docker secret (0400
  benzeri salt-okunur mount), `register_secret()` ile log maskeleme
  (`orchestrator/github_auth.py`). Worker ve app bu key'i HİÇ görmez.
- API token'lar SHA-256 hash'lenmiş saklanır (`core/auth.py::hash_api_token`),
  ham değer SADECE oluşturma anında gösterilir.
- Oturum çerezi HttpOnly+Secure(prod)+SameSite=Lax, DB-destekli (admin
  "oturumu zorla kapat" yapabilir — `revoke_session`), boşta 30 dk zaman
  aşımı (`app/auth_service.py`).
- Backup şifreleme anahtarı Docker secret dosyası, DB/env'de düz metin
  YOK (`core/backup_crypto.py`).

**Kalan risk:** TOTP kaldırıldığı için (ASSUMPTIONS.md #14) çalınan bir
parola artık TEK başına yeterli — ikinci faktör yok. Bu, kullanıcının
açık kararıyla kabul edilen bir risk artışıdır.

### 4. Ele geçirilmiş worker + zehirlenmiş sonuç

Worker container'ı (veya scanner binary'si) ele geçirilip sahte/zehirli
bir tarama sonucu üretirse.

**Kontroller:**
- Worker **ağsız** (`network_mode: none`) — ele geçirilse bile dışarı veri
  sızdıramaz (VERIFIED_FACTS.md madde 9: gerçek container'da `OSError:
  Network is unreachable` doğrulandı).
- Scanner çıktısı GÜVENİLMEYEN girdi sayılır: şema doğrulaması
  (`adapters/osv_scanner.py::parse`, `adapters/gitleaks.py::parse` —
  gecersiz JSON'da `ValueError`), sanity-gate (bileşen sayısında ani çöküş
  → `needs_review`, `orchestrator/extraction.py::COLLAPSE_RATIO_THRESHOLD`).
- RESOLVED kuralı: hata/timeout/eksik lockfile/bayat DB/sanity-gate
  uyarısında HİÇBİR bulgu kapanmaz (`core/finding_model.py::ingest_lockfile_findings`).

**Kalan risk:** Worker container imajının kendisi (binary'ler, Python
paketleri) tedarik zinciri saldırısına karşı SBOM/imza doğrulaması ile
korunmuyor (bkz. LIMITATIONS.md madde "kendi tedarik zincirimiz" henüz
tam uygulanmadı — sadece sürüm pinleme var).

### 5. İçeriden kullanıcı (ele geçirilmiş veya kötü niyetli viewer/admin)

**Kontroller:**
- RBAC SUNUCU TARAFINDA zorlanır (her route `require_user`/`require_admin`
  dependency'si, UI gizleme değil) — `app/deps.py`.
- Viewer HİÇBİR yazma uç noktasına erişemez (TEK istisna: kendi read-only
  API token'ı — ASSUMPTIONS.md #11, `tests/integration/test_app_panel_postgres.py::test_viewer_can_only_reach_own_token_write_endpoints_all_other_writes_blocked`).
- Kaynak sahipliği (2026-12-10): viewer yalnız atanan kaynakları okur. Kapsam
  tek yerde hesaplanır (`core/access.py::scope_for_user`) ve her liste, detay,
  dışa aktarma, API (token sahibinin kapsamı) ve bildirimde uygulanır; kapsam
  dışı detay/tarama kaydı 404 döner (varlığı sızdırılmaz). Testler:
  `tests/integration/test_resource_owners_postgres.py`.
- Her durum değişikliği/suppression/kullanıcı-rol-ayar/export audit
  log'a yazılır (`app/auth_service.py::record_audit`), append-only.
- Suppression/FP/ACCEPTED_RISK SADECE admin + zorunlu gerekçe.

**Kalan risk:** Admin sayısı az tutulmalı (operasyonel kontrol, kodla
zorlanamaz) — RUNBOOK.md'de belgelenir. Audit log'un kendisi SİLİNEMEZ bir
UI'dan korunmuyor (DB seviyesinde hiçbir DELETE endpoint'i yok, ama
doğrudan DB erişimi olan biri audit log'u değiştirebilir — bu, DB'ye
erişimin kendisinin ayrı bir güven sınırı olduğunu gösterir).

### 6. Zehirlenmiş advisory/mirror

CISA KEV, EPSS veya OSV-Scanner offline DB mirror'ı yanlış/zehirli veri
içerirse (ör. gerçek bir zafiyeti "withdrawn" göstermek).

**Kontroller:**
- Mirror sync HER ZAMAN resmi kaynaktan toplu indirme (yön: içeri), hiçbir
  "paket bazlı sorgu" yapılmaz (`orchestrator/mirror.py`).
- `advisory_mirror_syncs` tablosu her senkronun zaman damgası/checksum'ını
  tutar; bulgu KAPATMA kararı DB tazeliğine bağlıdır
  (`is_advisory_data_fresh`, `ADVISORY_MAX_AGE_SECONDS`).
- Checksum doğrulaması indirme anında yapılır.

**Kalan risk:** Mirror kaynaklarının (cisagov/kev-data GitHub mirror'ı,
first.org EPSS, Google'ın OSV GCS bucket'ı) KENDİLERİ ele geçirilirse
(tedarik zinciri saldırısı) bu seviye korunmuyor — bu, bu projenin kontrol
alanının dışında (resmi kaynakların kendi güvenliği).

### 7. Veri sızdırma: egress

Repo içeriği/paket adı/bulgu/secret bilgisinin bilerek veya kazayla
dışarı çıkması.

**Kontroller:** bkz. `docs/EGRESS_REPORT.md` (ayrı belge) — worker ağsız,
OSV-Scanner HER ZAMAN `--offline`, Gitleaks ağ çağrısı yapmıyor (ampirik +
VERIFIED_FACTS.md), Teams webhook (uygulanmadıysa zaten devre dışı; varsa
`minimal` içerik).

**Kalan risk:** Orchestrator'ın kendisi hâlâ doğrudan internete çıkıyor
(egress-proxy henüz yok — `deploy/docker-compose.yml` üst yorum: "Asama
3+ kapsami"). Host/ağ güvenlik duvarında varsayılan-engelle egress kuralı
ÖNERİLİR ama bu depo tarafından UYGULANMAZ (ops ekibinin sorumluluğu).

### 8. Scanner telemetrisi / çevrimiçi sorgular

OSV-Scanner veya Gitleaks'in kendi varsayılan ağ davranışı.

**Kontroller:** VERIFIED_FACTS.md madde 6 (OSV-Scanner KRİTİK bulgu:
varsayılan ÇEVRİMİÇİ, `--offline` + önceden indirilmiş DB ZORUNLU) ve
madde 2 (Gitleaks için COULD_NOT_VERIFY, dolaylı kanıt + worker'ın ağsız
olması ikinci güvence).

**Kalan risk:** `--download-offline-databases` adımı (orchestrator'ın
mirror sync'i) her gün gerçek ağ çıkışı yapıyor — bu KASITLI (herkese açık
veri indirme, egress politikasının (b) maddesi) ama allowlist'in doğru
kapsamda tutulması operasyonel bir sorumluluktur.

### 9. Bulut bildirim kanalları (Teams)

Uygulandı (2026-11-09, LIMITATIONS.md madde 3). Webhook URL'si admin
panelden (`/settings`) girilir, Fernet ile şifrelenip DB'de saklanır
(`TEAMS_ENCRYPTION_KEY_PATH` — SMTP host'un aksine env'de değil, kullanıcı
kararı: panelden kolayca değiştirilebilir olmalı). İçerik HER ZAMAN minimal
(uygulama adı + sayılar + panel linki) — `core.notifications.build_minimal_teams_text`
finding/secret nesnesini parametre olarak bile almaz, bu yüzden
repo/paket/CVE/secret detayının yanlışlıkla sızması yapısal olarak
engellenir (bkz. `tests/unit/test_notifications.py`).

**SSRF kontrolü:** sunucu admin'in girdiği URL'ye POST atar (admin zaten
güvenilir bir rol, ama webhook URL'si host-allowlist'e tabi: sadece
`*.webhook.office.com`/`*.logic.azure.com` kabul edilir — ele geçirilmiş
bir admin hesabının sunucuyu iç ağa yönlendirmesi bu şekilde zorlaştırılır).

**Kalan risk:** webhook URL'si doğrulanırken (host allowlist dışında)
gerçek bir SSRF testi/pentest yapılmadı — sadece statik host-suffix
kontrolü var, DNS rebinding gibi daha ileri senaryolar kapsam dışı.

### 10. Ele geçirilmiş admin hesabı

Admin TÜM bulguları görür, kullanıcı/ayar/token yönetebilir — tek ve
değerli bir hedef.

**Kontroller:** Argon2id parola hash, giriş rate-limit + 15 dk kilitleme
(`core/auth.py::MAX_FAILED_LOGIN_ATTEMPTS`), her admin eylemi audit'li,
admin oluşturma/parola sıfırlama panelden de mümkün ama HER ZAMAN audit
log'a yazılıyor (`app/routes_users.py`).

**Kalan risk (artmış, kayıtlı karar):** TOTP kaldırıldığı için (ASSUMPTIONS.md
#14) tek faktör = parola. Rate-limit + kilitleme brute-force'u yavaşlatır
ama engellemez. Parola politikası (min 12 karakter, 3 sınıf) tek savunma
katmanıdır. **Admin sayısını az tutmak ve güçlü/benzersiz parolalar
kullanmak artık daha kritik.**

### 11. Panelden PAT ile repo ekleme (hibrit model, 2026-11-10 kullanici karari)

> **2026-12-11 -- GitHub baglantilari:** Tekil "repo + token" formunun yerini *Repolar -> GitHub baglantilari*
> aldi: TEK token birden cok repoyu kapsar (`github_connections`, `github_connection_repos`; `app/routes_connections.py`,
> `orchestrator/connections.py`). Asagidaki kontrollerin hepsi aynen gecerlidir (Fernet ile ayni anahtar, panel
> token'i GitHub'a karsi hic kullanmaz, yalniz admin, token degeri audit/log/sayfaya yazilmaz -- audit'e yalniz ad,
> yontem ve sayilar). Fark: **bir token sizarsa kapsadigi TUM repolar etkilenir** (eskiden tek repo). Azaltma:
> salt-okunur fine-grained token onerilir ve panelde yazar; kesif modunda token'in gordugu repolar admin secene kadar
> HIC eklenmez (onizleme); token bitis tarihi izlenir ve 14 gun once uyarilir; baglanti silinince token silinir ve
> repolar pasife alinir. Kalan risk ayni: token'in gercek izin kapsami sunucu tarafinda dogrulanmaz.

GitHub App org-wide kurulumuna ek olarak admin panelden tek bir repo icin
fine-grained bir Personal Access Token (PAT) girip ekleyebilir
(`app/routes_repos.py` "+ Proje Ekle", `core.models.RepoOnboardingRequest`/
`RepoCredential`). Bu, App'in GORMEDIGI bir repoya erisim icin yeni bir
secret sinifi ekler -- her biri App private key'inden daha DUSUK yetkili
(tek repo, admin'in GitHub'da sectigi izinler) ama panelden girildigi icin
ayri bir tehdit yuzeyi.

**Kontroller:**
- `app` servisi token'i GitHub'a karsi HIC kullanmaz, SADECE Fernet ile
  sifreleyip DB'ye yazar (`core/backup_crypto.py`, Teams webhook ile AYNI
  mekanizma, AYRI bir anahtar: `REPO_TOKEN_ENCRYPTION_KEY_PATH`) -- token'i
  gercekten kullanan taraf HER ZAMAN orchestrator'dir (App private key'iyle
  AYNI ayrim ilkesi: GitHub'a cikan tek servis orchestrator).
- Token DEGERI hicbir zaman log'a/audit_log'a yazilmaz -- SADECE hangi
  owner/repo icin istek yapildigi audit'lenir (`repo_onboarding_requested`).
- SADECE admin bu formu gorebilir/kullanabilir (`require_admin`).
- Token'in GitHub'a karsi gecerliligi/izni SADECE orchestrator'in
  `GET /repos/{owner}/{repo}` cagrisiyla dogrulanir -- gecersiz/yetkisiz bir
  token hic bir `repositories` satiri OLUSTURMAZ, sadece anlasilir bir hata
  mesaji (`repo_onboarding_requests.error_message`) yazar.
- Token kaldirildiginda (`POST /repositories/{id}/remove-credential`) repo
  otomatik tarama disi (`scan_excluded`) birakilir -- yetkisiz bir token
  sessizce eski (potansiyel olarak yanlis) sonuclar URETMEZ.

**Kalan risk:** Admin'in girdigi PAT'in GERCEKTEN minimum izinli (sadece
Contents/Metadata Read-only) olup olmadigi sunucu tarafinda DOGRULANMAZ --
sadece UI'da bir oneri/hint var (kural: "admin zaten guvenilir bir rol",
Teams webhook SSRF kontrolundeki host-allowlist gibi ek bir teknik kisit
BURADA YOK, cunku hedef sabit `api.github.com`/GHES, admin'in sectigi
degiskenlik GitHub'in kendi yetkilendirme ekraninda kalir). Ayrica TUM
manuel PAT'ler AYNI `REPO_TOKEN_ENCRYPTION_KEY_PATH` anahtariyla sifrelenir
-- bu anahtar sizarsa (Docker secret dosyasina erisim) TUM manuel repo
token'lari tek seferde cozulebilir hale gelir (App private key'inin
tekilligiyle AYNI risk sinifi, bkz. madde 3).

## Özet tablo

| Tehdit | Risk seviyesi (kontrollerden sonra) |
|---|---|
| Kötü niyetli repo içeriği | Düşük (statik parse, escape, validasyon) |
| Symlink/zip-bomb | Düşük (izolasyon katmanları), ampirik test eksik |
| Çalınmış GitHub App key | Düşük (sadece orchestrator, Docker secret) |
| Çalınmış kullanıcı parolası | **Orta-Yüksek** (TOTP yok, tek faktör) |
| Ele geçirilmiş worker | Düşük (ağsız, sanity-gate) |
| İçeriden kullanıcı (viewer) | Düşük (RBAC sunucu tarafı, audit) |
| İçeriden kullanıcı (admin) | Orta (tek faktör, ama audit'li + rate-limit) |
| Zehirlenmiş mirror | Düşük (checksum + tazelik kontrolü) |
| Egress/veri sızdırma | Düşük (bkz. EGRESS_REPORT.md) |
| Panelden PAT ile repo ekleme | Düşük-Orta (şifreli, tek kullanım alanı orchestrator, ama izin kapsamı sunucu tarafında doğrulanmaz) |
| GitHub bağlantısı (tek token, çok repo) | Orta (aynı kontroller; sızan token kapsadığı tüm repoları okutur -- salt-okunur fine-grained token önerilir) |

## V3-1 eklemeleri (2026-11-24)

- **Trivy ikilisi worker'da (hibrit Hat A):** sürüm + SHA-256 pinli indirilir
  (`deploy/Dockerfile.worker`); yalnız envanter için ve **her çağrıda** `--scanners ""`
  (secret/misconfig/vuln tarayıcısı yok), `--offline-scan --skip-db-update
  --disable-telemetry`; worker `network_mode: none` olduğundan ağa çıkamaz. Girdi
  (lockfile) ve Trivy çıktısı güvenilmeyen veridir: purl türleri beyaz liste, ad/sürüm
  uzunluk sınırı, bilinmeyen kayıtlar atılır (`adapters/trivy.py`, testli).
- **Canary `db_profile` alanı:** orchestrator→worker protokolüne eklendi; worker yalnız
  allowlist'teki değeri (`canary`) kabul eder, serbest yol YOK (`../../etc` testi:
  `test_worker_rejects_unknown_db_profile`). Canary DB'si gerçek OSV DB'sinden ayrı dizindedir.
- **Kör nokta örnekleri repo içeriğidir (güvenilmeyen metin):** dosya yolları ve bağımlılık
  satırları Coverage'da Jinja otomatik escape ile gösterilir; `<script>` içeren örnekle
  entegrasyon testi vardır (`test_coverage_shows_blind_spots_...`).
- **Manifest kısıtları** (`package.json`/`requirements.txt`) `univers`'e verilmeden önce
  uzunluk + karakter beyaz listesinden geçer; ayrıştırılamayan kısıt kod çalıştırmaz, yalnız
  "belirsiz → Needs Review" üretir. Orchestrator OSV `all.zip`'i okur (üye boyutu ≤ 20 MB
  sınırı; veri kaynağı allowlist'li GCS). Zip-bomb'a karşı toplam açılmış boyut sınırı YOK
  (kaynak güvenilir/public; V3-2'de imaj arşivleri için ayrıca ele alınacak).
- **Mirror yazımı atomik ve doğrulanmış:** geçerli zip değilse mevcut DB'nin üzerine yazılmaz
  (yakalama portalı/HTML yanıtı DB'yi bozmasın).
## V3-2: Docker imaj taraması (D6, 2026-11-24)

Varlıklar: registry kimlik bilgisi, orchestrator/worker izolasyonu, panel (XSS), disk.
Genel ilke: **imaj = tamamen güvenilmeyen girdi**; çekme yalnız orchestrator'da, açma/analiz yalnız
worker'da (ağsız, salt-okunur rootfs, cap_drop ALL, no-new-privileges, non-root).

| # | Tehdit | Savunma | Doğrulama |
|---|---|---|---|
| D6-1 | **Registry kimlik bilgisi sızması** | Yalnız pull-only kimlik; yalnız orchestrator'da `DOCKER_CONFIG` dizininden (`./secrets/registry`, salt-okunur); crane ortamı **minimal** (yalnız PATH/HOME/TMPDIR/proxy/SSL_CERT_FILE + DOCKER_CONFIG; DATABASE_URL, GitHub anahtarı geçmez); worker'a ve DB'ye yazılmaz, loglanmaz (hata metni 300 karakter, kimlik içermez). Kimlik config.json'da registry'ye ANAHTARLI → saldırgan alan adına gönderilmez. | `test_crane_env_is_minimal_and_passes_docker_config_only_when_given` |
| D6-2 | **SSRF / rastgele alan adı** (repo içeriği registry adı belirler: `169.254.169.254/x`, iç ağ) | Allowlist (varsayılan yalnız `docker.io`); listede olmayan için **hiç ağ çağrısı yok**; IP-literal/localhost ancak açıkça yazılırsa. | `test_allowlist_blocks_unknown_registries_without_any_call` |
| D6-3 | **Argüman enjeksiyonu** (`--insecure`, `;`, `$(..)`) | `normalize_image_reference` katı regex; liste argümanı (shell yok); `--` ayırıcı; `crane`'e daima `registry/repo@digest`. | `test_hostile_reference_never_reaches_crane` |
| D6-4 | **İmaj bombası / zip-bomb katmanlar** | Çekim ÖNCESİ manifestten toplam sıkıştırılmış boyut (`IMAGE_MAX_COMPRESSED_BYTES`) + katman sayısı limiti → aşarsa ÇEKİLMEZ; çekim sonrası dizin boyutu kontrolü; worker `/tmp` 2 GB; iş zaman aşımı (600 sn); çekim başına `IMAGE_MAX_PULLS_PER_CYCLE`; `IMAGE_MIN_FREE_BYTES`. Sıkıştırılmamış bomba: zaman aşımı + tmpfs sınırı (LIMITATIONS #40). | `test_evaluate_manifest_rejects`, `test_insufficient_disk_defers...` |
| D6-5 | **tar path traversal / symlink** | Katmanlar orchestrator'da ASLA açılmaz; açma Trivy ile worker'da, ağsız/salt-okunur rootfs'te yapılır; çıktı olarak yalnız envanter (JSON) alınır. Worker'a yalnız doğrulanmış `image_dir` (`^[a-f0-9]{16,64}$`) ve salt-okunur mount verilir. | `test_image_sbom_job_rejects_bad_image_dir...` |
| D6-6 | **Imaj meta verisi = güvenilmeyen girdi (XSS)** | Paket adı/sürüm/vendor metni ayrıştırmada beyaz liste + uzunluk limiti; saklanan SBOM'dan supplier/lisans/hash/açıklama atılır; arayüz Jinja autoescape; digest URL parametresi katı regex. `ImageConfig` (Env) HİÇ okunmaz/saklanmaz. | `test_untrusted_package_name_is_escaped_everywhere`, `test_parse_ignores_image_config_secrets...` |
| D6-7 | **Disk kotası / temizlik** | İmaj içeriği envanterden sonra HER durumda silinir (`finally`); 1 saatten eski yetim çekimler her döngüde silinir; Trivy DB yalnız 2 sürüm (aktif + önceki) tutulur; kullanılmayan imaj envanteri 14 gün sonra silinir. E2E sonunda `/images` boş (doğrulandı). | `test_acquire_success_stores_sanitized_inventory_and_deletes_image_content` |
| D6-8 | **Zehirli/boş çıktıyla yanlış RESOLVED** | Sanity gate: boş sonuç + dolu envanter, OS değişimi/kaybı, bayat DB, exit≠0, ayrıştırma hatası → tarama `partial/failed`, **hiçbir bulgu kapanmaz** (yeni bulgular yine eklenir). Digest kullanılmıyorsa ancak referans toplama başarılıysa `IMAGE_NOT_REFERENCED`. | `test_failed_empty_or_poisoned_output_never_resolves_findings` (11 senaryo) |
| D6-9 | **Staging çapraz konuşması** (v2'den kalma hata) | `STAGING_LOCK` ile tüm iş turu serileştirildi. | `test_v3_staging_lock.py` |
| D6-10 | **Egress içeriği** | Trivy DB: `mirror.gcr.io` (yedek `ghcr.io`, `pkg-containers.githubusercontent.com`) — yalnız toplu indirme, şirket verisi yok. Registry: `index.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` (+ ops'un eklediği kurum registry'si) — **çözülen imaj adı registry'ye gider** (LIMITATIONS #37). Telemetri kapalı (`--disable-telemetry`). | docs/EGRESS_REPORT.md (V3-5'te proxy ile yeniden ölçülecek) |
## V3-3: Sunucu taraması (S7, 2026-11-24)

**Scanner = lateral movement hedefidir.** Executor ele geçirilirse saldırgan, anahtarların erişebildiği hostlara bağlanabilir; bu yüzden
her hostta yetki **forced command + restrict + sudo'suz hesap** ile "yalnız envanter okuma"ya indirilmiştir.

| # | Tehdit | Savunma | Doğrulama |
|---|---|---|---|
| S7-1 | SSH özel anahtarının sızması | Anahtarlar YALNIZ `executor` servisinde (salt-okunur mount, rootfs salt-okunur, cap_drop ALL, non-root UID 10002); worker/orchestrator/app'te ve DB'de YOK (DB'de yalnız `credential_ref` dosya adı). Executor anahtarı 64 MB tmpfs'e 0600 kopyalar, kullanımdan sonra sıfırlar+siler. SSH ortamı minimal (DATABASE_URL vb. geçmez). | `test_collect_success_passes_pinned_known_hosts_and_0600_key_then_wipes` |
| S7-2 | prod anahtarıyla non-prod (veya tersi) erişim | **Ortam ayrı anahtar:** `credential_ref` adı `prod-`/`nonprod-` ile başlamak ZORUNDA ve host ortamıyla eşleşmeli; panel + executor ikisi de reddeder. | `test_invalid_host_input_is_rejected`, `test_executor_refuses_bad_or_mismatched_records...` |
| S7-3 | Çalınan anahtarla hostta komut çalıştırma | Hedefte `command=` forced command + `restrict` + `from=SCANNER_IP`; hesap sudo'suz/root değil; toplayıcı root'a ait ve yazılamaz; argüman/`SSH_ORIGINAL_COMMAND` yok sayılır. Executor uzak komut argümanı HİÇ göndermez. | gerçek sshd: `id; cat /etc/shadow` çalışmadı (VERIFIED_FACTS #25) |
| S7-4 | MITM / host kimliği sahteciliği | Host anahtarı ZORUNLU ve PİNLİ (`StrictHostKeyChecking=yes`, geçici known_hosts, TOFU yok); onboarding'de parmak izi bağımsız kanaldan doğrulanır; uyuşmazlıkta bağlantı kurulmaz, **alarm** (log + Coverage/Overview rozeti) ve otomatik yeniden deneme 24 saatte bir. Parola/klavye-etkileşimli giriş KAPALI. | gerçek sshd: `host_key_mismatch` |
| S7-5 | Host çıktısı = güvenilmeyen girdi (kötü niyetli/bozuk toplayıcı) | Ayrıştırma anahtar tutan executor'da DEĞİL orchestrator'da; katı şema (başlık/bölümler/`[end]`), boyut (8 MiB) / satır / alan limitleri, beyaz liste regex, kontrol karakteri ve NUL reddi; çok sayıda geçersiz satır = tüm çıktı reddi; arayüzde Jinja autoescape; ham çıktı işlendikten sonra silinir. | `test_poisoned_or_malformed_output_is_rejected` (20 durum), UI XSS testi |
| S7-6 | Zehirli/eksik çıktıyla yanlış RESOLVED | S6 sanity gate: OS tespit edilemedi / desteklenmeyen OS / paket sayısı 0.5×–2× dışı / OS ailesi değişimi / bayat DB / boş eşleştirme → PARTIAL, **hiçbir bulgu kapanmaz**. | `test_poisoned_collector_output_never_resolves_findings`, `test_package_count_collapse...` |
| S7-7 | SSH ile kaynak tüketimi / hedefe yük / hesap kilitleme | Eşzamanlılık ≤ 2 (`EXECUTOR_MAX_CONCURRENCY`), bağlantı zaman aşımı 90 sn, tek yeniden deneme; gecici hatada en fazla saatte 1, kalıcı hatada (yetki/host anahtarı) günde 1 deneme. | `test_due_logic_respects_frequency_and_backoff`, `test_cycle_respects_concurrency_limit...` |
| S7-8 | Kontrolsüz tarama (olay anında) | **Kill-switch** (panel, yalnız admin, audit'li): her döngüde ve her bağlantıdan hemen önce kontrol edilir; bağlantı sırasında açılırsa yeniden deneme yapılmaz. | `test_kill_switch_stops_everything_including_mid_flight` |
| S7-9 | İzlenebilirlik | Her SSH eylemi (başlangıç + sonuç + süre + bayt) ve her yönetim eylemi (ekle/sil/aç-kapat/kill-switch/şimdi-tara) `audit_log`'a yazılır (`executor` / kullanıcı). | `test_collect_one_success_stores_raw_output_and_audits...` |
| S7-10 | DB yazma yetkisi olan saldırgan host kaydını değiştirir (ör. IP'yi kendi sunucusuna) | Host anahtarı PİNLİ olduğundan farklı bir sunucuya bağlanılamaz; yine de saldırgan SSH denemesini yönlendirebilir (yalnız SSH, anahtar kimlik doğrulaması özel anahtarı AÇIĞA ÇIKARMAZ). Önlem: kurum güvenlik duvarında executor çıkışını yalnız bilinen host/port'lara kısıtla; DB erişimini sınırla. | LIMITATIONS #51 |

Kalan risk: executor makinesi ele geçirilirse saldırgan, anahtarların erişebildiği hostlarda **yalnız envanter okuyabilir** (shell/yan hareket yok) —
envanter (paket+sürüm listesi) hassastır; anahtarları ortam başına ayırın, `from=` ile IP'ye bağlayın, düzenli döndürün.

## A0: açık güvenlik boşlukları (2026-12-01, düzeltme A1)

Aşağıdakiler kapanana kadar `HOST_SCAN_ENABLED` ve `IMAGE_SCAN_ENABLED` **kapalı** kalmalı. Ayrıntı ve
kanıt: A0 faz raporu §2-3 (git geçmişinde: `git show 6ebdab0:docs/A0_REPORT.md`).

| # | Boşluk | Etkilenen iddia |
|---|---|---|
| A0-G1 | Paket çöküşü / OS değişimi ikinci taramada sanity gate'i geçer → yanlış RESOLVED | S7-6 tam doğru değil |
| A0-G2 | NUL içeren host çıktısı executor'da DB hatası → sürekli yeniden SSH | S7-5, S7-7 tam doğru değil |
| A0-G3 | Executor SSH çıktısını sınırsız belleğe alır (DoS) | S7-5 |
| A0-G4 | Executor internete çıkabilir; hedef port kısıtı yalnız kurum firewall'ına bırakılmış | S7-10 |
| A0-G5 | Executor ana DB kullanıcısıyla bağlanır; ele geçirilirse tüm tablolara erişir | S7 genel |
| A0-G6 | Yerel build imaj adları (compose `build:` + `image:`) Docker Hub'a sorulabilir (veri çıkışı) | D6-10 |
| A0-G7 | Egress-proxy yok: orchestrator doğrudan internete çıkar | D6-2, D6-10 |

## A1: executor, toplayıcı, kuru envanter (2026-12-01)

A0-G1…G6 kapatıldı; G7 isteğe bağlı katmanla kapanır. Yeni: **G8** — `app`, `orchestrator`, `backup`,
`restore` servisleri `./secrets`'ı komple mount ettiği için SSH anahtarlarını görebiliyordu (A0'da
kaçırıldı); anahtarlar `deploy/executor-secrets/`'a taşındı. Eski konumda anahtar tutulduysa yenilenmeli.

| Bileşen | Saldırı yüzeyi | Savunma | Doğrulama |
|---|---|---|---|
| executor ↔ DB | Ele geçirilmiş executor veri okur/değiştirir, audit sahteler | `secscan_executor`: job okuma, 4 kolon güncelleme, ham sonuç INSERT; audit aktörü/hedefi fonksiyonda job'dan türetilir; payload ≤10 MiB DB kısıtı | `test_executor_role_*`, `test_database_rejects_oversized_raw_payload_even_from_executor` |
| executor ağı | SSH anahtarıyla veri sızdırma / yanal hareket | İki `internal` ağ; tek çıkış `ssh-gate` (CONNECT, izinli IP+port, varsayılan boş) | E2E: doğrudan çıkış engelli; izinsiz hedef/port 403 |
| SSH çıktısı | Devasa/ikili/NUL çıktı ile DoS ya da döngü | Akışlı limit + süreç grubu sonlandırma; ham veri `bytea`; host başına hata izolasyonu | `test_oversized_output_is_cut_off_without_buffering_it`, NUL testi |
| ProxyCommand | Kabuk enjeksiyonu | Proxy adresi katı regex (yalnız ops config); `%h` doğrulanmış IP, `%p` tamsayı | `test_proxy_command_is_added_only_for_a_valid_proxy` |
| Toplayıcı | Argüman/ortam enjeksiyonu, dosya yazma | Forced command + `restrict` + `from=`; argüman yok sayılır; sabit PATH | E2E: istenen komut çalışmadı, port yönlendirme ve başka IP reddedildi |
| Wrapper + sudo | Yetki yükseltme (docker = root) | root:root 0755; sudoers tek yol, `""` (argümansız), `env_reset`; `env -i`; yalnız `ps`/`inspect` sabit şablon; ID regex; `secscanner` docker grubunda değil | E2E: argüman, `-E`, başka komut, doğrudan docker, `DOCKER_HOST` enjeksiyonu başarısız; dockerd debug logunda toplayıcıdan yalnız GET/HEAD |
| Kurulum betiği | `--from`/anahtar ile `authorized_keys` seçenek enjeksiyonu; kurcalanmış dosya | Karakter beyaz listesi, tek satır, anahtar türü, SHA256SUMS, `visudo -c` | Debian/Ubuntu/UBI 7/9'da ret senaryoları + kaldırma sonrası fark yok |
| Container envanteri | Zehirli ad/ref/JSON → XSS, ayrıştırıcı çökmesi, yanlış "çalışmıyor" | Alan regex'leri, boyut/sayı limiti, autoescape; bozuk kayıt → `partial`; yalnız tam+gate'ten geçen envanter container'ı durdurur | `test_v2_poisoned_*`, `test_only_a_complete_trusted_inventory_marks_containers_stopped`, UI XSS testi |
| Registry doğrulama | Host, registry adresi belirler → SSRF / iç ad sızıntısı | Allowlist (varsayılan boş), listede değilse ağ çağrısı yok; yalnız manifest, sınırlı sayıda | `test_no_network_call_for_local_or_disallowed_images` |
| Panel: taban kabulü | Yetkisiz/CSRF ile gate'i aşıp bulgu kapatma | admin + CSRF + yalnız en son gate'li envanter + audit | `test_admin_accepts_only_the_latest_gated_inventory_with_audit` |
| Rapor aracı | Host metniyle Markdown/HTML enjeksiyonu; şirket verisinin commit'i | Karakter temizleme; dosya `.gitignore`'da; `--anonymize` | `test_inventory_report_counts_images_and_escapes_untrusted_text` |
| egress-proxy | Orchestrator'dan serbest çıkış | İsteğe bağlı katman: internetsiz ağ + alan adı allowlist'i, IP-literal reddi, yalnız 443 | E2E: gerçek httpx/git/crane/trivy |

Kalan risk: Docker host'u ele geçiren saldırgan için ağ ayrımları geçerli değildir; executor ele
geçirilirse anahtarların eriştiği hostlarda envanter okunabilir (shell yok); `app`/`orchestrator` ana DB
kullanıcısıyla çalışır ve `hosts` kaydını/izinli job içeriğini değiştirebilir (pinli host anahtarı ve
ssh-gate listesi hedefi sınırlar).

## A2: çalışan imaj hattı ve isteğe bağlı imaj arşivi (2026-12-01)

| Bileşen | Saldırı yüzeyi | Savunma | Doğrulama |
|---|---|---|---|
| Host → imaj çekimi | Ele geçirilmiş host registry/digest dayatır (SSRF, ad sızıntısı, kaynak tüketimi) | Yalnız allowlist'li registry; manifest çalışan imaj kimliğiyle eşleşmeli; boyut/katman limiti; tur başına çekim sınırı; bayrak varsayılan kapalı | `test_unverified_or_local_images_are_never_pulled`, E2E |
| Kapanış mantığı | Zehirli/eksik envanterle bulguları kapattırma | Yalnız tam + gate'li envanter container durdurur; imaj değişiminde `held_digest`; doğrulama hatasında kimlik korunur; aynı imaj ID'sinde kimlik ağsız kopyalanır | `test_failed_or_untrusted_inventory_never_closes`, `test_old_digest_is_held_*`, E2E |
| Kalan risk | Ele geçirilmiş host **şemaya uygun** sahte container listesi döndürürse o imajlar kapanır (bütünlük aracı değil) | Paket sayısı gate'i; kapanış olayı ve nedeni kayıtlı, geri gelince REOPENED | LIMITATIONS |
| Imaj meta verisi (container adı, referans) | XSS | Autoescape; ayrıştırıcı alan regex'leri | `test_pages_separate_exact_and_approximate_sources_*` |
| Kötü niyetli katmanlar | Traversal/symlink ile worker'dan kaçış | Analiz ağsız, salt-okunur, yetkisiz worker'da; orchestrator açmaz | E2E A2-4 |
| `secscan-docker-save` (root) | Argüman/girdi enjeksiyonu, keyfi imaj/dosya okuma, yük | Varsayılan kurulmaz; ayrı anahtar + forced command; sudoers argümansız; `env -i`; 72 bayt sınırlı stdin, hex doğrulama; yalnız çalışan imaj; boyut + süre sınırı; `image save` dışında komut yok | E2E A2-6, A2-8 |
| `executor.image_save` | Disk doldurma, yarım dosya, sahte çıktı | Elle çalışır + global bayrak + kill-switch; akışlı limit; `.part` + atomik taşıma; tar imzası; başlangıç/sonuç audit (rol yalnız iki eylem yazabilir) | `test_fetch_*`, `test_restricted_role_*` |
| `image_import` volume | Executor ele geçirilirse orchestrator'a dosya sokma (yeni paylaşım) | Yalnız overlay ile var; arşiv açılmaz (extract yok); yol/tür/boyut/tekrar denetimi, imaj ID hash zinciri; yalnız admin onaylı kayıt işlenir; işlenen dosya silinir | `test_hostile_members_are_rejected`, `test_other_invalid_archives` |
| `import_image_archive` | Yetkisiz onay | Konteyner içi CLI; aktif admin adı, çalışan container, audit. Not: CLI'ye erişen kişi admin adını beyan eder (parola sorulmaz) | `test_approval_is_refused` |
| Hata sınıflama (düzeltildi) | Digest/port içindeki `404`/`401` rakamları kalıcı hata sayılıp imaj NOT_ASSESSED oluyordu | Durum kodu ayrı sözcük olarak aranır | `test_registry_error_classification` |

## A3: ikinci motor, runtime eşlemesi, RHEL kapısı (2026-12-01)

| Bileşen | Saldırı yüzeyi | Savunma | Doğrulama |
|---|---|---|---|
| Grype DB indirme | Yeni egress; zehirli/yarım DB ile bulgu bastırma | Yalnız orchestrator, tek alan adı; grype bütünlük kontrolü + `valid`; boyut alt sınırı; sürümlü dizin + atomik yayın; bayat/eksik DB → hiçbir kapanış yok | `test_grype_db_is_published_atomically_*`, E2E A3-1/7 |
| Grype ikilisi | Tedarik zinciri; çevrimiçi sorgu/telemetri | Sürüm + SHA256 pinli; ağsız worker; güncelleme/harici kaynak/yaş env ile kapalı, minimal ortam (sır geçmez) | `test_grype_runs_fully_offline_*` |
| Grype çıktısı | Güvenilmeyen metin (paket adı → XSS), boş çıktıyla yanlış kapanış | Beyaz liste alanlar + limit; distro tanınmazsa motor başarısız; autoescape | `test_second_engine_failure_never_closes_anything` |
| Birleştirme | Farklı zafiyetlerin tek bulguya çökmesi (kayıp) | Vendor danışma paketleri (RHSA/DSA/USN…) kimlik sayılmaz; birden çok ilişkili kimlik eş anlamlı sayılmaz | `test_alias_merges_but_vendor_advisory_bundles_do_not` |
| Motor kaybı | Motoru kapatarak/bozarak bulgu kapattırma | Kapanış, bulguyu bildiren motorların hepsini ve etkin motorların başarısını ister | `test_disabling_the_second_engine_does_not_close_its_findings` |
| Runtime eşlemesi | Host, sürüm metniyle SBOM/argüman enjeksiyonu | Sürüm katı semver regex'i; modül adı sabit tablodan; eşlenemeyen NOT_ASSESSED ve eski bulgusu korunur | `test_upstream_version_extraction`, `test_unmappable_runtime_version_*` |
| RHEL kapısı | Doğrulanmamış sonuçların prod'da güvenilir sanılması | Yalnız ops env (panelden değişmez), varsayılan kapalı, eşleştirme fonksiyonunda da denetlenir | `test_rhel_gate_*` |
| Migration 0015 | Bulgu/olay kaybı | Birleştirmede olaylar taşınır, `KEY_MERGED` kaydı; yedek şartı | A3-10 |

Kalan risk: Grype DB'sinin içeriği anchore'un yayın zincirine güvenilerek alınır; ele geçirilmiş bir yayın
yanlış bulgu ekleyebilir veya (yalnız Grype'ın bildirdiği bulguları) kaldırabilir.

## A4: elle durum, bildirim, dışa aktarma (2026-12-01)

| Bileşen | Saldırı yüzeyi | Savunma | Doğrulama |
|---|---|---|---|
| Durum değiştirme (imaj/sunucu) | Yetkisiz bastırma, CSRF, sahte RESOLVED, izsiz kabul | admin + CSRF; RESOLVED reddedilir; bastırma için gerekçe zorunlu; olay (kim/ne/neden) + audit log; motorlar bastırılmışı değiştirmez | `test_viewer_and_missing_csrf_*`, `test_status_rules`, `test_engines_never_override_*` |
| E-posta gövdesi | Sunucu/container/paket adıyla başlık ya da satır enjeksiyonu | Kontrol karakterleri temizlenir, uzunluk sınırı, düz metin; konu yalnız sayı içerir | `test_host_key_mismatch_*` |
| Teams (dış hizmet) | Şirket verisinin dışarı çıkması | Yalnız sayı + panel bağlantısı; olay başına açma anahtarı | `test_teams_message_never_contains_*` |
| Bildirim güvenilirliği | Gönderim hatasında sessiz kayıp; tekrar seli | Kayıt+gönderim savepoint'te (hata = yeniden dene); (olay öğesi, kanal, alıcı) tekil; konsolide mesaj; döngü hatadan etkilenmez | `test_failed_delivery_*`, `test_new_critical_findings_*` |
| CSV dışa aktarma | Elektronik tablo formül enjeksiyonu (tüm dışa aktarmalar; repo CSV'leri de dahil) | `= + - @ TAB CR` ile başlayan hücreye tırnak | `test_csv_exports_neutralise_spreadsheet_formulas` |
| Yeni API uçları | Yetkisiz toplu okuma (sunucu adları, paketler) | Mevcut salt-okunur token (hash'li, iptal/süre); satır limiti; süzgeçler beyaz liste + parametreli | `test_api_serves_infrastructure_findings_to_tokens_only` |

Kalan risk: API token'ları kapsam (scope) ayrımı yapmaz; repo bulgularını okuyabilen token artık imaj ve
sunucu bulgularını da (sunucu adları dahil) okur.

## Yapay zeka giderme brifi (2026-12-10)

Bulgu verisi kullanıcı tarafından dış bir yapay zeka aracına verilmek üzere Markdown olarak indirilir.

| Bileşen | Saldırı yüzeyi | Savunma | Doğrulama |
|---|---|---|---|
| Veri sızıntısı | Kurum varlık adlarının, secret'ların dış araca gitmesi | Panel hiçbir şey göndermez (kullanıcı kararı); secret değeri ve hash'i dosyada yok; `mask=1` repo/sunucu/imaj adlarını takma adla değiştirir; IP, SSH ve kimlik bilgisi hiç yazılmaz | `test_admin_repo_brief_*`, `test_mask_hides_asset_names` |
| Yetki | Başkasının kaynaklarının brifi | `AccessScope`; kapsam dışı hedef 404; denetim kaydı | `test_viewer_brief_covers_only_owned_resources` |
| Prompt injection | Paket adı, dosya yolu, imaj adı gibi tarayıcı metinleriyle yapay zekaya talimat sokma | Tek satıra indirme, `` ` | < > `` ve kontrol karakterleri temizlenir, uzunluk sınırı; prompt veri bölümünün yalnız veri olduğunu söyler | `test_untrusted_scanner_text_is_neutralised`, `test_clean_strips_markdown_html_and_newlines` |
| Yanlış öneri | Yapay zekanın var olmayan sürüm uydurması; yanlış hedef sürüm | Hedef sürüm tarayıcı verisinden, ekosistemin kendi kuralıyla (univers: Debian/RPM/Alpine/semver/PyPI...) seçilir; karşılaştırılamıyorsa tahmin edilmez, satır "DOĞRULANAMADI" olur; hedef mevcut sürümden büyük değilse yazılmaz; sürüm/kısıt metni birebir (kod parçası) | `test_needed_version_*`, `test_versions_are_kept_verbatim` |
| Kesin olmayan veri | Belirsiz eşleşmenin kesin gibi sunulması | Panelde de işaretli durumlar satıra ⚠ ile taşınır: manifest eşleşmesi (NEEDS_REVIEW), motor ayrışması, geçiş paketi/üst sınırsız advisory | `test_uncertain_data_is_flagged_not_hidden` |
| Bayat / eksik veri | Eski veriyle güncel gibi plan yapılması | Sistem sağlığı sorunları (bayat advisory, canary, erişilemeyen sunucu), envanteri başarısız sunucular, eşleştirmesi başarısız imajlar ve satır sınırı aşımı brifin başında uyarı olarak | `test_reliability_section_*`, `test_truncated_brief_says_so` |
| Tutarsızlık | Brifin paneldeki açık bulgulardan farklı olması | Her açık bulgu tam bir işleme girer (fazla/eksik yok), sayı panelin dışa aktarmasıyla aynı, aynı veri aynı dosyayı üretir | `test_brief_is_consistent_with_panel_data_and_deterministic` |

Kalan risk: yapay zekanın ürettiği plan doğrulanmış değildir; brif bunu taslak olarak işaretler, uygulama
değişiklik yönetimi onayına ve panelde yeniden taramaya bağlıdır. Tarama motorlarının kendisi yanlışsa
(advisory hatası) brif de yanlıştır; motor ayrışması görünür kılınır ama tek motorlu hata yakalanamaz.
Dış araca verilen veri, o aracın saklama politikasına tabidir.

## A5: denetim ve pilot araçları (2026-12-01)

| Bileşen | Saldırı yüzeyi | Savunma | Doğrulama |
|---|---|---|---|
| `deploy/egress-audit` (TLS'i açan proxy) | Üretimde çalıştırılırsa tüm trafik ve token'lar açık okunur ve diske yazılır | Ayrı overlay + ayrı compose projesi; sürücü `EGRESS_AUDIT=1` ve **boş veritabanı** ister; sentetik veri; CA volume'u iş bitince silinir. Üretim `.env` sırları bu projeye verilmemelidir | `test_driver_refuses_to_run_outside_the_isolated_audit` |
| `tools/egress_audit.py` | Sızıntının kaçırılması (yanlış güven) | Düz / URL / base64 / Basic başlık araması; pozitif kontrol (izinli adlar görülmezse denetim KALIR); beklenen hedef görülmezse KALIR; yeni ağ modülü testi düşürür | `test_leaked_name_is_detected_in_every_encoding`, `test_every_outbound_call_site_is_known_to_the_audit` |
| Denetim raporu / kayıtları | `flows.jsonl` istek başlıklarını içerir | Çıktı dizini `.gitignore`'da; yalnız sentetik kimlik bilgisi kullanılır | |
| `pilot-check.sh` (root) | Yönetici sunucuda betik çalıştırır; sunucuyu değiştirme riski; argüman enjeksiyonu | Depodan stdin ile çalışır (sunucuda kalıcı değil); yalnız okuma; sayı/kullanıcı adı doğrulaması; tarama kullanıcısı ve sudoers kuralı **değişmez** | `test_pilot_script_is_read_only_and_lf`, `test_pilot_script_runs_from_stdin_and_rejects_bad_input` |
| Pilot çıktıları | Süreç komut satırları ve günlük satırları hassas olabilir | Yönetici makinesinde kalır; depoya eklenmez; yalnız özet sayılar IMPACT_REPORT'a yazılır | |

Kalan risk: denetim, kodun **gönderdiği** istekleri gösterir. Ele geçirilmiş bir bağımlılığa karşı ağ
engeli yalnız `docker-compose.egress.yml` kurulduysa ve yalnız orchestrator için vardır.

## Lab pilotu sonrası (2026-12-01)

| Konu | Değişiklik / risk | Doğrulama |
|---|---|---|
| Tarama hesabının ev dizini | root'a ait, hesap yazamaz: oturum açılışı hostta dosya bırakmaz; hesap ele geçirilse de ev dizinine kalıcı dosya koyamaz. Yükseltmede eski dosyalar silinir, `.ssh` sembolik bağlantıysa kaldırılır | `test_installer_validates_sudoers_before_changing_the_host_and_supports_sudo_rs`; iki VM'de iz denetimi |
| `sudo-rs` | Argümansız komut kısıtı `""` ile uygulanıyor (argümanlı çağrı reddedildi) | Ubuntu 26.04 VM |
| Java arşivlerini atlama | Kapsam boşluğu; imaj sayfalarında yazılı | `test_java_archives_are_skipped_so_one_jar_cannot_fail_the_whole_image_inventory` |
| **Açık risk:** containerd deposu + genel registry izni | Yerel imaj adı genel registry'ye sızar. Varsayılan (boş izinli liste) güvenli | Lab'da `registry_unverified`; LIMITATIONS 93 |

## Kurum içi e-posta (2026-12-01)

| Tehdit | Savunma | Doğrulama |
|---|---|---|
| Araya girme: `smtplib` varsayılanı sertifika doğrulamaz | Her TLS bağlantısında doğrulayan bağlam; kapatma ayarı yok | `test_tls_always_verifies_the_server_certificate`; lab: CA'sız gönderim reddedildi |
| Parolanın açık gitmesi | TLS yoksa gönderim reddedilir | `test_password_is_never_sent_without_tls` |
| Verinin dış adrese gitmesi (panelden alıcı ekleme) | Sunucu config'inde alan adı izin listesi; boş = gönderim yok; panel de reddeder | `test_recipients_are_limited_to_configured_domains`, `test_notification_recipients_outside_allowed_domains_are_rejected` |
| Parolanın sızması | Dosyadan okunur, yalnız orchestrator'da; compose parola değişkeni taşımaz; log maskeleme | `test_compose_wires_smtp_to_orchestrator_without_a_plaintext_password`; lab: loglarda yok |
| İzinli listedeki sunucunun kendisi | İçerik varlık / paket / CVE adı taşır: yalnız kurum içi SMTP (operatör sorumluluğu) | |

## Özet, analiz, sağlık, envanter arama ve sunucu düzenleme (2026-12-01)

| Yüzey | Risk | Savunma | Doğrulama |
|---|---|---|---|
| `/health` (viewer görür) | Servis / sunucu durumu bilgisi | Oturum zorunlu; yalnız ad, durum, hata kodu (sır, yol, IP yok) | `test_health_page_flags_stale_failed_and_disabled_components` |
| Analiz sayfaları ve grafik verisi | Güvenilmeyen adlarla XSS | Jinja autoescape; SVG'ye yalnız sayı; imleç metni `textContent` | `test_category_analytics_pages_show_their_own_findings_and_escape_names` |
| Envanter araması | Büyük / bozuk SBOM ile bellek tüketimi, XSS | Açılmış boyut sınırı, sonuç sınırı, tür denetimi, autoescape; sürüm yorumu yok | `test_package_search_lists_installed_hosts_and_images_without_any_finding`, `test_unreadable_inventory_is_reported_not_hidden` |
| Sunucu düzenleme | Pinli anahtar / IP değiştirerek bağlantıyı yönlendirme | Yalnız admin + CSRF; anahtar değişiminde parmak izi zorunlu; bekleyen işler iptal; eski / yeni değer audit'te | `test_server_edit_keeps_history_and_requires_confirmation_for_a_new_host_key` |

## Günlük özet bildirimi (2026-12-02)

| Yüzey | Risk | Savunma | Doğrulama |
|---|---|---|---|
| Günlük özet metni (e-posta + Teams) | Varlık / paket / CVE adı Teams'e (dış hizmet) sızması | 2026-12-09'dan beri İKİ metin: e-posta gövdesi (yalnız kurum içi, izinli alan adları) kritik açıkları ve kaynak adlarını yazar; Teams'e giden `build_digest(...)["teams"]` yalnız sayı içerir. Kaynak adlarındaki kontrol karakterleri (satır sonu dahil) temizlenir: sahte satır / bölüm üretilemez | `test_digest_counts_only_cvss_7_and_above_closed_in_window_and_still_open`, `test_digest_email_lists_critical_findings_then_every_scanned_source_per_category` |
| Bildirimlerdeki panel linki (Bildirimler → Panel adresi) | Linkin oltalama adresine çevrilmesi; linkte kimlik bilgisi | Yalnız yönetici + CSRF, denetim kaydı; yalnız `http(s)`, kullanıcı adı / parola / sorgu / `#` reddedilir, en çok 200 karakter | `test_panel_url_is_set_from_the_notifications_page_and_used_in_links` |
| `tools/send_daily_digest.py --send` | Alıcı listesini / kanalı aşan gönderim | Panelde açık kanal ve izinli alan adı kuralları aynen geçerli; `force` yalnız dedup anahtarına zaman ekler | `test_daily_digest_goes_to_email_and_teams_once_per_day_unless_forced` |
| "Hâlâ açık: 0" yanlış güvence | Taranmayan alan temiz sanılır | Kapalı kategori yazılmaz; taranamayan varsa uyarı satırı | `test_digest_reports_what_could_not_be_scanned` |
| Excel eki (`core/digest_report.py`, 2026-12-08) | Taranan sistemlerden gelen paket / kaynak adıyla formül enjeksiyonu; IP / erişim bilgisi sızması | `=`, `+`, `-`, `@` ile başlayan hücre metin olarak yazılır (formül değil); kontrol karakterleri temizlenir; IP / SSH bilgisi yazılmaz; yalnız e-posta (Teams'e gitmez) | `test_digest_excel_cells_are_text_not_formulas_and_urgency_is_readable`, `test_digest_list_rows_match_the_digest_numbers_and_leak_no_access_details` |
| Kapanmış açığın "açık" görünmesi | Yanlış alarm, rapora güven kaybı | PAT repoları App olmadan da 15 dk'da bir kontrol edilir; taramadan çıkarılmış / devre dışı kaynağın açıkları "Hâlâ açık"a girmez, ayrı satırda | `test_pat_repos_are_polled_without_a_github_app_and_count_as_checked`, `test_findings_of_disabled_or_excluded_sources_are_not_counted_as_still_open` |
| Uzun süre kapanmayan kritik açık gözden kaçar | Gecikmiş açık sayılar arasında kaybolur | Panel SLA ayarıyla hedef tarih; özetin en üstünde "Dikkat gerektirenler", gecikmede konu satırında [ACİL] / [DİKKAT]; Excel'de gecikmiş satır en üstte ve kırmızı | `test_overdue_critical_finding_reaches_the_subject_and_tops_the_excel_list` |


## Otomatik sahip atama: katkı verisi (2026-12-11)

`repo_contributors` yalnız **herkese açık GitHub kullanıcı adı + commit sayısı** tutar (GitHub `contributors` ucu);
commit e-postası, yazar adı ve commit içeriği saklanmaz (secret bulgularındaki "yazar kaydedilmez" kararıyla uyumlu:
burada kişi tanımlayıcı olarak panel kullanıcısıyla eşleştirilen GitHub adı kullanılır ve yalnız yönetici görür).
Panel GitHub'a bağlanmaz; veriyi orchestrator mevcut repo kimliğiyle (App / bağlantı token'ı / PAT) okur. Sahiplik
verilmesi görünürlük verir (görüntüleyici sahibi olduğu repoların bulgularını görür) -- bu yüzden varsayılan mod
**Kapalı**, önerilen başlangıç **Öneri**'dir (insan onayı); tüm atamalar `owner_assigned` / `owner_auto_assigned`
olarak denetim kaydına yazılır. Elle atama otomatiğin önündedir; sahip kaldırmak repoyu kilitler.
