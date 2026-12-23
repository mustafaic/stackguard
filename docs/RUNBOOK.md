# RUNBOOK.md

İşletim rehberi (master_prompt.md 7 — Aşama 5 deliverable). Kısa `docker compose ...`
komutları `deploy/` dizininden çalıştırılır (`cd deploy`); `-f deploy/docker-compose.yml` içerenler repo kökünden.

## 1. Kurulum: şirket sunucusu (ilk kez)

Platform şirketteki tek bir Linux sunucuda çalışır. Kapsam kademeli büyür: önce repolar, sonra birkaç sunucu
ve container'ları, en son 15-20 sunucu (§1.9). Bu bölümdeki komutlar **repo kökünden** çalıştırılır
(`-f deploy/docker-compose.yml`; compose `deploy/.env`'i kendiliğinden okur, proje adı `deploy` olur).

**Betikle:** §1.3'ten sonra `bash deploy/setup-server.sh` (sudo'suz, kendi kullanıcınızla) §1.1-1.6 ve §1.8'i sırayla
yapar: makine, Docker ve dış erişim denetimi, sırlar (var olanı ezmez), `.env` soruları, derleme/başlatma, sağlık
kontrolü, ilk admin, yedek cron'u; sonda elle kalanları (§1.7 güvenlik duvarı ve TLS, §1.7b panel ayarları, anahtar
saklama) listeler. Tekrar çalıştırmak güvenlidir; çalışan kurulumda önce yedek alır (§1.10).
`bash deploy/setup-server.sh --check` hiçbir şeyi değiştirmeden aynı denetimi yapar.

### 1.1 Makine

| | Öneri | Not |
|---|---|---|
| İşletim sistemi | Ubuntu 22.04/24.04 LTS, Debian 12 ya da RHEL 9 | Docker Engine (RHEL'de Docker CE) + compose v2 eklentisi (Docker Desktop değil) |
| CPU | 4 vCPU | Tarama sırasında 1-2 çekirdek dolar, boşta ~0 |
| RAM | 8 GB (en az 6) | Worker işleri **sırayla** yapar: RAM sunucu sayısıyla artmaz, yalnız süre uzar. Worker `/tmp`'si tmpfs'tir (2 GB'a kadar RAM) |
| Disk | 80 GB, `/var/lib/docker` aynı diskte | Zafiyet DB'leri ~12 GB (Grype ~7.5, Trivy ~3.8, OSV ~0.3), imajlar ~5 GB, geçici imaj çekimi ≤1.5 GB (`IMAGE_MIN_FREE_BYTES` 3 GB altına inince çekim durur) |

Bu boyut 20 sunucuya kadar yeter (2 repo + lab ile ölçüldü, 20 sunucu için tahmin): boşta ~1.2 GB RAM,
tarama sırasında 4-6 GB. Günlük tarama 20 sunucuda ~1-2 saat sürer (ilk tur 2-4 saat).

### 1.2 Kurulumdan önce BT ekibinden istenecekler

1. **Dış erişim (:443)** tarama sunucusundan: `deploy/proxy/egress-allow/domains.txt` listesi (GitHub, OSV, KEV,
   EPSS, Trivy DB, Grype DB). Engelli kalırsa DB'ler güncellenmez ve bulgular kapanmaz (§5, §14).
2. **Panel erişimi:** bir DNS adı (ör. `secscan.sirket.local`) ve kurum CA'sından TLS sertifikası (§1.7).
3. **GitHub:** organizasyona GitHub App kurulumu (§2) ya da repo bazında okuma yetkili PAT (§2b).
4. **Kademe 1b ve sonrası için:** kurum registry'sinde pull-only robot hesabı (§12); tarama sunucusundan hedef
   sunuculara SSH (22) güvenlik duvarı izni; SOC bildirimi ve hedef sunucu sahiplerinden **yazılı onay** (§13).
5. **Bildirim:** SMTP bilgileri (§17.1) ve/veya Teams webhook.

### 1.3 Kod

```bash
sudo mkdir -p /opt/secscan && sudo chown "$USER" /opt/secscan
git clone https://github.com/mustafaic/stackguard.git /opt/secscan   # repo özelse okuma yetkili token/deploy key
cd /opt/secscan
git log -1 --oneline   # kurulan sürümü not edin
```

### 1.4 Sırlar

Hepsi git dışında kalır (`.gitignore`). Anahtarları ayrıca parola yöneticisine de kaydedin; özellikle
`backup_encryption_key` kaybolursa eski yedekler açılamaz.

```bash
# Dört Fernet anahtarı (her biri AYRI; açıklamalar deploy/secrets/README.md)
for k in backup teams repo_token netbox; do
  openssl rand -base64 32 | tr '+/' '-_' > deploy/secrets/${k}_encryption_key
done
chmod 0400 deploy/secrets/*_encryption_key

# GitHub App özel anahtarı (§2)
cp <indirilen>.pem deploy/secrets/github_app_private_key.pem && chmod 0400 deploy/secrets/github_app_private_key.pem

# Executor DB parolası (SSH anahtarları kademe 1b'de, §13.1)
openssl rand -base64 33 > deploy/executor-secrets/db/password
sudo chown 10002 deploy/executor-secrets/db/password && sudo chmod 0400 deploy/executor-secrets/db/password
```

`openssl` ile üretilen anahtar `Fernet.generate_key()` çıktısıyla aynı biçimdedir (32 bayt, URL-safe base64);
orchestrator imajında doğrulandı.

### 1.5 `.env`

```bash
cp deploy/.env.example deploy/.env && chmod 0600 deploy/.env
```

Kademe 1a için değiştirilecekler (geri kalan varsayılanlar kalır):

```
POSTGRES_PASSWORD=<openssl rand -base64 24 çıktısı>
GITHUB_APP_ID=<app-id>
GITHUB_APP_INSTALLATION_ID=<installation-id>
GITHUB_APP_PRIVATE_KEY_PATH=/run/secrets/github_app_private_key.pem
PANEL_BASE_URL=https://secscan.sirket.local
SESSION_COOKIE_SECURE=true          # TLS proxy kurulana kadar (§1.7) false
DISPLAY_TIMEZONE=Europe/Istanbul
HEARTBEAT_URL=<kurum içi izleyici, §10>
```

SMTP ayarları için §17.2. Sunucu ve imaj taraması bu aşamada **kapalı** kalır (`.env.example` varsayılanı).

**Kurum proxy'si:** sunucu dışarı yalnız proxy ile çıkıyorsa `PROXY_URL=http://proxy.sirket.com:8080` ve
`PROXY_NO_PROXY=<kurum içi alan adları, virgüllü>` (betik kabuktaki `https_proxy`/`NO_PROXY`'yi algılayıp sorar).
İmaj derlemesi ve dışarı çıkan servisler (orchestrator, app, watchdog) bunu kullanır. Docker servisinin imaj
çekmesi için ayrıca `/etc/docker/daemon.json` içinde `"proxies"` gerekir. Proxy'nin TLS'i açtığı ya da engellediği
adresler için (betik "TLS doğrulanamadı" der) BT'den SSL incelemesi istisnası isteyin; EPSS erişilemezse bulgular
otomatik kapanmaz.

### 1.6 Başlatma ve ilk kontrol

```bash
docker compose -f deploy/docker-compose.yml up -d --build    # migrate kendiliğinden çalışır
docker compose -f deploy/docker-compose.yml ps               # migrate "exited (0)", diğerleri "running/healthy"
curl -s http://localhost:8081/healthz; curl -s http://localhost:8080/healthz   # {"status":"ok"}
docker compose -f deploy/docker-compose.yml logs orchestrator --tail 30 | grep -i "GitHub App"
docker compose -f deploy/docker-compose.yml exec app python tools/create_admin.py --username <ad> --role admin
```

Test, `backup` ve `restore` servisleri profillidir; `up -d` onları başlatmaz. İlk açılışta OSV/KEV/EPSS
indirilir (birkaç dakika). Panel → *Sistem sağlığı* yeşile dönmeli, *Repolar* listesi dolmalı.

### 1.7 Ağ ve HTTPS

- Compose `8081` (panel) ve `8080` (orchestrator health/metrics) portlarını **tüm arayüzlerde** yayınlar.
  Docker yayınlanan portlarda `ufw`/INPUT kurallarını atlar; kısıtlamayı `DOCKER-USER` zincirinde yapın:
  ```bash
  # <dis-arayuz>: ip route get 1.1.1.1 çıktısındaki "dev" (ör. eth0, ens192)
  sudo iptables -I DOCKER-USER -i <dis-arayuz> -p tcp -m conntrack --ctorigdstport 8080 -j DROP
  sudo iptables -I DOCKER-USER -i <dis-arayuz> -p tcp -m conntrack --ctorigdstport 8081 -j DROP
  ```
  Aynı sunucudaki reverse proxy `127.0.0.1:8081`'e erişmeye devam eder (loopback bu zincirden geçmez).
  Kuralları kalıcı yapın (`iptables-persistent`). **Bu kurallar bu çalışmada denenmedi**; uyguladıktan sonra
  başka bir makineden `curl http://<sunucu>:8081/healthz` reddedilmeli.
- **TLS:** platformda TLS yok. Aynı sunucuda kurum sertifikasıyla bir reverse proxy (nginx/Caddy) kurun,
  `https://secscan.sirket.local` → `http://127.0.0.1:8081`. Sonra `.env`'de `SESSION_COOKIE_SECURE=true` ve
  `docker compose -f deploy/docker-compose.yml up -d app`. **Denenmedi**; düz HTTP ile `true` kalırsa giriş
  döngüye girer (§8).

### 1.7b Bildirim ayarları (ilk gün)

Panel → *Bildirim ayarları*:

- **Kapsam:** "Yalnız yaması yayımlanmışlar" (CVSS 7+ ve yaması olan açıklar).
- **CVSS eşikleri:** *Anlık bildirim eşiği* (varsayılan 9: bu skor ve üzerindeki yeni repo/imaj/sunucu bulgusu hemen
  bildirilir) ve *Günlük özet eşiği* (varsayılan 7). 0.1 adımlıdır (ör. 7.5). "KEV listesindekileri eşiğin altında da
  bildir" işaretliyse aktif sömürülen açık skorundan bağımsız gider. Kaynak sahiplerine giden bildirimler de aynı
  eşikleri kullanır.
- **E-posta biçimi:** "Özet metni + açık listesi eki (Excel)". Ek tek bir `.xlsx` dosyasıdır
  (`stackguard-guvenlik-ozeti-YYYY-AA-GG.xlsx`; Windows ve Mac'te açılır): *Özet*, *Açık bulgular* (en acil olan
  en üstte; kırmızı = hedef kapanma süresi geçmiş, turuncu = 2 gün içinde doluyor), *Kapananlar*, *Kapsam* (taranan / taranamayan / taramadan çıkarılmış kaynaklar).
- **Panel adresi** (*Bildirimler → Günlük özet → Bildirimlerdeki panel linki*): e-postalardaki link. Çalışanların
  panele tarayıcıdan girdiği adresi yazın. HTTPS ve alan adı yoksa geçici olarak `http://<sunucu-adı-ya-da-IP>:8081`
  (bu durumda §1.7'deki `DOCKER-USER` kuralları 8081'i dışarıya kapatır; ya kuralı ofis ağına açın ya da proxy
  kurulunca adresi güncelleyin). Proxy kurulunca `https://secscan.sirket.local` yapın. Boş bırakılırsa `.env`
  `PANEL_BASE_URL` kullanılır; o da boşsa e-postalarda link yer almaz.
- **E-posta metni:** üstte rapor / son tarama zamanı ve kapsam → *KRİTİK* listesi (hedef süresi geçmiş, 2 gün içinde
  dolacak ya da KEV / CVSS 9+ her açık: CVE – kaynak – CVSS – gecikme; en çok 50 satır, gerisi ekte) → *Repolar*,
  *Sunucular*, *Docker imajları* başlıklarında taranan her kaynak bir satır (hâlâ açık · yeni · kapanan) → uyarılar →
  panel linki. Teams'e aynı özetin yalnız sayıları gider. HTML e-postanın üstündeki kartlarda *Süresi geçmiş* 0'dan
  büyükse kırmızı, 0 iken nötr (gri); *Kapanan* her zaman yeşildir.
- **Uygulama adı:** e-postalar "StackGuard" gönderen adıyla, Teams mesajları "StackGuard: ..." başlığıyla gider.
  E-posta konuları adı içermez (posta kuralları bozulmasın); kural için gönderen adresini de kullanabilirsiniz.
- **Hedef kapanma süreleri:** *Ayarlar → SLA* (varsayılan KEV 1, CVSS 9+ 3, CVSS 7+ 14 gün). Kritik bir açık bu
  süreyi aşarsa özetin konusu `[ACİL] ...`, başka bir açık aşarsa `[DİKKAT] ...` ile başlar. Şirket politikasına
  göre bu değerleri ilk gün ayarlayın.
- Deneme: `docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_daily_digest.py --send`
  → e-posta + Excel eki ve Teams mesajı gelmeli.

**Tarama planı** ekranında repo, Docker imajı ve sunucu için ayrı saat, sıklık ve durum seçin.
6 veya 12 saatte bir, her gün, iki günde bir ve haftada bir seçenekleri vardır. Haftalık planda günü de
seçin. Örneğin 03.00 ile başlayan altı saatlik plan 03.00, 09.00, 15.00 ve 21.00’de çalışır.
**Değişiklikleri kaydet** tüm satırları ve gelişmiş ayarları birlikte kaydeder. Yalnız yönetici düzenleyebilir.

Saatler panel saat diliminde gösterilir ve UTC olarak saklanır. Varsayılan saatler Türkiye saatiyle repo
için 03.00, imaj için 04.00 ve sunucu için 05.00’tir. Kayıtlı repo saati ve imaj periyodu korunur.
Zamanlayıcı seçili saat içinde yeniden başlarsa kaçırılan işi bir kez başlatabilir. O saat tamamen geçmişse
sonraki planlı zamanı bekler. İki günlük plan, diğer ayarlar kaydedildiğinde başlangıç tarihini korur.

Duraklatma yalnızca yeni periyodik işleri durdurur. İlk tarama, manuel istekler, başlamış işler ve
sonuçların işlenmesi bağımsızdır. Sunucuda kapalı servisler panelden açılamaz. Tekil varlıkların
tarama kapsamını değiştirmek için kaynak adına tıklayarak **Tüm varlıklar** ekranına gidin.

**Gelişmiş ayarlar** bölümünden zafiyet verisi güncelleme aralıklarını, sunucu bakım penceresini,
iki toplama arasındaki asgari süreyi ve görüntüleyicilerin manuel tarama yetkilerini yönetin.
Sunucu satırı planlanan işi gösterir. Toplama, güvenlik sınırı dolana ve bakım penceresi açılana kadar
bekleyebilir. İşler yükü dağıtmak için kısa bir gecikmeyle başlatılabilir. Sunucuya özel bakım penceresi
önceliklidir. Eski 24 saatlik varsayılan genel planı izler. Diğer özel aralıklar ek alt sınır olarak korunur.

Her planlı repo kontrolünde yeni commit’ler ve tanımlı ek dallar veya etiketler kontrol edilir. Mevcut
bağımlılıklar son indirilen zafiyet verileriyle eşleştirilir. İki motorun toplamı tek satırda görünür.
Değişen repoların bağımlılık ve secret taramaları kuyruktan tamamlandıkça ayrıca listelenir.
Elle veritabanı güncellemesi yeni OSV verisi indirirse ek eşleştirme yapılır. Planlı saat değişmez.

Tanılama günlüğündeki `scan_schedule` bölümü saat dilimini ve üç kaynak türünün kontrol zamanlarını
gösterir. `scans` bölümünde seçili aralığın en son 2.000 kaydının zamanı, türü, durumu ve başlatılma
nedeni bulunur. Eski kayıtlarda neden bilinmiyorsa `legacy` yazılır.

**GitHub bağlantısı (tek token, çok repo):** *Repolar → GitHub bağlantısı ekle* → ad + token → "token'ın gördüğü
repoları listele" (isteğe bağlı org filtresi) ya da "yalnız yazdığım repolar". Orchestrator ~15 sn içinde token'ı
doğrular (`GET /user`), listeyi çıkarır (`GET /user/repos` ya da repo başına `GET /repos/{owner}/{repo}`); keşif
modunda admin bağlantı sayfasında repoları işaretleyip **Seçimi kaydet ve taramayı başlat**'a basar. Liste 6 saatte bir
yenilenir. Sorun giderme:
- *"Token geçersiz, iptal edilmiş ya da süresi dolmuş"* → bağlantı sayfasında **Token'ı yenile**.
- *Liste boş* → fine-grained token'da repolar seçili mi; SSO'lu organizasyonda token *Configure SSO → Authorize* ile
  yetkilendirildi mi (yetkisizse GitHub `X-GitHub-SSO: partial-results` döner ve o organizasyonun repoları gelmez).
- *"Token'ın bu işleme yetkisi yok"* → fine-grained: Contents + Metadata Read-only; classic: `repo`.
- GHE.com kullanılıyorsa *Ayarlar → GitHub* API adresi `https://api.<şirket>.ghe.com` olmalı.

### 1.8 Yedek ve izleme

```bash
# /etc/cron.d/secscan-backup  (her gün 03:00)
0 3 * * * root docker compose -f /opt/secscan/deploy/docker-compose.yml run --rm backup >> /var/log/secscan-backup.log 2>&1
```

Yedekler `deploy_backups` volume'üne şifreli yazılır ve 14 gün tutulur. Sunucu dışına da kopyalayın
(örnek: `docker run --rm -v deploy_backups:/b:ro -v /mnt/yedek:/out alpine cp -n /b/. /out/` → kurumun yedek
alanına). Restore testini ilk hafta bir kez yapın (§6).

İzleme: `HEARTBEAT_URL` (§10), günlük özetin her gün gelmesi, panel *Sistem sağlığı*.

### 1.9 Kademeli açılış

Her kademeden önce yedek alın (`run --rm backup`); `.env` değişikliğinden sonra
`docker compose -f deploy/docker-compose.yml up -d`. Bir sonraki kademeye geçmeden en az bir hafta izleyin.

| Kademe | Kapsam | `.env` | Ayrıntı |
|---|---|---|---|
| 1a | Yalnız repolar | §1.5 | Günlük özet geliyor, canary yeşil, Coverage'da açıklanamayan boşluk yok |
| 1b | + 2-3 düşük riskli sunucu, önce yalnız envanter | `HOST_SCAN_ENABLED=true`, `HOST_DRY_INVENTORY=true`, `SSH_GATE_ALLOW_DIR=/etc/secscan/ssh-gate` | §13.1-13.3, hedefe `install.sh --with-image-inventory`, etki ölçümü §13.2 / §16.2 |
| 1c | Aynı sunucularda tarama + container imajları | `HOST_DRY_INVENTORY=false`, `IMAGE_SCAN_ENABLED=true`, `HOST_IMAGE_SCAN_ENABLED=true`, `IMAGE_REGISTRY_ALLOWLIST=<kurum registry>`, `IMAGE_REGISTRY_DOCKER_CONFIG_DIR=/run/secrets/registry` | §13.4, §12, §12.1. İlk açılışta Trivy + Grype DB iner (~11 GB) |
| 2 | 5-10 sunucu | `IMAGE_MAX_PULLS_PER_CYCLE=15` | `targets.txt`'e IP ekleyip `restart ssh-gate`; panelden sunucu ekle |
| 3 | 15-20 sunucu | `IMAGE_MAX_PULLS_PER_CYCLE=20`-`30` (ilk hafta), sonra 10 | Disk %70'i geçerse büyütün |

İmaj çekim limiti: döngü varsayılan olarak 6 saatte bir, döngü başına `IMAGE_MAX_PULLS_PER_CYCLE` **yeni** imaj (varsayılan 5 =
günde 20). Daha önce taranmış digest tekrar çekilmez; limit yalnız ilk turu ve yeni sürümleri etkiler.
Benzersiz imaj sayısı için: `tools/inventory_report.py` (§13.1 adım 8).

Prod sunucular RHEL ise §13.6 doğrulaması bitene kadar eşleştirme yapılmaz (`RHEL_VALIDATED=false`).

### 1.10 Sürüm güncelleme

```bash
cd /opt/secscan
docker compose -f deploy/docker-compose.yml run --rm backup
git pull --ff-only
docker compose -f deploy/docker-compose.yml up -d --build   # yeni migration'lar migrate ile uygulanır
```

Sorun olursa önceki commit'e dönüp (`git checkout <not edilen commit>`) yedekten restore edin (§6);
migration'lar geri alınmadan eski kod yeni şemayla çalışmayabilir.

## 2. GitHub App kurulumu

1. GitHub'da bir App oluşturun (Settings → Developer settings → GitHub Apps).
2. İzinler: **Contents: Read-only**, **Metadata: Read-only** (Dependabot
   alert okumak istiyorsanız ayrıca **Dependabot alerts: Read-only**).
   Administration GEREKMEZ (VERIFIED_FACTS.md madde 10).
3. Private key'i indirin (`.pem`), `deploy/secrets/<dosya-adı>.pem` olarak
   koyun (bkz. `deploy/secrets/README.md`).
4. App'i organizasyona/hesaba kurun (Install App), Installation ID'yi not
   edin (URL'de görünür: `.../installations/<ID>`).
5. `.env`'de `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`,
   `GITHUB_APP_PRIVATE_KEY_PATH` değerlerini girin, `docker compose up -d
   orchestrator` ile yeniden başlatın.
6. Loglarda `"GitHub App kimligi yuklendi"` mesajını doğrulayın:
   `docker compose logs orchestrator --tail 20`.

**Bilinmeyen nokta (ASSUMPTIONS.md #8):** GHES kullanıyorsanız kurulum
onay akışı farklı olabilir — bu depoda doğrulanmadı.

### 2b. GitHub App olmadan: token ile GitHub bağlantısı (bir ya da çok repo)

GitHub App kurmadan repoları bir token ile eklemek için:

1. `deploy/secrets/repo_token_encryption_key` dosyasının var olduğundan
   emin olun (yoksa üretin, bkz. `deploy/secrets/README.md`
   "repo_token_encryption_key"), `docker compose -f deploy/docker-compose.yml up -d app orchestrator`
   ile yeniden başlatın.
2. GitHub'da token oluşturun: fine-grained token'da **Contents: Read-only** ve
   **Metadata: Read-only** (organizasyonun bütün repoları için *Repository access →
   All repositories*), classic token'da `repo`. Organizasyon SSO kullanıyorsa token'ı
   GitHub'da SSO için yetkilendirin.
3. Admin olarak *Repolar → GitHub bağlantısı ekle*: ad, token ve yöntem
   ("token'ın gördüğü repolar" ve isteğe bağlı organizasyon filtresi, ya da "repo listesi").
4. ~15 sn içinde orchestrator token'ı doğrular. "Token'ın gördüğü repolar" yönteminde
   bağlantı sayfasında repoları işaretleyip **Seçimi kaydet ve taramayı başlat**'a basın;
   "repo listesi" yönteminde yazılan repolar kendiliğinden eklenir. Eklenen repolar listede
   bağlantının adıyla görünür ve ilk taramaları kuyruğa girer. Sorun giderme: §1.7b'nin sonu.

GHE.com'da *Ayarlar → GitHub → GitHub API adresi* `https://api.<şirket>.ghe.com` olmalıdır
(kurulum başına tek GitHub adresi). Eski "+ Proje Ekle" formuyla eklenmiş repolar
("Manuel (PAT)") çalışmaya devam eder; aynı repo bir bağlantıda seçilirse (iki yöntemde de)
bağlantı onu devralır, eski tekil token silinir, bulguları korunur.

## 3. İlk admin oluşturma

TOTP kaldırıldığı için (ASSUMPTIONS.md #14) bu artık tek adım:

```
docker compose exec app python tools/create_admin.py --username <kullanıcı-adı> --role admin
```

Parola terminalde `getpass` ile (gizli) istenir. **İlk admin dışındaki**
tüm kullanıcılar (admin veya viewer) panelden (`/users`, admin girişi
gerekir) oluşturulabilir.

### Profil ve kullanıcı dizini

0022 geçişi kullanıcı tablosuna tam ad, profil resmi ve görsel sürümü ekler.
Uygulama ile orchestrator bileşenlerini aynı sürüme güncelleyin.
Görüntüleyiciler de *Kullanıcılar* ekranını açabilir. Yeni hesap oluşturmak
için yönetici olarak *Kullanıcı ekle* düğmesine basın. Görüntüleyici hesabı
oluşturulduğunda kişinin kaynaklarını düzenleme ekranı açılır.

Kullanıcı sol alttaki hesap menüsünden *Profilim* sayfasını açar. Bildirim adresi
tanımlı alan adı kısıtlarına uymalıdır. Profil resmi olarak en çok 10 MB ve 50 megapiksel boyutunda JPEG, PNG,
WebP, HEIC/HEIF, AVIF, GIF, BMP veya TIFF yüklenebilir. Panel ilk kareyi
kullanır ve konum dahil görselin üst verilerini kaldırır. 0023 geçişiyle
192 × 192 küçük resme ek olarak uzun kenarı en çok 1600 piksel olan,
oranı korunmuş bir JPEG kaydedilir. Eski fotoğraflarda yüksek çözünürlük
için dosyayı yeniden yükleyin. Fotoğrafı tıklayarak büyütün. Önizleme merkezden kare
kırpılır ve ekrana göre en fazla 520 × 520 piksel gösterilir. Dışına tıklayarak veya Esc ile kapatabilirsiniz.
Kendi parolasını değiştiren kullanıcının diğer panel oturumları kapanır.
Yönetici parolayı sıfırladığında kişinin tüm panel oturumları kapanır.

### Kaynak atama

1. *Kaynak atama → Repolar* bölümünde *Commit verisini şimdi yenile* ile
   ilk verileri alın. Özellikle eski sürümden geçerken ilk 15 katılımcının
   dışında kalanları da almak için verileri yenileyin. Olağan yenileme
   aralığı 24 saattir.
2. *Kullanıcılar → GitHub kullanıcı eşleştirme* altında eşleşmeyen yazarları
   kontrol edin. Eşleştirme kaynak erişimi sağlayabildiği için hesap sahibini
   doğrulayın. Mevcut bir bağlantıyı *Profili düzenle* ile değiştirin.
3. *Öneri* modunda önerileri kontrol ederek onaylayın. Önceden kapalı olan
   kural bu modda başlar. *Otomatik atama* modunda lider değiştiğinde
   atama da değişebilir. Eski minimum commit ayarı artık kullanılmaz.
4. Repolarda, sunucularda ve imajlarda *Sorumlular* penceresinden bir veya
   daha çok kişiyi elle seçebilirsiniz. Kaydedilen seçim mevcut ekibin yerini alır.
   Elle atanan sorumlular korunur. Otomatik modda sorumlusuz kalan repolar bir sonraki eşleştirmede yeniden değerlendirilir.

Varlık listelerinden yöneticiler paneldeki repo, sunucu ve imaj kayıtlarını silebilir.
Silme, kaynağın paneldeki bulgularını ve tarama geçmişini kaldırır. Repo ve sunucu
atamaları da temizlenir. İmaj atamaları imaj adına bağlı olduğu için diğer sürümler
için korunur. Repo veya imaj kaynakta görünüyorsa otomatik keşif tekrar ekleyebilir.

*Varlıklar → Sunucular → Sunucu ekle* formunda SSH parolası gerekmez.
[Toplayıcı kurulumunu](../deploy/host-collector/INSTALL.md) ve
[executor anahtar dizinini](../deploy/executor-secrets/README.md) hazırlayın.
Listede daha önce kullanılmış dosya adları görünür. Panel dosyanın varlığını
denetleyemez. Özel anahtar executor üzerinde kalır. Sunucunun genel anahtarını
ve parmak izini güvenilir bir kanaldan doğrulayın.

## 4. Parola sıfırlama

- **Panelden** (admin başka bir kullanıcının parolasını unuttuğunda):
  `/users` sayfasında ilgili satırda "Parola sıfırla".
- **CLI'dan** (hiçbir admin hesabına giriş yapılamıyorsa — tüm adminler
  kilitli/parolası unutulmuşsa):
  ```
  docker compose exec app python tools/create_admin.py --username <kullanıcı-adı> --reset-password
  ```

## 5. Egress allowlist yönetimi

Allowlist **sunucu/ağ seviyesinde** tutulur (uygulama arayüzünden
değiştirilemez — kasıtlı, master_prompt.md 5). Varsayılan izin verilenler:
- GitHub API (`api.github.com` veya GHES host'u)
- `osv-vulnerabilities.storage.googleapis.com` (OSV-Scanner offline DB)
- `raw.githubusercontent.com` (cisagov/kev-data mirror için — `docs/EGRESS_REPORT.md`'de doğrulanan gerçek host, `cisa.gov` 403 döndürüyor)
- `epss.empiricalsecurity.com` (EPSS)

**Periyodik yenileme gerekli:** `GET https://api.github.com/meta`
içindeki `hooks` alanı GitHub'ın webhook/API IP aralıklarını listeler ve
**değişebilir** (VERIFIED_FACTS.md madde 7: 2026-10-29'da yeni CIDR'ler
eklendi). Statik tek-seferlik bir kural YETERSİZ — bu listeyi periyodik
(ör. aylık) kontrol edip güvenlik duvarı kurallarını güncelleyin.

## 6. Yedekleme ve geri yükleme

**Yedek alma** (manuel veya host cron ile zamanlanmış):
```
docker compose run --rm backup
```
Çıktı: `deploy_backups` Docker volume'üne şifreli bir dosya
(`scanner_backup_<UTC-zaman-damgası>.sql.enc`). Retention varsayılan 14
gün (`BACKUP_RETENTION_DAYS`).

**Host cron örneği** (Linux, günde bir kez 03:00):
```
0 3 * * * cd /path/to/deploy && docker compose run --rm backup >> /var/log/scanner-backup.log 2>&1
```

**Restore testi** (SADECE izole bir hedefe — `postgres-test` veya ayrı bir
konteyner, CANLI DB'ye ASLA):
```
docker compose run --rm restore --backup /backups/<dosya-adı>.sql.enc \
  --target-database-url "postgresql+psycopg://scanner:<parola>@postgres-test:5432/scanner_test"
```
`restore.py` hedef URL, çalışma ortamının CANLI `DATABASE_URL`'iyle
AYNIYSA komutu reddeder (atlanamaz güvenlik kontrolü).

**Anahtar yönetimi:** `deploy/secrets/backup_encryption_key` kaybolursa
hiçbir eski yedek çözülemez. Bu dosyayı AYRICA (ör. bir parola
yöneticisinde) yedekleyin.

## 7. Scanner/DB güncelleme prosedürü

1. OSV-Scanner/Gitleaks yeni sürümü resmi checksum ile doğrulayın
   (VERIFIED_FACTS.md'deki pinleme deseniyle aynı).
2. `deploy/Dockerfile.worker`'da sürüm/digest'i güncelleyin.
3. **Golden-file testlerini** çalıştırın (`tests/unit/test_osv_scanner_adapter.py`,
   `tests/unit/test_gitleaks_adapter.py`) — yeni sürümün çıktı şeması
   değişmediğini doğrular.
4. Gitleaks kural seti güncellenirse (Gitleaks'in gömülü varsayılan kural
   seti) **tam yeniden tarama** tetiklenmeli (master_prompt.md 4.4) —
   `repositories.last_scanned_sha` sütununu ilgili repolar için `NULL`'a
   çekmek bunu zorlar (`orchestrator/secret_scan.py::full_rescan` mantığı).
5. `docker compose build --no-cache worker` + yeniden deploy.

**Platformun kendi bağımlılıkları (üç ayda bir ve kritik duyuruda):**

1. `docker compose -f deploy/docker-compose.yml build --pull --no-cache` (taban imaj + dağıtım yamaları).
2. Kendi imajlarınızı tarayın (worker imajı, ağsız, yerel Trivy DB): `docker save deploy-app:latest -o app.tar`,
   sonra `trivy image --input app.tar --scanners vuln ...` (bayraklar `adapters/trivy_image.py`; `.jar` atlanır).
3. Açığı olan Python paketini `requirements.txt`'de, aracı Dockerfile'da (resmî SHA256 ile) güncelleyin.
4. Testler, canary (`system_heartbeats` içinde `canary`) ve dış trafik denetimi (§16.1).

**Tanılama günlükleri**

Yönetici olarak *Sistem sağlığı → Tanılama günlükleri* bölümünden son saati, son 24 saati,
son 7 günü veya eldeki tüm kayıtları seçin. *Raporu indir* düğmesiyle JSON, TXT veya CSV alın.
Zamanlar UTC, süreler saniye cinsindendir. Raporun sağlık özeti indirme anına aittir.
Sayaçlar saklanan tüm kayıtları gösterir. Zaman seçimi yalnızca indirilen olayları filtreler.

- Panel, orchestrator ve watchdog kendi başlangıçlarını, kapanışlarını, uyarılarını ve
  hatalarını kaydeder. Her biri dakikada bir son çalışma zamanını günceller. Son sinyal
  üç dakikadan eskiyse durumu `stale` olur. `previous_stop_unconfirmed` önceki çalışmanın
  kapanış kaydı olmadığını, `heartbeat_gap` sinyalde boşluk olduğunu gösterir. Bu olaylarda
  `location` son bilinen sinyal zamanıdır. Bu bilgiler tek başına kesintinin nedenini kanıtlamaz.
- HTTP 5xx yanıtları için yol şablonu, istisnalarda hata sınıfı ve varsa uygulama içi
  dosya, satır ve fonksiyon bilgileri yer alır. İstek içeriği, sorgu parametreleri, ham hata
  mesajları ve yerel değişkenler alınmaz. Worker ve executor için kuyruk özeti bulunur.
  Ayrıntılı incelemede sunucu ve Docker kayıtlarına da bakın. Raporu dışarı vermeden önce
  gözden geçirin. Sistem kendiliğinden bir yapay zekâ servisine veri göndermez.
- Kayıtlar yerel Docker `diagnostics` biriminde PostgreSQL'den ayrı tutulur. Varsayılan
  14 gün, seçenekler 1, 7, 14, 30, 60 ve 90 gündür. En yeni 25.000 olay saklanır.
  Süreyi kısaltınca eski olaylar hemen silinir. Bu ayar denetim geçmişini ve Docker
  çıktılarını değiştirmez. Panelden indirmeler ve süre değişiklikleri denetim kaydına girer.
- Panel veya PostgreSQL çalışmıyorsa uygulama imajı ve birim mevcutken sunucuda aşağıdaki
  komutla olayları ve son servis sinyallerini alabilirsiniz. Bu dosyada anlık veritabanı
  özeti olmaz. Docker birimini silmek geçmişi de siler.

```bash
docker compose -f deploy/docker-compose.yml run --rm -T --no-deps app python -m core.diagnostics > stackguard-diagnostics.json
```

**Zafiyet veritabanlarını elle denetleme:** *Sistem sağlığı → Zafiyet veritabanı güncellemeleri → Güncellemeleri
denetle* (yalnız yönetici). Panel internete çıkmaz; isteği kaydeder, orchestrator ~10 sn içinde OSV / KEV / EPSS
(açıksa Trivy / Grype) indirmesini başlatır. Kaynak başına sonuç: *Güncellendi*, *Zaten güncel* ya da *İndirilemedi*
(hata metniyle). OSV verisi değiştiyse tam eşleştirme (Hat B) hemen çalışır. Trivy/Grype son 2 dakikada indirildiyse
yeniden indirilmez. Periyodik döngü aynı anda çalışıyorsa denetim onun bitmesini bekler (iş başına kilit). İstek
denetim kaydına (`advisory_update_requested`) yazılır.

`docker compose up -d` yalnız platform servislerini başlatır; `backup` / `restore` ve test servisleri
profillidir, adıyla çalıştırılır (`run --rm backup`).

## 8. Sorun giderme

| Belirti | Olası neden | Kontrol |
|---|---|---|
| Orchestrator "skeleton modda" | GitHub App kimliği eksik/okunamıyor | `docker compose logs orchestrator \| grep "GitHub App"` |
| `/healthz` 503 | DB erişilemiyor | `docker compose logs postgres`, `docker compose ps` |
| Bulgular hiç kapanmıyor | Advisory DB bayat | Dashboard'daki "Advisory DB tazeliği" kartına bakın |
| pg_dump/pg_restore sürüm hatası | Client/server sürüm uyuşmazlığı | `deploy/Dockerfile.orchestrator`'da `postgresql-client-16` pinlemesi var mı kontrol edin |
| Panelde giriş döngüsü (sürekli /login) | CSRF cookie engellendi (tarayıcı ayarı) veya `SESSION_COOKIE_SECURE=true` + düz HTTP | `.env`'de `SESSION_COOKIE_SECURE` değerini ortamla eşleştirin |
| Worker işleri hiç tamamlanmıyor | Worker container çökmüş/yeniden başlıyor | `docker compose logs worker`, `docker compose ps worker` |

## 9. Dependabot recall karşılaştırması (bağımsız doğrulama)

Kendi read-only PAT'ınızla (ilgili repolarda `security_events` kapsamı,
GitHub App izinlerine HİÇBİR ŞEY eklenmez) çalıştırın:
```
docker compose run --rm --entrypoint python orchestrator \
  tools/dependabot_compare.py
```
(`DEPENDABOT_COMPARE_TOKEN` ortam değişkeni ile token verin.) Çıktı:
hangi Dependabot alert'lerinin bizim `findings` tablomuzda karşılığı
olmadığını ("KAÇIRILAN", recall gap) ve genel recall yüzdesini raporlar.
Dependabot burada SADECE bağımsız bir doğrulama kaynağıdır, ürün akışına
girmez.

## 10. Heartbeat kurulumu (dead man's switch)

`watchdog` servisi her döngüde son başarılı Hat A/Hat B zamanını kontrol
eder. **Şirket içinde, bu sistemden AYRI bir makinede** çalışan bir
izleyiciye (ör. kendi barındırılan Healthchecks.io/Uptime Kuma) ping
atması için `.env`'de `HEARTBEAT_URL` ayarlayın:
```
HEARTBEAT_URL=https://heartbeat.internal.example/ping/<token>
HEARTBEAT_STALE_THRESHOLD_SECONDS=1800
```
Ping içerik TAŞIMAZ (sadece "yaşıyorum" sinyali). Günlük özetin
GELMEMESİ de bir sinyaldir (madde 6 "Dead man's switch") — ayrıca izleyin.

## 11. V3-1 ayarları ve alarmlar

| Ayar (`deploy/.env`) | Varsayılan | Anlamı |
|---|---|---|
| `MIRROR_SYNC_INTERVAL_HOURS` | 24 | OSV/KEV/EPSS indirme sıklığı |
| `DAILY_JOBS_INTERVAL_HOURS` | 24 | Yalnız günlük özet bildirimi |
| `CANARY_INTERVAL_HOURS` | 24 | Uçtan uca canary |
| `EXTRA_REFS_BRANCH_PATTERNS` | boş (kapalı) | Ek branch kalıpları, örn. `release/*,production` |
| `EXTRA_REFS_LAST_TAGS` | 0 (kapalı) | Her repo için en yeni N tag |
| `EXTRA_REFS_MAX_PER_REPO` | 10 | Repo başına ek ref üst sınırı (süre/rate-limit koruması) |

**İlk açılışta ek ref'leri açmadan önce:** önce 2–3 repoyla dene, `ref_check` job süresini
(`/metrics` `job_duration_seconds`) ve GitHub kalan kotasını izle.

**Canary alarmı** (Dashboard'da kırmızı "CANARY BAŞARISIZ" + watchdog logunda `ERROR`):
1. `docker compose logs orchestrator | grep -i canary` → başarısız aşamayı oku (`worker`,
   `match`, `build`, `ingest`).
2. `worker`: worker konteyneri çalışıyor mu, `/staging` yazılabilir mi? `match`: osv-scanner
   sentetik advisory'yi görmedi (ikili/DB profili bozuk). `ingest`: DB/migrasyon sorunu.
3. Düzelince bir sonraki canary turunda alarm kendiliğinden kalkar (`canary_failed`
   heartbeat satırı silinir). Beklemek istemezseniz orchestrator'u yeniden başlatın.

**Watchdog "Döngü heartbeat BAYAT" (mirror_sync / hat_b / canary):** orchestrator canlı ama o
döngü sessizce durmuş demektir; yeni advisory/KEV işlenmiyor olabilir. Önce orchestrator
loglarında ilgili döngünün hata satırına bakın.
## 12. İmaj CVE taraması (V3-2 + A2)

**Varsayılan KAPALI.** Açmak için (`deploy/.env`):
```
IMAGE_SCAN_ENABLED=true
IMAGE_REGISTRY_ALLOWLIST=registry.sirket.local             # YALNIZ bağlanılacak registry'ler; boş = hiçbiri
IMAGE_REGISTRY_DOCKER_CONFIG_DIR=/run/secrets/registry     # kurum registry'si için (aşağıya bakın)
```
1. **Yedek al:** `docker compose run --rm backup` (migration 0011 ve 0014 yalnız tablo/sütun/fonksiyon ekler; geri alma `alembic downgrade 0013` denendi).
2. `docker compose up -d --build` (orchestrator ve worker imajları Trivy/crane içerir, SHA256 doğrulamalı).
3. **Registry kimliği (kurum registry'si):** `deploy/secrets/registry/config.json` — Docker `config.json` biçimi, **yalnız pull-only** robot hesabı:
   `{"auths": {"registry.sirket.local": {"auth": "<base64 kullanici:token>"}}}` (dosya modu 0400). Kimlik yalnız orchestrator'a mount edilir.
4. **Egress allowlist (ops):** Trivy DB için `mirror.gcr.io` (yedek `ghcr.io`, `pkg-containers.githubusercontent.com`), Docker Hub için
   `index.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com`, kurum registry'si için kendi alan adı (hepsi :443).
5. İlk döngü: Trivy DB inişi (~1.8 GB, birkaç dk) → mirror heartbeat'i `mirror_trivy` → imaj döngüsü (`image_scan`). Mevcut repoların referansları
   `image_ref_sync` işleriyle (push beklemeden) geri doldurulur.
6. **İzleme:** panel *Altyapı (İmajlar)* ve *Coverage → İmaj kapsamı*; watchdog `mirror_trivy`/`image_scan` bayatlarsa (2×periyot+1 sa) hata loglar.

**Lab'da kendi testin için:**
- Bir repoda `Dockerfile` içine `FROM debian:10-slim` koy, push et → `/infra/images`'da digest, `/infra/findings`'ta bulgular (EOL rozeti).
- `ARG BASE` (varsayılansız) + `FROM ${BASE}` → Coverage'da UNRESOLVED_REF.
- Allowlist'te olmayan bir registry'li `FROM` → NOT_ASSESSED (`registry_not_allowed`), ağ çağrısı yok.
- Dockerfile'daki `FROM`'u değiştir → eski digest'in bulguları `IMAGE_NOT_REFERENCED` ile RESOLVED olur (o digest hiçbir hostta çalışmıyorsa).
- Döngüyü hemen tetiklemek için heartbeat'i sil: `docker compose exec postgres psql -U scanner -c "DELETE FROM system_heartbeats WHERE component='image_scan'"` (orchestrator ≤10 dk içinde çalıştırır; yoksa 6 saat bekler).

**Sorun giderme**
| Belirti | Neden / çözüm |
|---|---|
| Hiç imaj yok | `IMAGE_SCAN_ENABLED`; `repo_image_refs` boş mu (Dockerfile adı `Dockerfile*`/`*.Dockerfile`/`Containerfile*`, compose `docker-compose*.yml`/`compose*.yml`); log: `Imaj taramasi` |
| NOT_ASSESSED `registry_not_allowed` | Registry'yi `IMAGE_REGISTRY_ALLOWLIST`'e ekle + egress allowlist |
| NOT_ASSESSED `unauthorized` | Pull-only kimlik yok/yanlış (`config.json` anahtarı registry alan adıyla birebir) |
| `too_large` / `too_many_layers` | `IMAGE_MAX_COMPRESSED_BYTES` / `IMAGE_MAX_LAYERS` bilinçli yükseltilir |
| Bulgular kapanmıyor | Trivy DB yayın yaşı > 72 sa (Overview "Tarama sağlığı") veya sanity gate (`images.last_error`: `trivy_db_stale`, `empty_results_for_nonempty_inventory`, `os_family_changed`) |
| `insufficient_disk` | `image_store`/`trivy_db` volume'larında yer aç (`IMAGE_MIN_FREE_BYTES`) |
| `rate_limited` | Registry 429 döndü: o turda çekim durur, deneme sayılmaz; sıklaşıyorsa `IMAGE_MAX_PULLS_PER_CYCLE` düşürün / pull-only kimlik tanımlayın |
| Trivy DB inmiyor | `advisory_mirror_syncs` (source=`trivy-db`) hata alanı; başarısızlıkta en az 1 saat ara ile yeniden denenir |

### 12.1 Sunucularda çalışan imajlar (A2)

Ön koşul: sunucu envanteri çalışıyor (§13) ve toplayıcı `--with-image-inventory` ile kurulu.
```
IMAGE_SCAN_ENABLED=true
HOST_IMAGE_SCAN_ENABLED=true
IMAGE_REGISTRY_ALLOWLIST=registry.sirket.local
```
- `HOST_DRY_INVENTORY=true` kalabilir: imaj taraması host paket taramasından bağımsızdır, hosta ek komut gitmez.
- İmaj hosttan değil registry'den, **platform manifest digest'i** ile çekilir; aynı imaj bir kez taranır ve onu
  çalıştıran tüm sunucu/container'lara ve referans veren repolara yansır.
- Kapasite: varsayılan 6 saatte bir döngü ve döngü başına 5 yeni imaj. İlk açılışta benzersiz imaj sayısına
  (`INVENTORY_REPORT.md`) göre `IMAGE_MAX_PULLS_PER_CYCLE` artırın.
- Kapanış: imaj hiçbir hostta çalışmıyor **ve** hiçbir repo referans vermiyorsa bulgular `IMAGE_NOT_RUNNING`.
  Toplama başarısız, envanter eksik/gate'li ya da yeni imajın kimliği belirsizken **kapanmaz**.
  Ulaşılamayan ya da devre dışı sunucunun son bilinen imajları açık kalır.
- Panelden sunucu silinirse yalnız o sunucuda kullanılan imajların bulguları `HOST_REMOVED` ile kapanır.
- Taranamayanlar: *Coverage → İmaj kapsamı → Değerlendirilemeyen çalışan container'lar* (neden koduyla).

### 12.2 Yerel build imajı: `docker save` yolu (isteğe bağlı, VARSAYILAN KAPALI)

Yalnız registry'de bulunmayan imaj için ve yazılı onayla. Hosta **ek** değişiklik gerekir (INSTALL.md 6-7);
arşivi üreten disk okuması runtime daemon'unda olur (`nice/ionice` onu yavaşlatmaz): bakım penceresinde çalıştırın.

1. Ayrı anahtar: `deploy/executor-secrets/ssh-keys/<ortam>-imagesave`; hostta
   `sh install.sh --from <...> --pubkey nonprod.pub --with-image-inventory --with-image-save --save-pubkey save.pub`.
2. `docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.image-save.yml up -d --build`.
3. İmaj ID'si: panelde sunucu sayfası (container satırı) ya da hostta `docker inspect --format '{{.Image}}' <ad>`.
4. Arşivi al (elle): `docker compose ... exec executor python -m executor.image_save --ip <ip> --environment <ortam>
   --credential-ref <ortam>-imagesave --host-key "<pinli anahtar>" --image-id sha256:<64 hex>`
5. Onay (admin): `docker compose ... exec orchestrator python -m tools.import_image_archive --host <ad>
   --image-id sha256:<...> --approved-by <admin kullanıcısı>`
6. Sonraki imaj döngüsünde arşiv doğrulanır, envantere çevrilir ve **silinir**. Her adım `audit_log`'da
   (`host_image_save_*`, `host_image_import*`).
7. Kapatma: overlay'siz `up -d`; hostta `install.sh`'ı `--with-image-save` olmadan yeniden çalıştırın.

## 13. Sunucu envanteri ve OS CVE taraması (V3-3 + A1)

**Varsayılan KAPALI.** Açmadan ÖNCE (zorunlu): (1) SOC/altyapı ekibine bildirim, (2) executor çıkış IP'sinin
hedeflerde fail2ban/EDR ve ağ allowlist'ine alınması, (3) YAZILI ONAY. Hedefte yapılan değişikliklerin tam
listesi ve geri alma: `deploy/host-collector/INSTALL.md`.

İlk açılış **kuru envanter** modundadır (`HOST_DRY_INVENTORY=true`): paket ve çalışan imaj listesi toplanır;
zafiyet eşleştirmesi, bulgu ve imaj çekimi yoktur.

### 13.1 Scanner tarafı

1. **Yedek:** `docker compose -f deploy/docker-compose.yml run --rm backup`.
2. **Anahtarlar ve executor DB parolası** (`deploy/executor-secrets/README.md`): prod ve nonprod AYRI anahtar,
   `db/password` (≥16 karakter), sahip 10002, mod 0400. Eski kurulumda `deploy/secrets/ssh-keys/` altındaki
   anahtarları taşıyın (o dizini `app`/`orchestrator` de görüyordu → **anahtarları yenileyin**).
3. **ssh-gate izin listesi:** git dışında bir dizine `targets.txt` (hedef IP/CIDR) ve `ports.txt` yazın,
   `.env`: `SSH_GATE_ALLOW_DIR=/etc/secscan/ssh-gate`. Boş liste her şeyi reddeder (`target_not_allowed`).
4. **Güvenlik duvarı (ikinci katman):** Docker host'tan dışarı yalnız hedef IP:SSH portlarına izin verin.
   `ssh-gate` ağı için örnek (alt ağı `docker network inspect <proje>_ssh-egress` ile alın):
   ```
   iptables -I DOCKER-USER -s <ssh-egress-altagi> -j DROP
   iptables -I DOCKER-USER -s <ssh-egress-altagi> -d <hedef-cidr> -p tcp --dport 22 -j RETURN
   ```
   Bu kurallar bu çalışmada **denenmedi**; uyguladıktan sonra 13.3'teki testi çalıştırın.
5. `.env`: `HOST_SCAN_ENABLED=true`; `docker compose -f deploy/docker-compose.yml up -d --build`.
   `migrate` logunda `secscan_executor rolu hazir (login)` görülmeli.
6. Panel → *Altyapı → Sunucular → + Sunucu ekle*: ad, IP, SSH portu, kullanıcı (`secscanner`), ortam, anahtar
   referansı, host anahtarı + beklenen parmak izi, isteğe bağlı bakım penceresi (UTC).
7. Toplama: orchestrator ≤2 dk içinde zamanlar (zamanlanmış işlerde 0–15 dk jitter; *Şimdi tara* jittersiz),
   executor toplar. Sunucu başına **24 saatte en fazla 1 toplama** (`HOST_MIN_COLLECT_INTERVAL_HOURS`).
8. **Rapor:** `docker compose -f deploy/docker-compose.yml run --rm orchestrator python tools/inventory_report.py > docs/INVENTORY_REPORT.md`
   (git'e eklenmez; paylaşım için `--anonymize`).
9. **Kill-switch:** *Sunucular* → "Tüm sunucu taramalarını durdur": yeni bağlantı kurulmaz, süren SSH oturumu
   birkaç saniye içinde kesilir. Hostta başlamış komut kendi zaman aşımına (≤60 sn) kadar sürebilir.

### 13.2 İlk gerçek sunucu (pilot, düşük riskli tek host)

Toplamadan önce, sırasında ve sonra hostta `uptime` ve `iostat -c 5 3` (varsa) çıktısını kaydedin; panelde
sunucu detayındaki süre ile birlikte `docs/IMPACT_REPORT.md`'ye yazılacak (A5). Sonra raporu gönderin: kota ve
kapsam kararı buna göre verilecek.

### 13.3 Doğrulama testleri

```
docker compose -f deploy/docker-compose.yml exec executor python -c "import socket; socket.create_connection(('example.com',443),5)"
```
Beklenen: **hata** (executor'ın internete rotası yok). İzinli listede olmayan bir IP ile sunucu ekleyin →
`target_not_allowed`. Yanlış host anahtarı → `host_key_mismatch`. Kill-switch açıkken *Şimdi tara* → SSH yok.

### 13.4 Tarama moduna geçiş

1. Yedek alın (migration 0015 sunucu bulgularını birleştirir; geri dönüş yedekten).
2. Disk: Trivy DB ~3.6 GB + Grype DB ~7 GB (ikişer sürüm). Egress listesine `grype.anchore.io` (§14).
3. `HOST_DRY_INVENTORY=false` → DB mirror'ları başlar (`mirror_trivy`, `mirror_grype`, OSV Go), saklanan
   envanterler SSH'siz eşleştirilir.
4. **RHEL:** prod sunucularda `RHEL_VALIDATED=false` (varsayılan) iken eşleştirme yapılmaz
   (`RHEL_NOT_VALIDATED`). Lab doğrulaması (13.6) onaylanmadan `true` yapmayın.

### 13.5 Sorun giderme

| Belirti | Neden / çözüm |
|---|---|
| Hiç toplama yok | `HOST_SCAN_ENABLED`; executor logu; `migrate` logunda rol `login` mi; kill-switch; bakım penceresi |
| `credential_missing` | `deploy/executor-secrets/ssh-keys/<credential_ref>` yok / okunamıyor (sahibi 10002, mod 0400) |
| `target_not_allowed` | IP/port `SSH_GATE_ALLOW_DIR` listesinde değil (değişiklikten sonra `restart ssh-gate`) |
| `auth_failed` | `authorized_keys` yok ya da `from=` executor çıkış IP'sini kapsamıyor; otomatik deneme günde 1 |
| `host_key_mismatch` | Host anahtarı değişti VEYA MITM: parmak izini sunucu konsolundan doğrula, sil + yeniden ekle |
| `connect_failed` / `timeout` | Güvenlik duvarı/port/yönlendirme; bağlanılamadıysa saatte 1 dener |
| `remote_command_failed` | Toplayıcı hata kodu döndü; hostta `secscanner` olarak elle çalıştırıp bakın |
| `package_query_failed:124` | Paket sorgusu zaman aşımı (kilit/yük); hiçbir bulgu kapanmaz, sonraki turda denenir |
| PARTIAL (`package_count_out_of_range`, `os_family_changed`) | Taban değişmedi. Beklenen değişiklikse sunucu sayfasında "Envanteri taban olarak kabul et" |
| İmaj envanteri `no_docker_access` | `--with-image-inventory` kurulmadı ya da sudo reddediyor |
| Container `registry_not_allowed` / `local_build` | `IMAGE_REGISTRY_ALLOWLIST`; yerel üretilen imaj registry'de doğrulanamaz |
| Kurum registry'si özel CA kullanıyor (`pending`) | Orchestrator'a sistem CA'larını da içeren paketi mount edip `SSL_CERT_FILE` verin |
| `os_unsupported` | Eşleştirme yalnız Debian/Ubuntu/RHEL; diğerlerinde yalnız envanter |
| PARTIAL `grype_db_missing` / `grype_db_stale` | `mirror_grype` heartbeat, orchestrator logu, egress `grype.anchore.io`, disk; hiçbir bulgu kapanmaz |
| PARTIAL `grype_failed` / `grype_distro_mismatch` | `scan_runs.details.grype_error`; worker logu |
| PARTIAL `osv_go_db_stale` / `runtime_match_failed` | OSV mirror (`mirror_sync`); yalnız üçüncü parti runtime paketi olan sunucuları etkiler |
| `RHEL_NOT_VALIDATED` | Beklenen (RHEL kapısı) |

Restore sonrası `docker compose -f deploy/docker-compose.yml run --rm migrate` çalıştırın (yedek GRANT taşımaz).

### 13.6 RHEL lab doğrulaması (kapıyı açmadan önce)

1. Abonelikli gerçek RHEL 8 ve 9 lab VM'lerini **non-prod** olarak ekleyin, tarama modunda tarayın.
2. Aynı VM'de `dnf updateinfo list --security` (salt-okunur) çıktısını alın ve panel bulgularıyla karşılaştırın:
   panelde olup `dnf`'de olmayan (fazla) ve `dnf`'de olup panelde olmayan (eksik) kayıtlar, motor bazında.
3. Raporu onaylayan kişi ve tarihle `docs/` altına ekleyin; onaylanırsa `RHEL_VALIDATED=true` ve
   `docker compose ... up -d`.

### 13.7 İkinci motor ve runtime paketleri

- `GRYPE_ENABLED=true` (varsayılan) imaj ve sunucu OS paketlerinde birleşim yapar. Kapatırsanız Grype'ın
  bildirdiği bulgular açık kalır.
- Üçüncü parti `docker-ce`, `containerd.io` vb. paketler "üst sürüm eşlemesi" etiketiyle raporlanır;
  "üst sınır yok: doğrulayın" etiketliler dağıtıcı notlarından elle doğrulanır.

## 14. Egress kısıtlaması (önerilen üretim kurulumu)

```
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.egress.yml up -d --build
```
- Orchestrator internetsiz ağda kalır; dışarı yalnız `egress-proxy` üzerinden, `deploy/proxy/egress-allow/domains.txt`
  (ya da `EGRESS_ALLOW_DIR`) listesine :443.
- Kurum registry'si / GHES / Teams webhook alan adlarını kendi listenize ekleyin (portu 443 olmayan registry için
  `egress.conf`'ta port satırı gerekir).
- **SMTP e-posta bu katmanda çalışmaz** (HTTP proxy SMTP taşımaz): e-posta kullanıyorsanız katmanı eklemeden
  önce Teams'e geçin ya da bu katmanı kullanmayın.
- Orchestrator 8080 portu host'a yayınlanmaz. `app` ve `watchdog` bu katmanın dışındadır.
- Engellenen istekler: `docker compose logs egress-proxy | grep TCP_DENIED`.

## 15. Altyapı bildirimleri, dışa aktarma, durum yönetimi (A4)

**Güncelleme:** yedek alın, `docker compose -f deploy/docker-compose.yml up -d --build` (migration 0016 yalnız
salt-okunur görünüm ekler). A2/A3 kurulduysa panel açılmıyordu; bu sürüm düzeltir.

- **Bildirim:** *Ayarlar*'da e-posta/Teams açık olmalı. Teams için "Kritik imaj/sunucu bulgusu" ve "host
  anahtarı uyuşmazlığı" kutularını ayrıca işaretleyin (varsayılan kapalı). E-posta bulgu ve sunucu adlarını
  taşır: yalnız kurum içi SMTP kullanın. Egress katmanı açıkken SMTP çalışmaz (§14).
- **Host anahtarı uyarısı geldiğinde:** parmak izini sunucu konsolundan doğrulayın; eşleşmiyorsa olay
  müdahalesi başlatın; yeniden kurulumsa kaydı silip yeni anahtarla ekleyin.
- **Dışa aktarma:** bulgu sayfalarındaki CSV/JSON düğmeleri; *Altyapı → Tüm bulgular* repo+imaj+sunucu. İndirilen
  tüm dosyaların adı `stackguard-` ile başlar (ör. `stackguard-findings.csv`, `stackguard-host_findings.json`).
- **API:** `GET /api/image-findings`, `/api/host-findings`, `/api/all-findings?source_type=repo|image|host&status=`
  (`Authorization: Bearer <token>`).
- **Durum:** bulgu detayında (yalnız admin). RESOLVED elle verilemez.
- **Yapay zeka giderme brifi:** `GET /remediation-brief.md?source=repo|image|host` (isteğe bağlı
  `&repo=<github_repo_id>`, `&host=<id>`, `&image=<digest>`, `&mask=1`). Panelde "Dışa aktar" menüsünde ve
  sunucu/imaj detayında. Yalnız açık bulgular; kullanıcının kapsamı uygulanır; her indirme
  `remediation_brief_exported` olarak denetim kaydına yazılır. Dosya dış bir yapay zeka aracına verilecekse
  kurum politikasına göre "Adları gizleyerek indir" seçeneğini önerin.

## 16. Pilot ve denetim (A5)

### 16.1 Kurulum öncesi: dış trafik denetimi

Her sürüm yükseltmesinden sonra, **üretim sırları olmayan** bir makinede (ya da boş `.env` ile):

```bash
bash deploy/egress-audit/run.sh ./egress-audit-raporu
```

Çıkış 0 ve raporda `GEÇTİ` beklenir. İnternet ve ~6 GB boş disk gerekir; üretim kurulumuna dokunmaz
(ayrı compose projesi, sonunda silinir). Bu overlay'i üretim yığınında **asla** açmayın.

### 16.2 Pilot sırası

1. Her dağıtım/sürümden bir **lab VM**: §13.1–13.2 kurulumu, envanter modu (`dry`), sonra tarama modu.
2. Her VM'de [IMPACT_REPORT.md](IMPACT_REPORT.md) ölçümü ve iz denetimi.
3. Panelde elle kontrol (VM başına en az 20 bulgu): paket gerçekten kurulu mu
   (`dpkg -l` / `rpm -q`), sürüm aynı mı, dağıtımın güvenlik sayfası ne diyor? Sonucu not edin.
4. Kabul sağlanırsa **tek** düşük riskli prod sunucu, bakım penceresinde; en az bir hafta izleyin.
5. Genişletmeden önce IMPACT_REPORT tablosunu doldurun.

Durdurma: panelde kill-switch; sunucuda `authorized_keys` satırını kaldırın (§13).

### 16.3 Durdurma ölçütleri

Aşağıdakilerden biri olursa kill-switch'i açın ve devam etmeyin: tarama kullanıcısına ait kalıcı süreç ya
da dosya; açıklanamayan Docker olayı; sunucu sahibinin belirlediği yük eşiğinin aşılması; kurulu olmayan
paket için bulgu.

Notlar: `pilot-check.sh` SSH üzerinden `sudo sh -s` ile çalışır; parolasız sudo yoksa betiği `/tmp`'ye
kopyalayıp `ssh -t` ile çalıştırın. `footprint` dosya taraması disk yükü yaratır: yük örneklemesi bittikten
sonra çalıştırın.

### 16.4 RHEL

RHEL ailesi pilotu §13.6 doğrulaması bitmeden prod'da çalıştırılmaz (`RHEL_VALIDATED=false`).

## 17. Kurum içi e-posta

Varsayılan kapalı. E-posta **varlık, paket ve CVE adı taşır**: yalnız kurum içi SMTP ve kurum adresleri.

### 17.1 BT ekibinden istenecekler

Sunucu adı ve port; güvenlik türü (STARTTLS, genelde 587 / 25; ya da baştan TLS, genelde 465); kimlik
doğrulama gerekiyor mu (kullanıcı + parola) yoksa scanner sunucusunun IP'sine relay izni mi; gönderen adresi;
sertifika kurum içi CA'dan ise CA dosyası (PEM). Yalnız parola ya da kimliksiz relay desteklenir (OAuth2 yok).

### 17.2 Ayar

**Panelden (önerilen):** Bildirimler > E-posta > Kanal ayarları > "E-posta sunucusu (SMTP)": sunucu, port, bağlantı
güvenliği, gönderen adresi, gerekiyorsa kullanıcı adı ve parola. Parola şifreli saklanır (Teams webhook ile aynı
anahtar: `TEAMS_ENCRYPTION_KEY_PATH`). Panelde girilen sunucu varsa `.env`'deki `SMTP_*` yerine o kullanılır; sunucu ve
gönderen adresi boş kaydedilirse panel ayarı silinir ve `.env` geçerli olur. İzinli alıcı alan adları
(`SMTP_ALLOWED_RECIPIENT_DOMAINS`) ve kurum içi CA (`SMTP_CA_FILE`) güvenlik gereği yalnız `.env`'dedir.
Gönderen adı "StackGuard" olarak kendiliğinden eklenir; `.env`'de `SMTP_FROM_ADDRESS="Başka Ad <adres>"` yazılırsa o ad kalır.

**`.env` ile:** `deploy/.env`:

```
SMTP_HOST=mail.sirket.com.tr
SMTP_PORT=587
SMTP_USE_TLS=true
SMTP_IMPLICIT_TLS=false
SMTP_FROM_ADDRESS=stackguard@sirket.com.tr
SMTP_ALLOWED_RECIPIENT_DOMAINS=sirket.com.tr
# kimlik dogrulama varsa:
SMTP_USERNAME=scanner
SMTP_PASSWORD_FILE=/run/secrets/smtp_password
# kurum ici CA varsa:
SMTP_CA_FILE=/run/secrets/smtp_ca.pem
PANEL_BASE_URL=https://panel.sirket.com.tr
```

Parolayı `deploy/secrets/smtp_password` dosyasına yazın (dosya izni 0400; `.env`'e ve sohbete yazmayın).

```bash
docker compose -f deploy/docker-compose.yml up -d app orchestrator
docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_test_email.py --to ad@sirket.com.tr
```

Sonra panelde *Ayarlar → İç e-posta bildirimleri*: etkinleştirin, alıcıları yazın.

| Hata | Anlamı |
|---|---|
| `SSLCertVerificationError` | CA tanınmıyor (`SMTP_CA_FILE`) ya da `SMTP_HOST` sertifikadaki adla aynı değil. Doğrulama kapatılamaz |
| `smtp_password_without_tls` | Parola şifresiz bağlantıda gönderilmez |
| `SMTPAuthenticationError` | Kullanıcı / parola yanlış ya da sunucu bu yöntemi kabul etmiyor |
| `TimeoutError` / `ConnectionRefusedError` | Ağ ya da port; güvenlik duvarı |
| "izinli alan adı" | `SMTP_ALLOWED_RECIPIENT_DOMAINS` (tam eşleşme; alt alan adları ayrıca yazılır) |

`docker-compose.egress.yml` katmanı açıkken SMTP çalışmaz (§14).

### Günlük özet (e-posta ve Teams)

Günde bir kez (`DAILY_JOBS_INTERVAL_HOURS`) tek, sade mesaj gider. İçeriği: yalnız **CVSS 7 ve üzeri**
açıklar; Repolar, Docker imajları ve Sunucular için ayrı ayrı "Kapanan" (son 24 saatte kapanan) ve
"Hâlâ açık". Repo / paket / CVE / sunucu adı yoktur. Bir kategori taranmıyorsa (imaj ve sunucu hattı
kapalı) satırı hiç yazılmaz; son pencerede taranamayan bir şey varsa tek bir "Taranamadı (temiz sayılmaz)"
satırı eklenir.

```bash
# bugünkü verilerle nasıl görüneceğini yazdırır (göndermez)
docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_daily_digest.py
# panelde açık olan kanallara (e-posta, Teams "Günlük özet" olayı) hemen gönderir, otomatik özetin yerine geçmez
docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_daily_digest.py --send
```

Aynı önizleme panelde *Ayarlar → Günlük özet önizlemesi* kartında görünür. Teams için *Ayarlar → Microsoft
Teams bildirimleri*: webhook'u kaydedin, "Günlük özet" olayını açın, "Test mesajı gönder" ile deneyin.

## 18. Panel sayfaları

| Sayfa | İçerik |
|---|---|
| `/` Özet | Repo, Docker imajı ve sunucu için ayrı özet; sağlık sorunu varsa uyarı |
| `/analytics/repos`, `/images`, `/servers` | Ayrıntılı analiz, 90 günlük eğilim, SLA, öncelikli bulgular |
| `/health` Sistem sağlığı | Servis / döngü durumu, veri tazeliği, iş kuyruğu, kill-switch, tanılama günlükleri, *Güncellemeleri denetle* |
| `/my-resources` Kaynaklarım | Sorumlu olunan repo / imaj / sunucu başına açık bulgu sayıları; satır = o kaynağın tüm bulguları |
| `/notifications` Bildirim ayarları | Olay × kanal seçimi, kapsam, CVSS eşikleri, kaynak sahipleri, günlük özet |
| `/coverage` | Taranamayanlar |
| `/blast-radius` | Zafiyet ya da paket: etkilenenler; paket adında kurulu envanter |

Bulgu listeleri ortak parametreleri kabul eder: `repo` / `image` / `host` (kaynak), `q`, `sev`, `cvss` (alt sınır, ör.
`7.5`), `fix` (`PATCHED`, `UNPATCHED` ya da ayrıntılı durum), `kev` (`1` / `0`), `sort` (`severity:desc`,
`severity:asc`, `first_seen:desc` ...). Örnek: `/findings?repo=123&cvss=8&kev=1&sort=severity:desc`.

Statik dosyalar (CSS/JS) içerik özetli adresle (`?v=...`) verilir; sürüm güncellemesinden sonra tarayıcı eski dosyayı
kullanamaz (yine de sorun görülürse Ctrl+F5). Arka plan işi sürerken (tarama sırada, bağlantı doğrulanıyor, veritabanı
denetimi) sayfa yeniden YÜKLENMEZ; yalnız değişen hücreler yerinde güncellenir. İşlem sonuçları sağ üst köşede birkaç
saniye görünen bildirimle gösterilir.

Sağlık sayfasının gecikme eşikleri watchdog ile aynıdır (`core/health.py`: 2 × periyot + 1 saat). `app` ve
`orchestrator` aynı periyot ayarlarını almalıdır (compose bunu yapar).

Sunucu kaydı *Sunucu → Düzenle* ile değiştirilir; host anahtarı değişiyorsa beklenen parmak izi zorunludur.
