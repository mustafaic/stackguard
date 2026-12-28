# LIMITATIONS.md

Bilinen kör noktalar ve ölçülmemiş/yapılmamış doğrulamalar (master_prompt.md
7 — Aşama 5 deliverable). Buradaki hiçbir madde "bir gün düzeltilecek bug"
değil — kasıtlı kapsam sınırları veya henüz ampirik olarak doğrulanmamış
noktalardır. Her madde, ilgili kod/karar kaydına referans verir.

## Kapsam dışı bırakılan özellikler (kullanıcı/tasarım kararı)

1. **Webhook alıcısı (Aşama 2b) hiç açılmadı.** Sistem SADECE hızlı yoklama
   (60 sn varsayılan) + elle tetikleme + günlük uzlaştırma ile çalışır.
   Commit→bulgu gecikmesi yoklama aralığına bağlıdır (ölçüm:
   tipik 30-90 sn, en kötü durum ~150 sn). Kullanıcı kararı: VERIFIED_FACTS.md
   sonundaki "KULLANICI KARARLARI" notu.
2. **TOTP (2FA) tamamen kaldırıldı** (2026-11-09, ASSUMPTIONS.md #14).
   Kimlik doğrulama tek faktörlüdür (kullanıcı adı + parola). Argon2id
   hash'leme, giriş rate-limit + geçici kilitleme ve oturum güvenliği
   (HttpOnly+SameSite, boşta zaman aşımı) değişmedi.
3. **Teams webhook entegrasyonu** (`app/routes_notifications.py` `/settings/teams`,
   `core/notifications.py`) eklendi (2026-11-09, kullanıcı kararı). Webhook
   URL'si admin panelden girilir, Fernet ile şifrelenip DB'de saklanır
   (`TEAMS_ENCRYPTION_KEY_PATH`, bkz. `deploy/secrets/README.md`), sadece
   resmi `*.webhook.office.com`/`*.logic.azure.com` adreslerine izin
   verilir. İçerik her zaman minimaldir (sayılar + panel linki) — bkz.
   `docs/THREAT_MODEL.md` madde 9. Bilinen sınırlama: olay bazlı
   (kritik SCA / yeni secret / günlük özet) açık-kapalı anahtarları var
   ama SMTP'deki gibi alıcı/kanal başına ayrı hız sınırlama yok.
4. **Repo sahip eşlemesi yok.** "Sahipler" özelliği (CSV ile repo → ekip
   eşlemesi) 2026-12-06'da kullanıcı kararıyla kaldırıldı (ASSUMPTIONS.md #13);
   bildirimler ve listeler repo sahibine göre yönlendirilmez/filtrelenmez.
5. **Repo bazlı tarama dahil/hariç politikası var ama arşiv/fork için
   otomatik varsayılan YOK.** Admin her repoyu tek tek hariç tutmalı
   (`app/routes_repos.py`); "arşiv/fork'lar varsayılan olarak hariç" kuralı
   master_prompt.md 6 A3'te istenmişti ama uygulanmadı.
6. **Kaynak sahipliği (2026-12-10) yalnız kullanıcı bazlı; ekip/grup yok.**
   Görüntüleyici yalnız kendisine atanan repo, sunucu ve imaj adlarını görür
   (`core/access.py`); aynı kaynağı birden çok kişiye atamak mümkün ama
   "ekip" tanımı ve CODEOWNERS/NetBox'tan otomatik atama yok. İmaj sahipliği
   ada bağlıdır: adı bilinmeyen (hiçbir repoda referansı olmayan, hiçbir
   sunucuda çalışmayan) imaj yalnız yöneticide görünür. Teams kanalı ekip
   geneline gider, kişiye göre ayrılmaz.
7. **GitHub yazma izni (PR yorumu, check/status) yok.** App SADECE okuma
   izinleriyle kuruldu; commit anında GitHub'a geri bildirim madde 6
   İletişim modeli'nde açıkça "MVP'de yok, v1.1" olarak işaretlenmişti.

## Ölçülmemiş / doğrulanamayan noktalar

8. **Precision/recall raporu henüz üretilmedi (2026-11-09 güncelleme: araç
   artık var).** `tools/dependabot_compare.py` yazıldı ve karşılaştırma
   mantığı (`core/dependabot_compare.py`) 10 unit testle doğrulandı —
   ama HENÜZ gerçek bir GitHub org'una karşı ÇALIŞTIRILMADI (kendi read-only
   PAT'ınızla, `security_events` kapsamıyla; master_prompt.md 8'in kendi
   tanımı: "İnsan tarafından çalıştırılır"). Gerçek bir recall sayısı
   üretmek için Dependabot alert'leri açık, bizim de taradığımız repolar
   gerekir.
9. **24 saatlik kesintisiz çalışma denemesi yapılmadı.** Servisler bu
   oturum boyunca (birkaç saat) kesintisiz ayakta kaldı (restart olmadan),
   ama resmi bir 24 saatlik soak test bu depoda çalıştırılmadı/kayıt altına
   alınmadı.
10. **GraphQL batch sorgusunun gerçek point maliyeti** sadece küçük bir org
    (23 repo) ile gözlendi, büyük ölçekte (yüzlerce/binlerce repo)
    ölçülmedi (ASSUMPTIONS.md #4).
11. **GHES (GitHub Enterprise Server) hiç test edilmedi.** Kod GHES API
    taban yollarını destekleyecek şekilde yazıldı (`GITHUB_API_BASE_URL`
    konfigüre edilebilir) ama gerçek bir GHES örneğine karşı hiç
    çalıştırılmadı (ASSUMPTIONS.md #7).
12. **pom.xml (Maven) `manifest_only` sayılıyor, Verified asla olamaz**
    (ASSUMPTIONS.md #5) — gerçek bir Maven projesiyle offline modda
    doğrulanmadı.
13. **Cargo (Rust) için `SemverVersion` fallback kullanılıyor**, Cargo'ya
    özel bir sürüm sınıfı yok (ASSUMPTIONS.md #10) — gerçek bir zafiyetli
    Rust crate fixture'ıyla doğrulanmadı.

## Bilinen tasarım sınırlamaları (davranış, bug değil)

14. **Varsayılan olarak yalnızca default branch taranır** (V3-1 R2 ile
    güncellendi). `EXTRA_REFS_BRANCH_PATTERNS` / `EXTRA_REFS_LAST_TAGS`
    ile ek branch/tag taranabilir; yapılandırılmazsa diğer dallardaki
    zafiyetler görünmez (Coverage "Bilinen kör noktalar"da gösterilir).
    Secret taraması ek ref'ler için YOK (zaten tüm geçmişi tarar).
15. **"Lockfile'sız repo" sinyali gürültülü.** `orchestrator/extraction.py`
    bir repoda hiç lockfile bulamadığında `details.files=[]` yazar; bu,
    "repo'da lockfile eksik" ile "repo'nun hiç bağımlılığı yok" durumlarını
    AYIRT ETMEZ (`app/routes_coverage.py` docstring'inde not edilmiştir).
16. **SCA bulgularında satır numarası yok** (A4 kanıt paneli kısmi):
    `Finding` modeli lockfile yolu/sürüm/PURL tutar ama dosya içindeki satır
    numarasını TUTMAZ (lockfile formatları genelde anlamlı bir "satır"
    kavramına sahip değil). Secret bulgularında satır numarası VAR
    (`SecretFinding.line_number`, gitleaks'ten gelir).
17. **Günlük özet sahip/ekip bazlı AYRIŞTIRILMIYOR.** A6 bildirim motoru
    (`core/notifications.py`) tek bir konsolide özeti TÜM aktif alıcılara
    gönderir; master_prompt.md 6 A6'nın istediği "repo→sahip→alıcı eşlemesi
    varsa sahip bazlı ayrı özet" henüz uygulanmadı (A5 CSV sahip eşlemesi
    var ama bildirim motoruna henüz bağlanmadı).
18. **Tek orchestrator instance'ı varsayılır** — iş kuyruğu (`SELECT ... FOR
    UPDATE SKIP LOCKED`) çoklu instance'ı DB seviyesinde destekler ama
    poll/daily-jobs loop'ları (tetikleyici üretme, mirror sync) birden
    fazla instance'da ÇİFTE ÇALIŞIR hale gelir — şu an tekilleştirme/lider
    seçimi yok.
19. **Şifreli yedek Fernet ile TEK parça halinde şifrelenir** (chunked/
    streaming değil) — bkz. `core/backup_crypto.py` docstring'i. Bu
    projenin ölçeğinde sorun değil; çok büyük bir
    veritabanında bellek kullanımı artar.
20. **Yedekleme otomatik zamanlanmış değil** — `tools/backup.py` host
    cron/Task Scheduler ile manuel tetiklenmesi gerekir (bkz. RUNBOOK.md);
    compose içinde kendi kendini tekrarlayan bir backup loop'u YOK (kural
    11: basit başlanır).
21. **Egress doğrulama raporu** — bkz. `docs/EGRESS_REPORT.md` (ayrı
    belge, bu oturumda ayrıca üretildi/üretilecek).
22. **Token süresi yalnız GitHub bağlantılarında izlenir (2026-12-11).** Bağlantı token'ının bitiş tarihi
    GitHub'ın `github-authentication-token-expiration` başlığından okunur; dolmadan 14 gün önce panelde (Repolar ve
    bağlantı sayfası) uyarı görünür. E-posta/Teams ile ayrı bir uyarı GÖNDERİLMEZ. Eski yöntemle (tek repo + token)
    eklenmiş repolarda proaktif uyarı yoktur: süre dolunca repo satırında "Son tarama denemesi başarısız oldu"
    görünür. Bitiş tarihi bildirmeyen (süresiz classic) token'da uyarı çıkmaz.
23. **Panelden girilen token'ların (bağlantı ya da tekil) izin kapsamı sunucu tarafında doğrulanmaz** (bkz.
    `docs/THREAT_MODEL.md` madde 11) — panel sadece token'ın repoya erişip
    erişemediğini (`GET /repos/{owner}/{repo}` başarılı mı) kontrol eder,
    gerçek izin setinin (Contents/Metadata Read-only ile sınırlı mı, yoksa
    daha geniş mi) kendisini sorgulamaz; bu admin'in GitHub'da token
    oluştururken dikkat etmesi gereken bir adımdır, panel bunu zorlayamaz.
24. **Eski tekil token'la (PAT) eklenen bir repo, App de aynı repoyu görmeye başlasa bile
    `discovered_via='manual_pat'` olarak kalır** (GitHub bağlantısıyla eklenen repo ise App'e geçer, 2026-12-11).
    Aynı token'la bir GitHub bağlantısı kurulup repo seçilirse bağlantıya taşınır. App'in toplu keşfi
    (`orchestrator/discovery.py::upsert_repositories`) mevcut bir satırın
    `discovered_via` alanını hiç YAZMAZ (bilerek — sadece kendi keşfettiği
    repo bilgilerini günceller). Pratikte zararsız (repo PAT ile taranmaya
    devam eder) ama admin PAT'i kaldırırsa (`remove-credential`) repo
    `discovered_via='manual_pat'` olarak kalıp otomatik hariç tutulur —
    App'in artık görebildiği bu repoyu tekrar aktif etmek için panelden
    "App'e geçir" gibi bir buton YOK; admin'in token'ı yeniden eklemesi
    (aynı "+ Proje Ekle" formuyla) veya doğrudan veritabanında
    `discovered_via='github_app'` yapması gerekir.

25. **GitHub bağlantısı sınırları (2026-12-11):** keşif modunda token'ın gördüğü en fazla 5.000 repo listelenir
    (100'lük 50 sayfa); liste modunda bir bağlantıda en fazla 500 repo. Liste 6 saatte bir (ya da "Şimdi senkronize
    et" ile) yenilenir; arada açılan repo bir sonraki senkronda görünür. Token'ın görmeyi bıraktığı repo pasife alınır
    (bulguları silinmez).
26. **Secret taraması her repo taramasının ardından ayrı bir iş olarak çalışır (2026-12-11).** İlk secret taraması
    reponun tüm git geçmişini klonlar (kalıcı bare mirror, `/mirrors`); büyük repolarda dakikalar sürebilir. Başarısız
    secret taraması tarama geçmişine "başarısız" yazılır ve yeniden denenmez; bir sonraki yeni commit'te ya da
    "Şimdi tara" ile yeniden çalışır.

## V3-1 ile gelen sınırlar (2026-11-24)

25. **Ek ref taraması saatlik REST yoklamasıdır** (varsayılan dal gibi GraphQL toplu
    yoklama değil): ek ref'teki commit en geç `EXTRA_REFS_CHECK_INTERVAL_MINUTES` (60 dk)
    sonra görülür. Repo başına üst sınır 10 ref. "Son N tag" sıralaması GitHub'ın
    belgelenmemiş `/tags` sırasına değil, sayısal sürüm anahtarına dayanır
    (ASSUMPTIONS #20). Bir ref'in ilk taraması baseline'dır (bildirim yok). Ek ref
    bulguları `findings.ref` ile ayrıdır; aynı CVE iki ref'te iki ayrı bulgudur. Ek
    ref'ler için per-repo yapılandırma arayüzü YOK (yalnızca global env; `repo_refs`
    tablosu yalnız izleme durumu tutar).
26. **Hibrit Hat A: pnpm'de yalnızca-dev bağımlılıklar envantere girmez** (Trivy
    `--include-dev-deps` pnpm'i desteklemiyor, V3-1'de doğrulandı). `requirements.txt`'te
    yalnız `==` ile sabitlenmiş satırlar envantere girer; sabitlenmemişler R4'e/Coverage'a gider.
    Yalnızca pnpm-lock.yaml, requirements.txt, uv.lock eklendi; pdm.lock, bun.lock,
    packages.config, pom.xml vb. doğrulanmadığı için Coverage "tanınmayan manifest"te kalır.
27. **R4 manifest eşleşmesi dardır:** yalnız `package.json` (lockfile'sız) ve
    `requirements.txt` (sabitlenmemiş satırlar); pyproject.toml/Cargo.toml/composer.json/
    Gemfile için kısıt çıkarılmaz (Coverage'da "lockfile'sız manifest" olarak görünür). Sonuç
    asla VERIFIED değildir. Kısıt/advisory ayrıştırılamazsa **Needs Review** üretilir
    (onaylı politika) → belirsiz kısıtların çok olduğu repolarda gürültü beklenir. `!=`
    dışlamaları yok sayılır (muhafazakâr: fazladan Needs Review olabilir, kaçırma olmaz).
    Hat B döngüsünde çalışır; manifest bulgularının KEV/EPSS zenginleştirmesi mirror
    döngüsünde (≤ mirror aralığı) uygulanır ve bildirim üretmez.
28. **R6 varsayılan görünüm davranış değişikliğidir:** v2'de `/findings` tüm açık
    bulguları gösteriyordu; artık CVSS ≥ 7, KEV veya skorsuz olanlar gösterilir, gizlenen
    sayı ekranda yazılır ve `?show=all` ile açılır. Dışa aktarımlar (CSV/JSON/API) etkilenmez;
    Dashboard sayaçları/Analitik hâlâ tüm açık bulguları sayar.
29. **Canary yalnızca OSV-Scanner yolunu (npm sentetik paketi) + DB ingest'i doğrular:**
    Trivy envanter yolunu, manifest eşleşmesini ve ek ref yolunu doğrulamaz; ayrıca
    mirror'daki GERÇEK DB'nin bozuk olduğunu yakalamaz (izole DB kullanır; onu B3 kapısı
    ve Coverage tazelik tablosu izler).
30. **KEV'e sonradan girme bildirim üretmez:** `KEV_ADDED` olayı kaydedilir ve bulgunun
    önceliği güncellenir, ama "kritik anlık bildirim" yalnız YENİ oluşan bulgu için
    tetiklenir (v2 davranışı korundu).
31. **R1 ikinci eşleştirme motoru (Trivy) etkin DEĞİL.** Trivy yalnız envanter için
    kullanılıyor; iki motorun birleştirilmesi (`scan_sources.engine`, confidence,
    çelişki gösterimi) gerçek repo ölçümü ve onay beklediği için yazılmadı.
32. **NuGet/Packagist ad normalizasyonu (küçük harf) gerçek OSV çıktısıyla DOĞRULANMADI**
    (yalnız PyPI için B2 deneyle yeniden üretildi); `unmatched_vulnerable_packages` güvenlik
    ağı herhangi bir uyuşmazlığı Coverage'da gösterir.
## V3-2 ile gelen sınırlar (2026-11-24)

33. **İmaj taraması varsayılan KAPALI** (`IMAGE_SCAN_ENABLED=false`). Açılana kadar Dockerfile/compose
    referansı toplanmaz, registry'ye ve Trivy DB mirror'ına bağlanılmaz.
34. **Yalnız varsayılan dal.** Ek ref'lerde (R2) imaj referansı toplanmaz. `COPY --from=<imaj>` /
    `RUN --mount=from=<imaj>` ile kullanılan harici imajlar toplanmaz (ASSUMPTIONS #26).
35. **Build-arg/`.env` görünmez:** varsayılan ARG ile çözülen referanslar dağıtılan imajdan farklı
    olabilir (`via_default_arg` rozeti). Çözülemeyenler Coverage'da UNRESOLVED_REF.
36. **Repo referansları tek platform** (`IMAGE_PLATFORM`, varsayılan linux/amd64, ASSUMPTIONS #24); çalışan
    imajlar container'ın kendi OS/mimarisiyle çekilir (A2).
37. **Registry allowlist:** listede olmayan registry'ye HİÇ bağlanılmaz → o imajlar NOT_ASSESSED
    (`registry_not_allowed`). Bu bir SSRF savunmasıdır; kurumsal registry'yi ops ekler.
    **Gizlilik notu:** çözülen imajın adı (`acme/app:1.2`) o registry'ye gider — Docker Hub izinli ise
    Docker Hub'a özel namespace adları da gider. Özel imajlar için yalnız kurum içi registry'yi listeleyin.
38. **Bildirim ve dışa aktarma** imaj bulguları için A4'te eklendi (sınırları #79–84).
39. **A1 "aksiyon grupları" sayfası 2026-11-11'de kullanıcı kararıyla kaldırılmıştı** (THREAT_MODEL madde 1:
    komut ipucu üretimi yok). V3 brief'indeki "base imaj X→Y N bulguyu kapatır" bu yüzden YAPILMADI;
    onun yerine imaj başına "yeniden build ile kapanabilir (yama mevcut)" ve "düzeltme yok" sayıları
    gösterilir. Hedef tag (Y) önerilmez: tag sıralaması için güvenilir bir kaynak yok.
40. **Disk:** `image_store` için sert kota yok; savunma = çekim öncesi manifest boyut/katman limiti,
    `IMAGE_MIN_FREE_BYTES` boş yer koşulu, çekim sonrası dizin boyutu kontrolü, worker `/tmp` 2 GB,
    iş zaman aşımı. Sıkıştırılmamış katman bombası ancak zaman aşımı/tmpfs ile sınırlanır
    (`trivy --max-image-size` deneysel olduğu için kullanılmadı). Trivy DB (1.8 GB) iki sürümle ≈ 3.6 GB.
41. **Ubuntu ESM / vendor-ESM:** imajlarda da ESM'ye bağlı düzeltmeler görünmez (ASSUMPTIONS #18);
    EOL tabanlı imajlar Coverage'da işaretlenir ("sonuçlar eksik olabilir").
42. **Orchestrator tek süreç varsayımı** (staging kilidi, ASSUMPTIONS #27).
43. **İmaj envanteri DB'de** (gzip CycloneDX, temizlenmiş; imaj başına ~5-250 KB). Kullanılmayan imajların
    envanteri 14 gün sonra silinir; yeniden kullanılırsa yeniden çekilir.
## V3-3 ile gelen sınırlar (2026-11-24)

44. **Sunucu taraması varsayılan KAPALI** (`HOST_SCAN_ENABLED=false`); açılmadan önce SOC bildirimi, scanner IP allowlist'i ve yazılı onay (RUNBOOK §13).
45. **Desteklenen OS:** yalnız Debian, Ubuntu, RHEL (spike ile doğrulananlar). CentOS/Rocky/Alma/Oracle/SUSE/Alpine host'lar NOT_ASSESSED (`os_unsupported`).
    **RHEL doğruluğu gerçek RHEL'de ölçülmedi** (ASSUMPTIONS #30); Vuls/OpenSCAP çapraz kontrolü YAPILMADI (lab VM gerekir).
46. **3. parti paket tespiti sezgiseldir:** ad listesi (docker-ce, containerd.io, mongodb-org*…) + sürüm eki (pgdg, nodesource, ~codename) + RPM vendor.
    Rastgele PPA/özel depo paketi dpkg'de TESPİT EDİLEMEZ ve distro advisory'siyle (yanlış) eşleşebilir (apt origin verisi toplanmıyor).
    Maintainer-alan adı yöntemi %12 yanlış pozitif verdiği için REDDEDİLDİ.
47. **Docker engine/containerd/runc (S5):** A3'te uygulandı (onaylı); sınırları #71–73.
48. **Kernel:** yalnız çalışan kernel'in paketleri taranır; eski kernel paketleri gürültü olmasın diye atlanır (sayısı taramada gösterilir).
    Canlı yama (livepatch/kpatch) durumu BİLİNMEZ → livepatch'li host'ta kernel bulgusu fazla raporlanabilir.
49. **Ubuntu ESM kuralı sentetik testli** (VERIFIED_FACTS #27); ESM'ye bağlı düzeltmeler çoğunlukla zaten DB'de görünmez (EOL rozeti şart).
50. **Sanity gate muhafazakârdır (A1):** paket sayısı eşik dışı veya OS ailesi değişimi PARTIAL olur ve taban
    değişmez; meşru büyük değişimde admin "Envanteri taban olarak kabul et" demedikçe o sunucuda bulgu kapanmaz.
    Eşik içinde kademeli küçülme (her turda <%50) kapıya takılmaz.
51. **Executor tek makine, tek süreç.** Ağ kısıtı compose'ta `ssh-gate` ile uygulanır (izinli IP/port); Docker host
    ele geçirilirse geçerli değildir → kurum güvenlik duvarında ikinci kısıt gerekir. Executor ayrı, kısıtlı DB
    rolü kullanır; `app`, `orchestrator`, `watchdog` hâlâ ana DB kullanıcısıyla bağlanır.
52. **Bildirim, dışa aktarma, elle durum** sunucu bulguları için A4'te eklendi (sınırları #79–84).

## A1 ile gelen sınırlar (2026-12-01)

53. **Gerçek sunucuda denenmedi.** SSH, wrapper, sudo, ssh-gate ve kurulum betiği konteyner hedeflerde sınandı.
54. **Toplayıcı bütünlük aracı değildir:** ele geçirilmiş host temiz envanter döndürebilir. Güncellenmiş ama
    yeniden başlatılmamış servisin bellekteki eski kütüphanesi görülmez.
55. **Rootless Podman** container'ları görünmez (wrapper root'un runtime'ını okur) ve ayrıca işaretlenmez.
    Podman'da rootful desteklenir (konteynerde sınandı).
56. **Kill-switch** süren SSH oturumunu keser; hostta başlamış paket sorgusu kendi zaman aşımına (≤60 sn),
    wrapper ≤40 sn'ye kadar sürebilir. Wrapper çıktısı 40 sn / 500 container sınırında `partial` olur.
57. **EOL tablosu** statiktir (`core/data/eol.json`, as-of 2026-12-01); yenilemek elle (`tools/generate_eol_table.py`).
    RHEL 6/7 tarihleri resmi emeklilik duyurusundan elle eklenir (lifecycle API'si döndürmüyor).
58. **EL6** denenemedi (konteyner imajı bu çekirdekte çalışmadı); `/etc/os-release` olmadığı için büyük olasılıkla
    `os_not_detected` olur.
59. **Egress katmanı** isteğe bağlıdır; SMTP'yi taşımaz, `app`/`watchdog`'u kapsamaz (RUNBOOK §14).
60. **RHEL kapısı** A3'te eklendi (#74).

## A2 ile gelen sınırlar (2026-12-01)

61. **Kapanış gecikmesi:** `IMAGE_NOT_RUNNING` günlük toplama + 6 saatlik imaj döngüsünden sonra görünür.
62. **Muhafazakâr açık kalma:** ulaşılamayan, devre dışı ya da envanteri sürekli `partial` olan sunucunun son
    bilinen imajları "çalışıyor" sayılır (Coverage'da sunucu bayat görünür).
63. Container adı **ve** runtime depolama biçimi aynı anda değişirse bir kapanış + yeniden açılış olabilir.
64. Yalnız registry'de doğrulanan imaj taranır; yerel build, izinsiz registry, doğrulanamayan → NOT_ASSESSED.
65. **Geri çekilen (withdrawn) advisory** ayrı gerekçeyle değil `not_present_in_latest_successful_scan` ile
    kapanır (Trivy çıktısı ayırt etmiyor).
66. **LRU yok:** imaj içeriği/arşivi taramadan hemen sonra silinir; envanter yaşa göre temizlenir.
67. **Çekim kuyruğu:** döngü başına `IMAGE_MAX_PULLS_PER_CYCLE` (5); çok imajlı ilk açılış günler sürebilir.
68. **`docker save` yolu:** elle çalışır, panelde yok; içe aktarma sonraki imaj döngüsünü bekler; katman içerikleri
    imaj ID'sine karşı hash'lenmez (yalnız config/manifest zinciri) — ele geçirilmiş host yanlış içerik
    gönderebilir; executor sunucu bazında onayı denetlemez (kapı: hosta ayrı kurulum + ayrı anahtar + global
    bayrak; onay içe aktarmada). Aynı imaj ID'si başka sunucuda çalışıyorsa envanter ona da uygulanır.
69. "Taban imaj X→Y" önerisi yok (K2 onaysız).

## A3 ile gelen sınırlar (2026-12-01)

70. **Birleşimin doğruluğu (precision) ölçülmedi.** Tek motorun bulduğu kayıtlar vendor tracker'ıyla
    doğrulanmadı; panelde "yalnız Grype / yalnız Trivy" olarak ayrılır. EOL Ubuntu'da bulguların neredeyse
    tamamı yalnız Grype'tandır (çoğu `WONT_FIX`).
71. **Runtime paketleri yaklaşık eşleştirilir** (üst sürüm ↔ Go modülü): dağıtım dışı paketin geri taşınan
    yaması sürüm numarasına yansımazsa fazla, modül adı değişirse eksik bulgu olabilir. Kesinlik ölçülmedi.
72. **Docker Engine ≥ 29:** bazı OSV Go kayıtlarında üst sınır yok; düzeltilmiş sürümde de eşleşir
    (ölçüm: 29.10.1 için 5 bulgu, 29.3.1'de düzeltilen CVE-2026-34040 dahil). "Üst sınır yok: doğrulayın"
    etiketlenir; büyük olasılıkla yanlış alarmdır.
73. **containerd.io içindeki runc** sürümü paket meta verisinden bilinemez → NOT_ASSESSED. Eşlenmeyen
    paketler: `docker-ce-rootless-extras`, `docker-scan-plugin`, semver'e çevrilemeyen sürümler.
74. **RHEL:** gerçek RHEL'de doğrulanmadı. Prod'da kapalı (`RHEL_VALIDATED=false`); non-prod'da çalışır ve
    "doğrulanmadı" etiketlenir. Abonelik/EUS/content-set ayrımı yok; EUS düzeltme kanalı kapalıdır.
75. **Grype NVD (CPE) eşleşmeleri alınmaz** (backport'u yok sayar). Alpine'da bu yüzden Grype yalnız Alpine
    güvenlik verisindeki kayıtları ekler; CPE ile bulunacak düzeltilmemiş kayıtlar görünmez.
76. **Motor kapatılırsa** (`GRYPE_ENABLED=false`) ya da kalıcı bozulursa, onun bildirdiği bulgular açık kalır
    ve taramalar `partial` olur; elle kapatma yok.
77. **Disk/egress:** Grype DB ~3.5 GB × 2 sürüm; yeni dış alan adı `grype.anchore.io`.
78. Eski ikili-paket bazlı sunucu bulguları migration 0015 ile birleştirilir; geri alınamaz (yedek).

## A4 ile gelen sınırlar (2026-12-01)

79. **Anlık bildirim yalnız** baseline olmayan, CVSS ≥ 9 ya da KEV imaj/sunucu bulguları ve host anahtarı
    uyuşmazlığı içindir; diğerleri günlük özette sayı olarak yer alır. Pencere 48 saattir: kanal daha geç
    açılırsa eski bulgular bildirilmez.
80. **Baseline:** sunucunun ve imajın ilk eklenişi sessizdir. Daha önce envanteri alınmış bir sunucuya
    kurulan yeni imaj bildirilir. Repo referansından gelen yeni digest (etiket değişimi) bildirilmez.
81. Bir mesajda en çok 50 satır listelenir; kalanı "panelde" olarak sayılır ve tekrar gönderilmez.
82. **Elle durum** tek tek bulgu içindir (toplu işlem yok); `ACCEPTED_RISK` süresizdir. İmaj bulgusunda durum
    digest'e bağlıdır: yeni imaj aynı zafiyeti taşıyorsa yeni, açık bulgu oluşur.
83. Günlük özetin Excel ekinde CVSS ve yama filtreleri uygulanmaz. Alıcı yalnızca yetkili olduğu kaynakları görür.
84. Dışa aktarma 20 000, API 1 000 satırla sınırlıdır (sayfalama yok).
85. Aksiyon grupları ("X→Y N bulguyu kapatır") eklenmedi. **Karar (2026-12-01):** K2 eklenmeyecek (özellik
    2026-11-11'de kullanıcı isteğiyle kaldırılmıştı; istenirse ayrıca ele alınır).

## A5 ile gelen sınırlar (2026-12-01)

86. **Pilot yapılmadı:** gerçek sunucuda etki, iz ve doğruluk ölçülmedi ([IMPACT_REPORT.md](IMPACT_REPORT.md)).
87. **Doğruluk ölçümü** açık Debian/Ubuntu konteyner imajları ve dağıtım verisiyle sınırlıdır: çekirdek,
    RHEL ailesi, Alpine, dil paketleri, 3. parti depolar ölçülmedi.
88. **Ubuntu 20.04:** yalnız genişletilmiş destekte (ESM) düzeltilen kayıtlar panelde "düzeltilmeyecek" ya da
    yamasız görünür; düzeltme Ubuntu Pro ile alınabilir. Bu kayıtları yalnız ikinci motor (Grype) bulur
    (ölçümde 83'ün 56'sı).
89. **`linux-libc-dev`** için ölçümde Grype bulgu üretmedi; bu paketin bulguları yalnız Trivy'dendir ve
    sayıca baskındır (bir Python imajında 10 000'den fazla).
90. **Dış trafik denetimi** orchestrator'ın HTTP(S) yollarını kapsar. SMTP, panel "Teams testi", watchdog
    ping'i, yedek kayıt aynaları ve gerçek registry/GHES kimlik akışları denetim dışıdır.
91. **Pilot iz denetimi** belirli dizinleri, tarama kullanıcısının süreç/dosyalarını, Docker olaylarını (son
    256; canlı kayıt `events` ile) ve sistem günlüğünü kapsar; bütünlük izleme aracı değildir.

## Lab pilotunda görülen sınırlar (2026-12-01)

92. **İmajlardaki Java arşivleri taranmaz** (JAR/WAR/EAR/PAR atlanır; Java veritabanı indirilmez). Bu
    kütüphaneler için "bulgu yok" temiz demek değildir.
93. **containerd imaj deposu** (Docker 29+ varsayılanı): yerel build imajın da `RepoDigests` kaydı vardır ve
    registry imajından ayırt edilemez. İzinli listede `docker.io` varsa öneksiz yerel imaj adı Docker Hub'a
    sorulur (lab'da gözlendi). **Şirket kurulumunda `docker.io` ya da başka bir genel registry eklemeyin.**
    Yerel build yalnız klasik depoda (boş `RepoDigests`) kesin ayrılır.
    İzinli listede yalnız iç registry varsa dışarı ad gitmez. **Karar (2026-12-01):** yalnız iç registry
    kullanılacak; kod değişikliği yapılmadı. Genel registry eklenecekse önce koruma yazılmalı.
94. **Ubuntu 25.10+ `coreutils-from` geçiş paketleri:** Grype, `coreutils` ikili adını GNU coreutils
    kaydıyla eşleştirip düzeltilmiş sistemde de "yaması var" diyebilir (lab: 2 yanlış bulgu).
95. **Masaüstü servisleri kurulu hostlarda** tarama girişi `systemd --user` servislerini başlatır (oturum
    kapanınca durur), `/dev/shm` altında geçici dosya oluşabilir ve ev dizinine yazamayan servisler günlüğe
    hata yazar. `secscanner` için kullanıcı yöneticisi maskelenmez.
96. **Yeni yayımlanan düzeltmeler** veritabanı güncellenene kadar "yama yok" görünür.
97. **E-posta yeniden deneme:** altyapı uyarıları gönderilemezse sonraki döngüde yeniden denenir; SCA /
    secret anlık bildirimleri ve günlük özet yeniden **denenmez** (hata loglanır, kayıt "gönderildi" gibi
    durur).
98. **E-posta kimlik doğrulaması** yalnız kullanıcı + parola ya da kimliksiz relay'dir (OAuth2 yok). Gerçek
    kurum posta sunucusunda denenmedi.
99. **Envanterde paket arama** yalnız ad eşleştirir (sürüm karşılaştırması yok), her varlığın son
    envanterine bakar, 200 satırda kesilir; imajlarda Java kütüphaneleri yoktur.
100. **Listelenemeyen runtime uyarısı** paket envanterinden çıkarılır: betikle kurulan (paketsiz) k3s,
    nerdctl vb. fark edilmez.
101. **Analiz sayfaları** tüm önem derecelerini sayar; bulgu listelerinin varsayılan görünümü (CVSS ≥ 7 /
    KEV) daha az satır gösterir. 90 günlük eğilim yeniden açılmaları geçmişe yansıtmaz.
102. **Günlük özet yalnız CVSS ≥ 7 sayar.** Skoru olmayan ya da 7'nin altında olup KEV'de bulunan bulgu özete
    girmez (anlık bildirim ve analiz sayfaları bunları ayrıca gösterir). "Kapanan" son
    `DAILY_JOBS_INTERVAL_HOURS` saatte RESOLVED olanlardır; yanlış pozitif / kabul edilen risk kapanış sayılmaz.
    "Hâlâ açık" baseline bulguları da içerir. Özet "yeni bulgu" sayısını vermez (sade tutuldu).
