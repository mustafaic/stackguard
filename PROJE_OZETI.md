# Stackguard proje özeti

Bu belge, Stackguard projesinde bu çalışma oturumlarına kadar tamamlanan başlıca geliştirmeleri ve yayınları özetler.

## Uygulama ve kullanıcı deneyimi

- Kullanıcı profilleri, ad soyad ve e-posta düzenleme, parola değiştirme, GitHub kullanıcı adı eşleştirmesi ve kullanıcıların atanmış kaynaklarını görme eklendi.
- Kullanıcı dizini, profil fotoğrafı önizlemesi ve admin kullanıcı yönetimi geliştirildi. Kullanıcı yönetimi işlemleri üç nokta menüsünde toplandı.
- Profil fotoğrafları için 10 MB ve 50 megapiksel sınırı ile JPEG, PNG, WebP, HEIC/HEIF, AVIF, GIF, BMP ve TIFF desteği eklendi. Görsel üst verileri kaldırılır, küçük resim ve kırpılmamış büyük sürüm saklanır. Büyük görünüm 520 × 520 piksellik kare olarak açılır. Fotoğrafın dışına tıklayarak veya Esc ile kapanır.
- Repolar için commit verisine dayalı otomatik sahip atama ve öneri modu geliştirildi. Sunucu ve imaj sahipleri de kaynak atama ekranından yönetilir. GitHub kullanıcısı eşleştirme ve commit sayılarını görme desteklenir.
- Kaynak atama penceresinin kaydırma davranışı ve kullanıcı profilindeki kart yerleşimi düzeltildi. Repo otomatik atama kilidi kaldırıldı. Elle atanmış sahipler korunur.
- Zafiyet filtreleri, kaynaklarım sayfası, bildirimler, planlama ve altyapı arayüzü geliştirildi. Navigasyon ve modallardaki çeşitli arayüz sorunları düzeltildi.

## Varlıklar ve yönetim

- Yöneticiler repo, sunucu ve imaj kayıtlarını onay penceresiyle silebilir.
- Silme panelde ilgili kaydın bulgularını, tarama geçmişini ve sahiplik atamalarını temizler. İşlem sırasında devam eden tarama varsa silme engellenir. Repo ve imaj kaynak sisteminde duruyorsa yeniden keşfedilebilir.
- Repo, sunucu ve imaj silme işlemleri denetim kaydına yazılır.
- Sunucu ekleme formu parola veya SSH anahtarı kullanımına uygun hale getirildi.
- Hassas ayarlar, yedekleme, raporlama ve güvenlik belgeleri güncellendi.

## Tanılama günlükleri

- Sistem Sağlığı sayfasına yönetici erişimli tanılama raporu eklenmiştir.
- Panel, orchestrator ve watchdog olayları PostgreSQL'den ayrı, kalıcı Docker biriminde tutulur.
- JSON, TXT ve CSV indirme, 1 saatten eldeki tüm kayıtlara kadar zaman aralığı seçme desteklenir.
- Varsayılan saklama 14 gündür. Yönetici 1, 7, 14, 30, 60 veya 90 gün seçebilir. En yeni 25.000 kayıt tutulur.
- Rapor servis başlangıç ve duruşlarını, uyarı ve hataları, HTTP 5xx olaylarını ve güncel servis sağlığını içerir. Ham istek ve parola değerleri rapora yazılmaz.
- PostgreSQL erişilemiyorsa servis yeniden başlasa bile ayrı birimden son olaylar alınabilir.

## Test ve yayınlar

- Son değişikliklerden önce test paketi 1.299 başarılı testle tamamlandı.
- Ardından kullanıcı yönetimi testi yeni üç nokta menüsüne göre güncellendi. Kullanıcı işlemleri ve varlık silme testleri ayrıca yeniden çalıştırılarak geçti. Tam test paketi, bu son test düzeltmesi eklenmeden önceki kodda 1.299 test geçti.
- Fotoğraf yükleme, arayüz davranışları, kaynak silme akışları, kullanıcı yetkileri ve PostgreSQL kesinti senaryoları tarayıcı veya yalıtılmış test veritabanında doğrulandı.
- Çalışan yerel Docker kurulumu güncellendi. Son veritabanı geçişi 0024 uygulandı. Canlı sunucu ve veritabanı sağlık kontrolleri geçti.
- Eski git_scanner repo adı aynı GitHub deposunda stackguard olarak güncellendi. Yerel origin adresi yeni ada yönlendirildi.
- Kod GitHub'daki main dalına gönderildi. Son commit 09c3a55.
- En son test, önizleme ve ekran görüntüsü verileri ayrı geçici Docker ortamlarında kullanıldı.
