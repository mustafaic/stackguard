# StackGuard

Şirket içinde çalışan güvenlik tarama paneli: repo bağımlılık açıkları (SCA) ve sır taraması, Docker imaj ve
sunucu işletim sistemi CVE taraması. Veri dışarı gönderilmez; dış bağlantılar yalnız veritabanı / GitHub /
izinli registry indirmeleridir.

## Hızlı başlangıç

Şirket sunucusuna kurulum: `bash deploy/setup-server.sh` ön koşulları denetler, sırları ve `.env`'i hazırlar,
başlatır, sağlığı doğrular ve elle kalan adımları listeler; `--check` yalnız denetler (docs/RUNBOOK.md 1).
Elle kurulum:

```bash
cp deploy/.env.example deploy/.env        # degerleri doldurun (bkz. docs/RUNBOOK.md 1)
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml exec app python tools/create_admin.py --username ADMIN --role admin
```

Panel: `http://localhost:8081`. Önce yedek anahtarı ve (sunucu taraması için) executor sırlarını hazırlayın:
`deploy/secrets/README.md`, `deploy/executor-secrets/README.md`.

## Testler

```bash
docker compose -f deploy/docker-compose.yml run --rm --build test-runner pytest tests -q
```

## Belgeler

| Belge | İçerik |
|---|---|
| [docs/GENEL_BAKIS.md](docs/GENEL_BAKIS.md) | Ne yapar, nasıl çalışır |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Kurulum, işletim, güncelleme |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Tehditler ve savunmalar |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Bilinen sınırlar |
| [docs/VERIFIED_FACTS.md](docs/VERIFIED_FACTS.md) | Dış araçlar hakkında doğrulanmış teknik bilgiler |
| [docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md) | Tasarım kararları ve gerekçeleri |

Geliştirme dönemi raporları (faz raporları A0–A5, spike'lar, performans / doğruluk ölçümleri, lab raporu) 2026-12-09'da depodan kaldırıldı. Kodda ya da belgelerde adı geçenler git geçmişinde: `git show 6ebdab0:docs/<AD>.md`.
