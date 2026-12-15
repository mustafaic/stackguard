"""Gunluk ozet mailini SMTP olmadan dosyaya yazar (yoneticiye kendi Outlook'unuzdan iletmek icin).

Dogrudan calistirmak yerine sarmalayicilari kullanin (konteynerde calistirip ./mailler klasorune kopyalarlar):
  Windows:  powershell -ExecutionPolicy Bypass -File tools\\ozet_mail_al.ps1
  Linux:    sh tools/ozet_mail_al.sh

Elle:
  docker compose -f deploy/docker-compose.yml exec orchestrator python tools/export_daily_digest.py --out /tmp/mailler

Cikti (--out klasoru):
  gunluk-ozet.eml    Outlook'ta cift tiklayin: taslak olarak acilir (X-Unsent), Excel eki icinde. Alici ekleyip gonderin.
  gunluk-ozet.html   Tarayicida onizleme / mail govdesine yapistirmak icin.
  stackguard-guvenlik-ozeti-YYYY-AA-GG.xlsx   Ek dosya (ayri kopya).

Mail, panelin gercekten gonderecegi gunluk ozetle AYNI kodla uretilir; hicbir sey gonderilmez,
bildirim kaydi/dedup etkilenmez."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from email.message import EmailMessage
from email.utils import formatdate
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.config import load_settings  # noqa: E402
from core.db import init_engine, session_scope  # noqa: E402
from core.digest import build_digest, digest_counts  # noqa: E402
from core.digest_report import digest_list_filename, digest_list_xlsx  # noqa: E402
from core.notifications import sender_header  # noqa: E402
from core.settings_store import effective_panel_url, notification_rules  # noqa: E402

XLSX = ("application", "vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Write the daily digest e-mail to .eml/.html/.xlsx (nothing is sent).")
    parser.add_argument("--out", required=True, help="cikti klasoru (olusturulur)")
    args = parser.parse_args(argv)
    config = load_settings()
    init_engine(config.database_url)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    tz_name = config.display_timezone
    with session_scope() as session:
        panel_url = effective_panel_url(session, config.panel_base_url)
        counts = digest_counts(
            session, now - dt.timedelta(hours=config.daily_jobs_interval_hours),
            images=config.image_scan_enabled or config.host_image_scan_enabled,
            servers=config.host_scan_enabled, scope=notification_rules(session)["scope"], now=now)
        filename = digest_list_filename(now, tz_name)
        digest = build_digest(counts, panel_url=panel_url, tz_name=tz_name, attachment_name=filename)
        xlsx = digest_list_xlsx(session, counts, tz_name=tz_name, panel_url=panel_url)

    message = EmailMessage()
    message["Subject"] = digest["subject"]
    message["From"] = sender_header(config.smtp_from_address or "stackguard@sirket.local")[0]
    message["To"] = ""
    message["Date"] = formatdate()
    message["X-Unsent"] = "1"  # Outlook: taslak olarak acilir, alici eklenip gonderilebilir
    message.set_content(digest["body"])
    message.add_alternative(digest["html"], subtype="html")
    message.add_attachment(xlsx, maintype=XLSX[0], subtype=XLSX[1], filename=filename)
    (out / "gunluk-ozet.eml").write_bytes(bytes(message))
    (out / "gunluk-ozet.html").write_text(digest["html"], encoding="utf-8")
    (out / filename).write_bytes(xlsx)
    print(f"Konu: {digest['subject']}")
    for name in ("gunluk-ozet.eml", "gunluk-ozet.html", filename):
        print(f"  {out / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
