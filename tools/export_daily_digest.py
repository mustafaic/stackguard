"""Gunluk ozet mailini SMTP olmadan dosyaya yazar (yoneticiye kendi Outlook'unuzdan iletmek icin).

Dogrudan calistirmak yerine sarmalayicilari kullanin (konteynerde calistirip ./mailler klasorune kopyalarlar):
  Windows:  powershell -ExecutionPolicy Bypass -File tools\\ozet_mail_al.ps1
  Linux:    sh tools/ozet_mail_al.sh

Elle:
  docker compose -f deploy/docker-compose.yml exec orchestrator python tools/export_daily_digest.py --out /tmp/mailler

Cikti (--out klasoru):
  gunluk-ozet.eml    Outlook'ta cift tiklayin: taslak olarak acilir (X-Unsent). Alici ekleyip gonderin.
  gunluk-ozet.html   Tarayicida onizleme / mail govdesine yapistirmak icin.
  stackguard-guvenlik-ozeti-YYYY-AA-GG.xlsx   Ayarlarda etkinse Excel ekinin ayri kopyasi.

  --code-hash: mail kodunun ve Excel bileşenlerinin özetini yazar; sarmalayıcılar kaynak klasörle karşılaştırır.

Mail, panelin gercekten gonderecegi gunluk ozetle AYNI kodla uretilir; hicbir sey gonderilmez,
bildirim kaydi/dedup etkilenmez."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import sys
from email.message import EmailMessage
from email.utils import formatdate
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

XLSX = ("application", "vnd.openxmlformats-officedocument.spreadsheetml.sheet")

# The shell and PowerShell wrappers read these directives from their checkout.
# digest-source core/access.py
# digest-source core/branding.py
# digest-source core/config.py
# digest-source core/daily_digest.py
# digest-source core/digest.py
# digest-source core/digest_report.py
# digest-source core/email_html.py
# digest-source core/finding_dedupe.py
# digest-source core/image_refs_parser.py
# digest-source core/models.py
# digest-source core/notifications.py
# digest-source core/schedule.py
# digest-source core/settings_store.py
# digest-source core/sla.py
# digest-source tools/export_daily_digest.py

# requirements.txt supplies direct pins. The fallback is the expected XML backend
# version where the lock supplies no pin. An injected lxml can change serialization.
# digest-renderer openpyxl
# digest-renderer et-xmlfile 2.0.0
# digest-renderer lxml absent


def _fingerprint_entries(marker: str) -> List[str]:
    prefix = f"# digest-{marker} "
    return [line[len(prefix):] for line in Path(__file__).read_text(encoding="utf-8").splitlines()
            if line.startswith(prefix)]


def code_hashes() -> List[str]:
    """Hash mail sources and installed renderer versions without importing the renderers."""
    lines = []
    for name in _fingerprint_entries("source"):
        digest = hashlib.sha256((ROOT / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        lines.append(f"{digest}  {name}")
    for entry in _fingerprint_entries("renderer"):
        distribution = entry.split()[0]
        try:
            installed = version(distribution)
        except PackageNotFoundError:
            installed = "absent"
        digest = hashlib.sha256(installed.encode("ascii")).hexdigest()
        lines.append(f"{digest}  renderer/{distribution}")
    return sorted(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Write the daily digest e-mail to .eml/.html/.xlsx (nothing is sent).")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--out", help="cikti klasoru (olusturulur)")
    target.add_argument("--code-hash", action="store_true", help="mail kodu ve Excel bileşenlerinin özetini yaz")
    parser.add_argument("--artifact-names", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.code_hash:
        print("\n".join(code_hashes()))
        return 0
    # Eski bir imajda bu adlar eksik olabilir; --code-hash o durumda da calismali.
    from core.config import load_settings
    from core.daily_digest import make_digest_options
    from core.db import init_engine, session_scope
    from core.notifications import sender_header

    config = load_settings()
    init_engine(config.database_url)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    with session_scope() as session:
        options = make_digest_options(session, config, now)
        counts = options.counts(session)
        digest = options.render(counts)
        attachments = options.attachments(session, counts) or []

    message = EmailMessage()
    message["Subject"] = digest["subject"]
    message["From"] = sender_header(config.smtp_from_address or "stackguard@sirket.local")[0]
    message["To"] = ""
    message["Date"] = formatdate()
    message["X-Unsent"] = "1"  # Outlook: taslak olarak acilir, alici eklenip gonderilebilir
    message.set_content(digest["body"])
    message.add_alternative(digest["html"], subtype="html")
    for filename, workbook in attachments:
        message.add_attachment(workbook, maintype=XLSX[0], subtype=XLSX[1], filename=filename)
    (out / "gunluk-ozet.eml").write_bytes(bytes(message))
    (out / "gunluk-ozet.html").write_text(digest["html"], encoding="utf-8")
    for filename, workbook in attachments:
        (out / filename).write_bytes(workbook)
    names = ["gunluk-ozet.eml", "gunluk-ozet.html", *(name for name, _ in attachments)]
    if args.artifact_names:
        print("\n".join(names))
    else:
        print(f"Konu: {digest['subject']}")
        for name in names:
            print(f"  {out / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
