"""SMTP ayarini dener: panelden girilen (yoksa sunucu config'indeki) ayarlarla tek bir test e-postasi gonderir.

  docker compose -f deploy/docker-compose.yml exec orchestrator python tools/send_test_email.py --to ad@sirket.com.tr

Alici SMTP_ALLOWED_RECIPIENT_DOMAINS icinde olmalidir. Parola ekrana/loga yazilmaz."""

from __future__ import annotations

import argparse
import smtplib
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.branding import APP_NAME  # noqa: E402
from core.config import load_settings  # noqa: E402
from core.db import init_engine, session_scope  # noqa: E402
from core.notifications import effective_smtp, parse_domains, send_email, split_recipients  # noqa: E402
from core.settings_store import SMTP_KEY, get_setting  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Send one test e-mail with the server SMTP settings.")
    parser.add_argument("--to", required=True)
    args = parser.parse_args(argv)
    config = load_settings()
    init_engine(config.database_url)
    with session_scope() as session:
        smtp = effective_smtp(config, get_setting(session, SMTP_KEY, default={}))
    if smtp is None:
        print("SMTP kapali ya da eksik: panelde Bildirimler > E-posta > Kanal ayarlari (ya da SMTP_HOST, SMTP_FROM_ADDRESS) ve parolayi denetleyin.", file=sys.stderr)
        return 2
    if not split_recipients([args.to], parse_domains(config.smtp_allowed_recipient_domains))[0]:
        print("Alici SMTP_ALLOWED_RECIPIENT_DOMAINS icinde degil (bos liste = hicbir alici).", file=sys.stderr)
        return 2
    try:
        send_email(smtp, args.to, f"{APP_NAME} test e-postası", "Bu iletiyi görüyorsanız e-posta ayarları çalışıyor.")
    except (smtplib.SMTPException, OSError, ValueError) as exc:  # OSError: ag + TLS sertifika hatalari
        print(f"Gonderilemedi ({type(exc).__name__}): {str(exc)[:300]}", file=sys.stderr)
        return 1
    mode = "bastan TLS" if smtp.implicit_tls else "STARTTLS" if smtp.use_tls else "SIFRESIZ"
    print(f"Gonderildi: {smtp.host}:{smtp.port} ({mode}, kimlik dogrulama: {'var' if smtp.username else 'yok'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
