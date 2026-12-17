"""core/notifications.py testleri -- karar mantigi + SMTP gonderimi (mock'lu,
kullanici karari: gercek bir test SMTP sunucusu bu oturumda kurulmadi).
`record_and_maybe_send` (idempotent DB yazimi) gercek Postgres gerektirir,
bkz. tests/integration/test_app_panel_postgres.py (Asama 4 part 3)."""

import email
import email.policy
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.notifications import (  # noqa: E402
    SmtpSettings,
    build_minimal_teams_text,
    parse_domains,
    send_email,
    smtp_from_config,
    split_recipients,
    send_teams_message,
    should_notify_critical_sca,
    should_notify_new_secret,
)


def test_baseline_secret_never_notifies():
    assert should_notify_new_secret(is_baseline=True) is False


def test_non_baseline_secret_always_notifies():
    assert should_notify_new_secret(is_baseline=False) is True


def test_baseline_sca_finding_never_notifies_even_if_kev():
    assert should_notify_critical_sca(kev=True, cvss_score=10.0, is_baseline=True) is False


def test_kev_sca_finding_notifies_regardless_of_cvss():
    assert should_notify_critical_sca(kev=True, cvss_score=None, is_baseline=False) is True


def test_high_cvss_sca_finding_notifies():
    assert should_notify_critical_sca(kev=False, cvss_score=9.5, is_baseline=False) is True


def test_moderate_cvss_sca_finding_does_not_notify_immediately():
    assert should_notify_critical_sca(kev=False, cvss_score=7.0, is_baseline=False) is False


def test_custom_critical_threshold_is_respected():
    assert should_notify_critical_sca(kev=False, cvss_score=7.5, is_baseline=False, critical_cvss_threshold=7.0) is True


def test_no_severity_data_does_not_notify():
    assert should_notify_critical_sca(kev=False, cvss_score=None, is_baseline=False) is False


def test_infra_kev_flag_reaches_both_patch_only_channels(monkeypatch):
    import datetime as dt

    from core import infra_notifications as infra
    from core.models import HostFinding, ImageFinding
    from core.notifications import TeamsSettings

    host = HostFinding(id=1, host_id=1, canonical_vulnerability_id="CVE-2099-9001", source_package="sample-host",
                       version="1", kev=True, fix_status="FIX_UNKNOWN")
    image = ImageFinding(id=2, image_digest="sha256:example", canonical_vulnerability_id="CVE-2099-9002",
                         package_name="sample-image", version="1", kev=True, fix_status="NO_FIX_YET")
    ordinary = ImageFinding(id=3, image_digest="sha256:example", canonical_vulnerability_id="CVE-2099-9003",
                            package_name="other", version="1", kev=False, fix_status="NO_FIX_YET")
    rows = {HostFinding: [(host, True)], ImageFinding: [(image, True), (ordinary, False)]}
    monkeypatch.setattr(infra, "_critical_rows", lambda session, model, events, since, cutoff: rows[model])
    monkeypatch.setattr(infra, "kev_alert_cutoff", lambda _: dt.datetime(2025, 12, 31, tzinfo=dt.timezone.utc))
    items = infra.critical_items(MagicMock(), dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
    smtp = SmtpSettings("smtp.example.test", 25, False, "scanner@example.test", scope="patchable")
    teams = TeamsSettings("https://teams.example.test/hook", {}, scope="patchable")
    for channel in (smtp, teams):
        assert [item.key for item in infra._for_channel(items, channel)] == ["infra:host:1", "infra:image:2"]


def test_patch_only_image_alert_shows_deployments_only_with_host_access(monkeypatch):
    import datetime as dt

    from core import infra_notifications as infra
    from core.access import AccessScope, Audience, OwnerRecipient
    from core.models import ImageFinding

    digest = "sha256:example"
    image = ImageFinding(id=2, image_digest=digest, canonical_vulnerability_id="CVE-2099-9002",
                         package_name="example-image", version="1", kev=True, fix_status="NO_FIX_YET")
    monkeypatch.setattr(infra, "_critical_rows", lambda session, model, events, since, cutoff:
                        [(image, True)] if model is ImageFinding else [])
    monkeypatch.setattr(infra, "kev_alert_cutoff", lambda _: dt.datetime(2025, 12, 31, tzinfo=dt.timezone.utc))
    session = MagicMock()

    def execute(statement):
        values = {"platform_digest": digest, "host_id": 40, "hostname": "private-host", "container_name": "private-container"}
        result = MagicMock()
        result.all.return_value = [tuple(values[column.key] for column in statement.selected_columns)]
        return result

    session.execute.side_effect = execute
    monkeypatch.setattr(infra, "_claim", lambda session, event, items, channel, recipient, subject: items)
    sent = {}
    monkeypatch.setattr(infra, "send_email", lambda smtp, to, subject, body, html: sent.update({to: (body, html)}))
    recipients = Audience(["general@example.test"], [
        OwnerRecipient(1, "image", "image@example.test", AccessScope(False, image_digests=frozenset({digest}))),
        OwnerRecipient(2, "host", "host@example.test", AccessScope(False, host_ids=frozenset({40}),
                                                                  image_digests=frozenset({digest}))),
    ])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    smtp = SmtpSettings("smtp.example.test", 25, False, "scanner@example.test", scope="patchable")
    infra.send_batch(session, infra.EVENT_CRITICAL_INFRA_FINDING, infra.critical_items(session, now), smtp, recipients, None)
    assert set(sent) == {"general@example.test", "image@example.test", "host@example.test"}
    for part in sent["image@example.test"]:
        assert "CVE-2099-9002" in part and "private-host" not in part and "private-container" not in part
    for recipient in ("general@example.test", "host@example.test"):
        assert all("private-host/private-container" in part for part in sent[recipient])


def test_digest_uses_earliest_real_alias_deadline():
    import datetime as dt

    from core.digest import dedupe_items
    from core.models import Finding
    from core.sla import DEFAULT_SLA_DAYS

    now = dt.datetime(2026, 12, 16, tzinfo=dt.timezone.utc)
    common = dict(repo_id=1, lockfile_path="sample.lock", ecosystem="npm", package_name="sample", version="1",
                  purl="pkg:npm/sample@1", kev=False, fix_status="FIX_UNKNOWN", aliases=["CVE-2099-1234"])
    older = Finding(id=1, canonical_vulnerability_id="GHSA-example-a", severity_cvss_score=7.0,
                    first_seen_at=now - dt.timedelta(days=6), **common)
    newer = Finding(id=2, canonical_vulnerability_id="GHSA-example-b", severity_cvss_score=9.2, first_seen_at=now, **common)
    only, = dedupe_items("repos", [older, newer], now - dt.timedelta(days=1), set(), dict(DEFAULT_SLA_DAYS), now.date())
    assert only.due == dt.date(2026, 12, 19) and only.days_left == 3 and not only.overdue


def test_digest_patch_scope_partitions_shared_finding_clusters():
    import datetime as dt

    from core.digest import category_items
    from core.models import Finding
    from core.sla import DEFAULT_SLA_DAYS

    now = dt.datetime(2026, 12, 16, tzinfo=dt.timezone.utc)
    common = dict(repo_id=1, lockfile_path="sample.lock", ecosystem="npm", package_name="sample", version="1",
                  purl="pkg:npm/sample@1", kev=False, severity_cvss_score=8.2)
    a, b = "CVE-2099-1234", "CVE-2099-1235"
    rows = [Finding(id=1, canonical_vulnerability_id=a, aliases=[], fix_status="PATCH_AVAILABLE", first_seen_at=now, **common),
            Finding(id=2, canonical_vulnerability_id=b, aliases=[], fix_status="PATCH_AVAILABLE", first_seen_at=now, **common),
            Finding(id=3, canonical_vulnerability_id="GHSA-multi", aliases=[a, b], fix_status="FIX_UNKNOWN",
                    first_seen_at=now, **common),
            Finding(id=4, canonical_vulnerability_id="GHSA-one", aliases=[a], fix_status="FIX_UNKNOWN",
                    first_seen_at=now - dt.timedelta(days=10), **common)]

    def items_for(patchable):
        session = MagicMock()
        opened = MagicMock()
        opened.scalars.return_value.all.return_value = rows
        session.execute.side_effect = [opened, MagicMock(), MagicMock(), MagicMock()]
        return category_items(session, "repos", now - dt.timedelta(days=1), patchable,
                              sla_days=dict(DEFAULT_SLA_DAYS), today=now.date())

    every, patched = items_for(False), items_for(True)
    assert len(every["open"]) == len(patched["open"]) + len(patched["hidden"]) == 3
    assert len(patched["open"]) == 2 and patched["hidden"][0].ids[0] == "GHSA-multi"
    assert {item.ids[0]: item.days_left for item in patched["open"]} == {a: 4, b: 14}


@pytest.mark.parametrize("channel", ["infra", "repo"])
def test_instant_alert_queries_consume_only_post_rollout_kev_events(monkeypatch, channel):
    import datetime as dt

    from core import infra_notifications as infra
    from core.models import HostFinding, HostFindingEvent

    now = dt.datetime(2026, 12, 16, tzinfo=dt.timezone.utc)
    cutoff = now - dt.timedelta(hours=1)
    monkeypatch.setattr(infra, "notification_rules", lambda _: {"critical_min_cvss": 9.0, "kev_always": True})
    monkeypatch.setattr(infra, "kev_alert_cutoff", lambda _: cutoff, raising=False)
    session = MagicMock()
    session.execute.return_value.all.return_value = []
    smtp = SmtpSettings("smtp.example.test", 25, False, "scanner@example.test", scope="patchable")

    if channel == "infra":
        infra._critical_rows(session, HostFinding, HostFindingEvent, now - dt.timedelta(hours=48))
    else:
        infra.notify_sca_fix_published(session, smtp, ["one@example.test"], None, now=now)
    query = session.execute.call_args.args[0].compile()
    assert any(value == "KEV_ADDED" or isinstance(value, list) and "KEV_ADDED" in value for value in query.params.values())
    cutoff_params = [name for name, value in query.params.items() if name.startswith("created_at_") and value == cutoff]
    assert cutoff_params and any(f"created_at >= :{name}" in str(query) for name in cutoff_params)


def test_send_email_uses_starttls_and_login_when_credentials_present():
    # NOT: parola degerleri her testte benzersiz/uzun secilir -- register_secret
    # SURECIN TAMAMI icin GLOBAL bir maskeleme listesi tutar (core/logging_setup.py),
    # kisa/ortak bir deger (ör. "p") baska bir testteki metni de yanlislikla
    # redakte edip o testi kirabilir.
    settings = SmtpSettings(host="smtp.example.internal", port=587, use_tls=True, from_address="scanner@internal", username="smtp-user", password="unit-test-smtp-password-001")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@internal", "subject", "body")
        mock_smtp.assert_called_once_with("smtp.example.internal", 587, timeout=15)
        client.starttls.assert_called_once()
        client.login.assert_called_once_with("smtp-user", "unit-test-smtp-password-001")
        client.send_message.assert_called_once()


def test_send_email_skips_login_without_credentials():
    settings = SmtpSettings(host="smtp.example.internal", port=25, use_tls=False, from_address="scanner@internal")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@internal", "subject", "body")
        client.starttls.assert_not_called()
        client.login.assert_not_called()
        client.send_message.assert_called_once()


def test_send_email_password_is_registered_for_log_redaction():
    from core import logging_setup

    settings = SmtpSettings(host="h", port=25, use_tls=True, from_address="f", username="u", password="SuperSecretSmtpPw123")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@internal", "subject", "body")
    assert logging_setup._redact("password=SuperSecretSmtpPw123") == "password=***REDACTED***"


def test_tls_always_verifies_the_server_certificate():
    import ssl

    settings = SmtpSettings(host="smtp.corp.example", port=587, use_tls=True, from_address="scanner@corp.example")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@corp.example", "s", "b")
    context = client.starttls.call_args.kwargs["context"]
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    message = client.send_message.call_args[0][0]
    assert message["Date"] and message["Message-ID"].endswith("@corp.example>")


@pytest.mark.parametrize("configured, header, envelope", [
    ("scanner@corp.example", "StackGuard <scanner@corp.example>", "scanner@corp.example"),
    ("Güvenlik Ekibi <sec@corp.example>", "Güvenlik Ekibi <sec@corp.example>", "sec@corp.example"),
    ('"Ekip, BT" <sec@corp.example>', '"Ekip, BT" <sec@corp.example>', "sec@corp.example"),
])
def test_sender_shows_the_app_name_and_keeps_the_envelope_address(configured, header, envelope):
    """Gercek smtplib.send_message calisir (yalniz ag katmani sahte): zarf gondereni yalin adres kalmali."""
    import smtplib

    settings = SmtpSettings(host="smtp.corp.example", port=25, use_tls=False, from_address=configured)
    with patch.object(smtplib.SMTP, "connect", return_value=(220, b"ok")), patch.object(
            smtplib.SMTP, "ehlo_or_helo_if_needed"), patch.object(smtplib.SMTP, "sendmail") as sendmail, patch.object(
            smtplib.SMTP, "docmd", return_value=(221, b"")):
        send_email(settings, "owner@corp.example", "s", "b")
    from_addr, to_addrs, raw = sendmail.call_args.args[:3]
    assert from_addr == envelope and to_addrs == ["owner@corp.example"]
    message = email.message_from_bytes(raw, policy=email.policy.default)
    assert str(message["From"]) == header and message["From"].addresses[0].addr_spec == envelope
    assert message["Message-ID"].endswith("@corp.example>")


def test_implicit_tls_uses_smtp_ssl_with_verification_and_no_starttls():
    import ssl

    settings = SmtpSettings(host="smtp.corp.example", port=465, use_tls=True, from_address="s@corp.example", implicit_tls=True)
    with patch("core.notifications.smtplib.SMTP_SSL") as mock_ssl, patch("core.notifications.smtplib.SMTP") as plain:
        client = MagicMock()
        mock_ssl.return_value.__enter__.return_value = client
        send_email(settings, "owner@corp.example", "s", "b")
    plain.assert_not_called()
    client.starttls.assert_not_called()
    assert mock_ssl.call_args.kwargs["context"].verify_mode == ssl.CERT_REQUIRED


def test_password_is_never_sent_without_tls():
    settings = SmtpSettings(host="h", port=25, use_tls=False, from_address="s@corp.example", username="u",
                            password="unit-test-smtp-password-002")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp, pytest.raises(ValueError, match="without_tls"):
        send_email(settings, "owner@corp.example", "s", "b")
    mock_smtp.assert_not_called()


def test_recipients_are_limited_to_configured_domains():
    domains = parse_domains(" Corp.Example , alt.corp.example ")
    allowed, rejected = split_recipients(
        ["a@corp.example", "b@ALT.corp.example", "c@gmail.com", "d@evil-corp.example", "e@corp.example.evil.com",
         "f@x.corp.example", "Ad <g@corp.example>", "h@corp.example\r\nBcc: x@gmail.com", "i@gmail.com@corp.example", ""],
        domains)
    assert allowed == ["a@corp.example", "b@ALT.corp.example"] and len(rejected) == 8
    assert split_recipients(["a@corp.example"], parse_domains("")) == ([], ["a@corp.example"])


def test_smtp_config_reads_password_file_and_fails_closed(tmp_path):
    from core.config import Settings

    base = dict(database_url="postgresql://unused", smtp_host="smtp.corp.example", smtp_from_address="s@corp.example")
    secret = tmp_path / "smtp_password"
    secret.write_text("unit-test-smtp-password-003\n", encoding="utf-8")
    built = smtp_from_config(Settings(**base, smtp_username="u", smtp_password_file=str(secret), smtp_password="env-ignored"))
    assert built.password == "unit-test-smtp-password-003"
    assert smtp_from_config(Settings(**base, smtp_username="u", smtp_password_file=str(tmp_path / "yok"))) is None
    assert smtp_from_config(Settings(**base, smtp_username="u")) is None
    assert smtp_from_config(Settings(**{**base, "smtp_host": ""})) is None
    assert smtp_from_config(Settings(**base)).username is None


def test_compose_wires_smtp_to_orchestrator_without_a_plaintext_password():
    from pathlib import Path

    compose = (Path(__file__).resolve().parents[2] / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    orchestrator = compose.split("\n  orchestrator:\n", 1)[1].split("\n  worker:\n", 1)[0]
    for name in ("SMTP_HOST", "SMTP_PORT", "SMTP_USE_TLS", "SMTP_IMPLICIT_TLS", "SMTP_CA_FILE", "SMTP_USERNAME",
                 "SMTP_PASSWORD_FILE", "SMTP_FROM_ADDRESS", "SMTP_ALLOWED_RECIPIENT_DOMAINS"):
        assert f"{name}:" in orchestrator, name
    assert "SMTP_PASSWORD:" not in compose
    app = compose.split("\n  app:\n", 1)[1].split("\n  watchdog:\n", 1)[0]
    assert "SMTP_ALLOWED_RECIPIENT_DOMAINS:" in app and "SMTP_PASSWORD_FILE:" not in app
    # Bildirim saatleri panelle ayni dilimde: iki servis de ayni degiskeni alir; .env.example kurulumu yapana gosterir.
    for part in (orchestrator, app):
        assert "DISPLAY_TIMEZONE: ${DISPLAY_TIMEZONE:-Europe/Istanbul}" in part
        assert "PANEL_BASE_URL: ${PANEL_BASE_URL:-}" in part
    example = (Path(__file__).resolve().parents[2] / "deploy" / ".env.example").read_text(encoding="utf-8")
    for name in ("PANEL_BASE_URL=", "DISPLAY_TIMEZONE=", "SESSION_COOKIE_SECURE=", "SMTP_HOST="):
        assert name in example, name


def test_send_teams_message_posts_messagecard_payload():
    with patch("core.notifications.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        response = MagicMock()
        client.post.return_value = response
        send_teams_message("https://contoso.webhook.office.com/webhookb2/unit-test-token", "title", "text")
        client.post.assert_called_once()
        url, kwargs = client.post.call_args[0][0], client.post.call_args[1]
        assert url == "https://contoso.webhook.office.com/webhookb2/unit-test-token"
        assert kwargs["json"]["@type"] == "MessageCard"
        assert kwargs["json"]["title"] == kwargs["json"]["summary"] == "StackGuard: title"
        assert kwargs["json"]["text"] == "text"
        response.raise_for_status.assert_called_once()


def test_teams_title_names_the_app_once():
    from core.notifications import build_minimal_teams_text

    with patch("core.notifications.httpx.Client") as mock_client_cls:
        client = mock_client_cls.return_value.__enter__.return_value
        for title in ("Kritik SCA bulgusu", build_minimal_teams_text("other")["title"]):
            send_teams_message("https://contoso.webhook.office.com/webhookb2/unit-test-token-4", title, "x")
    assert [c.kwargs["json"]["title"] for c in client.post.call_args_list] == [
        "StackGuard: Kritik SCA bulgusu", "StackGuard bildirimi"]


def test_send_teams_message_raises_on_http_error():
    import httpx

    with patch("core.notifications.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        response = MagicMock()
        response.raise_for_status.side_effect = httpx.HTTPStatusError("bad", request=MagicMock(), response=MagicMock())
        client.post.return_value = response
        with pytest.raises(httpx.HTTPStatusError):
            send_teams_message("https://contoso.webhook.office.com/webhookb2/unit-test-token-2", "t", "x")


def test_send_teams_message_webhook_url_is_registered_for_log_redaction():
    from core import logging_setup

    with patch("core.notifications.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        send_teams_message("https://contoso.webhook.office.com/webhookb2/unit-test-secret-token-3", "t", "x")
    assert "unit-test-secret-token-3" not in logging_setup._redact(
        "https://contoso.webhook.office.com/webhookb2/unit-test-secret-token-3"
    )


def test_send_teams_message_suppresses_httpx_request_log_leak(caplog):
    """Regresyon testi: httpx, istek URL'sini loglarken yeniden serilestirir
    (ör. varsayilan :443 portunu dusurur) -- register_secret'teki metin
    eslesmesi bu durumda TUTMAZ ve webhook imzasi DUZ METIN sizar (gercek
    bir Power Automate webhook'una karsi ampirik olarak bulundu). send_teams_message
    bu yuzden httpx/httpcore'un istek logunu CAGRI SIRASINDA komple
    susturmali -- bu test gercek bir httpx.Client + MockTransport ile (tam
    httpx logging makinesini calistirarak, mock'lamadan) dogrular."""
    import logging

    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    real_client_cls = httpx.Client

    def client_factory(*args, **kwargs):
        return real_client_cls(transport=httpx.MockTransport(handler))

    secret_token = "super-secret-webhook-signature-xyz-789"
    url_with_default_port = f"https://contoso.webhook.office.com:443/webhookb2/{secret_token}"

    httpx_logger = logging.getLogger("httpx")
    original_level = httpx_logger.level
    httpx_logger.setLevel(logging.INFO)
    try:
        with caplog.at_level(logging.INFO, logger="httpx"):
            with patch("core.notifications.httpx.Client", side_effect=client_factory):
                send_teams_message(url_with_default_port, "t", "x")
        assert not any(secret_token in record.getMessage() for record in caplog.records), (
            "webhook URL'si httpx'in kendi istek loguna sizdi"
        )
        assert httpx_logger.level == logging.INFO  # cagri sonrasi onceki seviyeye geri donmeli
    finally:
        httpx_logger.setLevel(original_level)


def test_build_minimal_teams_text_never_includes_package_or_cve_details():
    """docs/THREAT_MODEL.md madde 9: Teams icerigi SADECE minimal olmali --
    bu fonksiyon finding/secret nesnesini parametre olarak bile almaz, bu
    yuzden yanlislikla detay sizdirmasi yapisal olarak imkansiz."""
    from core.notifications import EVENT_CRITICAL_SCA_FINDING, EVENT_NEW_SECRET_FINDING

    result = build_minimal_teams_text(EVENT_CRITICAL_SCA_FINDING)
    assert "title" in result and "text" in result
    assert "lodash" not in result["text"]  # ornek paket adi asla gecmemeli

    result2 = build_minimal_teams_text(EVENT_NEW_SECRET_FINDING, panel_base_url="https://scanner.internal")
    assert "https://scanner.internal/secrets" in result2["text"]


def test_daily_digest_is_one_simple_message_with_counts_period_and_scanned_sources():
    """master_prompt.md 6: 'Bulgu basina mesaj yok, konsolide'; yalniz CVSS >= 7. 2026-12-06: rapor zamani,
    kapsanan donem ve taranan kaynak SAYILARI da metinde (Teams metni: isim yok, yalniz sayi)."""
    import datetime as dt

    from core.digest import build_digest

    now = dt.datetime(2026, 1, 1, 6, 0, tzinfo=dt.timezone.utc)
    counts = {"repos": {"closed": 3, "open": 12, "new": 2, "fix_published": 1}, "images": None,
              "servers": {"closed": 0, "open": 40, "new": 0, "fix_published": 0},
              "scanned": {"repos": {"scanned": 9, "total": 10, "last": now - dt.timedelta(minutes=20)},
                          "servers": {"scanned": 5, "total": 6, "last": None}},
              "not_scanned": {"repo_scans": 0}, "since": now - dt.timedelta(hours=24), "now": now, "scope": "patchable"}
    result = build_digest(counts, panel_url="https://scanner.internal/", tz_name="Europe/Istanbul")
    assert result["subject"] == "Günlük güvenlik özeti (2026-01-01)"
    assert result["teams"].splitlines() == [
        "Rapor zamanı: 01.01.2026 09:00 (Türkiye saati)",
        "Kapsanan dönem: 31.12.2025 09:00 – 01.01.2026 09:00",
        "Kapsam: CVSS 7 ve üzeri, yaması yayımlanmış ya da KEV açıklar.",
        "", "DİKKAT GEREKTİRENLER",
        "  Hedef kapanma süresini aşan açık yok.",
        "  Kritik açık (CVSS 9+ ya da aktif istismar edilen): 0",
        "  Aktif istismar edildiği bilinen (CISA KEV): 0",
        "  Hedef kapanma süreleri: KEV 1 gün · CVSS 9+ 3 gün · CVSS 7+ 14 gün (ilk görülmeden itibaren)",
        "", "Taranan kaynaklar (dönem içinde)",
        "  Repolar: 9 / 10 kontrol edildi · son: 01.01.2026 08:40",
        "  Sunucular: 5 / 6 toplandı",
        "", "Repolar", "  Hâlâ açık: 12", "  Yeni: 2", "  Kapanan: 3", "  Yaması yeni yayımlanan: 1",
        "", "Sunucular", "  Hâlâ açık: 40", "  Yeni: 0", "  Kapanan: 0",
        "", "Panel: https://scanner.internal/"]
    assert "Docker" not in result["teams"] and "Taranamadı" not in result["teams"]  # kapali kategori ve bos uyari yok


def test_digest_email_lists_critical_findings_then_every_scanned_source_per_category():
    """2026-12-09 kullanici istegi: ust bilgi (zaman, kapsam) -> KRITIK listesi (CVE - kaynak - CVSS - gecikme) ->
    Repolar / Sunucular / Docker basliklarinda taranan HER kaynak bir satir (hala acik / yeni / kapanan) -> panel."""
    import datetime as dt

    from core.digest import DigestItem, _high_counts, build_digest

    now = dt.datetime(2026, 1, 10, 6, 0, tzinfo=dt.timezone.utc)

    def item(source, ids, cvss, days_left, *, kev=False, new=False):
        return DigestItem(source=source, ids=ids, package="p", version="1", where="-", fix_status="PATCH_AVAILABLE",
                          fix_version="2", cvss=cvss, kev=kev, first_seen=now, new=new, days_left=days_left)

    repos = {"open": [item(1, ["GHSA-x", "CVE-2026-1"], 9.8, -5, kev=True), item(1, ["GHSA-y"], 7.5, 9, new=True),
                      item(2, ["CVE-2026-2"], 7.2, 1)],
             "closed": [item(2, ["CVE-2026-9"], 8.0, None)], "stale": []}
    servers = {"open": [item(7, ["CVE-2026-3"], 9.1, 2), item(7, ["CVE-2026-4"], 8.8, -12)], "closed": [], "stale": []}
    images = {"open": [], "closed": [], "stale": []}
    counts = {"repos": _high_counts(repos), "servers": _high_counts(servers), "images": _high_counts(images),
              "items": {"repos": repos, "servers": servers, "images": images},
              "sources": {"repos": [{"id": 1, "name": "acme/pay", "last": now, "checked": True},
                                    {"id": 2, "name": "acme/web", "last": now, "checked": True},
                                    {"id": 3, "name": "acme/\n<script>x</script>", "last": None, "checked": False}],
                          "servers": [{"id": 7, "name": "db-01", "last": now, "checked": True}], "images": []},
              "names": {"repos": {1: "acme/pay", 2: "acme/web"}, "servers": {7: "db-01"}, "images": {}},
              "scanned": {"repos": {"scanned": 2, "total": 3, "last": now}, "servers": {"scanned": 1, "total": 1, "last": now},
                          "images": {"scanned": 0, "total": 0, "last": None}},
              "not_scanned": {}, "since": now - dt.timedelta(hours=24), "now": now, "scope": "patchable"}
    result = build_digest(counts, panel_url="https://secscan.corp.example", tz_name="Europe/Istanbul")
    assert result["subject"].startswith("[ACİL] 1 kritik açık")
    assert result["body"].splitlines() == [
        "StackGuard · Günlük güvenlik özeti",
        "10.01.2026 09:00 (Türkiye saati) · son 24 saat",
        "Kapsam: CVSS 7 ve üzeri, yaması yayımlanmış ya da KEV açıklar",
        "", "DURUM",
        "2 açık (1 kritik) hedef kapanma süresini geçti; en uzun gecikme 12 gün.",
        "2 açığın süresi 2 gün içinde doluyor.",
        "Açıkların hepsinin yaması var.",
        "Açık: 5 · Yeni: 1 · Kapanan: 1",
        "", "ACİL KAPATILMASI GEREKENLER",
        "CVE-2026-1 · acme/pay · CVSS 9.8, aktif istismar · yama: Var · 5 gün gecikti",
        "CVE-2026-4 · db-01 · CVSS 8.8 · yama: Var · 12 gün gecikti",
        "CVE-2026-3 · db-01 · CVSS 9.1 · yama: Var · 2 gün kaldı",
        "CVE-2026-2 · acme/web · CVSS 7.2 · yama: Var · 1 gün kaldı",
        "", "DİĞER AÇIKLAR",
        "GHSA-y · acme/pay · CVSS 7.5 · yama: Var · 9 gün kaldı",
        "", "REPOLAR · 2/3 kontrol edildi · son tarama 10.01.2026 09:00",
        "acme/pay: açık 2 (1 gecikmiş), yeni 1, kapanan 0",
        "acme/web: açık 1, yeni 0, kapanan 1",
        "acme/ <script>x</script>: açık 0, yeni 0, kapanan 0 – bu dönem taranmadı, temiz sayılmaz",
        "", "SUNUCULAR · 1/1 tarandı · son tarama 10.01.2026 09:00",
        "db-01: açık 2 (1 gecikmiş), yeni 0, kapanan 0",
        "", "DOCKER İMAJLARI · 0/0 tarandı",
        "Taramaya dahil kaynak yok.",
        "", "Panel: https://secscan.corp.example/",
        "Hedef kapanma süreleri: KEV 1 gün · CVSS 9+ 3 gün · CVSS 7+ 14 gün (ilk görülmeden itibaren)."]
    page = result["html"]
    assert "&lt;script&gt;x&lt;/script&gt;" in page and "<script>" not in page, "kaynak adi HTML'e kacislanarak girer"
    assert 'href="https://secscan.corp.example/"' in page and "Panelde aç" in page
    assert page.index("Acil kapatılması gerekenler") < page.index("Repolar") < page.index("Sunucular") < page.index(
        "Docker imajları")
    assert "5 gün gecikti" in page and "aktif istismar" in page
    assert page.index("Acil kapatılması") < page.index("Diğer açıklar") < page.index("GHSA-y")
    from tests.unit.test_email_html import assert_outlook_safe  # Word motoru (masaustu Outlook) kurallari

    assert_outlook_safe(page)
    assert "acme/pay" not in result["teams"] and "CVE-" not in result["teams"], "Teams metni isim icermez"

    body = build_digest(counts)["body"]
    assert "Panel linki ayarlanmadı (panel → Bildirim ayarları → Panel adresi)." in body


def test_digest_email_joins_equal_packages_with_the_same_cve_and_counts_each():
    import datetime as dt

    from core.digest import DigestItem, _high_counts, build_digest

    now = dt.datetime(2026, 1, 10, 6, 0, tzinfo=dt.timezone.utc)
    items = [DigestItem(source="sha256:abc", ids=["CVE-2024-37371"], package=p, version="1", where="debian",
                        fix_status="PATCH_AVAILABLE", fix_version="2", cvss=9.1, kev=False, first_seen=now,
                        days_left=-4) for p in ("libkrb5-3", "libk5crypto3", "libgssapi-krb5-2", "libkrb5support0")]
    images = {"open": items, "closed": [], "stale": []}
    counts = {"repos": None, "servers": None, "images": _high_counts(images), "items": {"images": images},
              "names": {"images": {"sha256:abc": "nginx:1.24 (abc)"}}, "not_scanned": {}, "now": now,
              "since": now - dt.timedelta(hours=24), "scope": "all"}
    lines = build_digest(counts)["body"].splitlines()
    assert [line for line in lines if "CVE-2024-37371" in line] == [
        "CVE-2024-37371 · nginx:1.24 (abc) (4 paket) · CVSS 9.1 · yama: Var · 4 gün gecikti"]
    assert counts["images"]["overdue"] == 4


def test_overdue_critical_findings_are_flagged_in_subject_and_on_top():
    """2026-12-08: kritik acigin uzun sure kapanmamasi vurgulanir -- konu satiri [ACIL], en ustte gecikme sayisi;
    gecikme yoksa konu sade kalir ("her gun acil" yazan rapor dikkat cekmez)."""
    import datetime as dt

    from core.digest import build_digest

    now = dt.datetime(2026, 1, 1, 6, 0, tzinfo=dt.timezone.utc)
    base = {"new": 0, "fix_published": 0, "closed": 1, "kev": 0, "due_soon": 0, "stale": 0}
    counts = {"repos": {**base, "open": 5, "critical": 3, "overdue": 2, "overdue_critical": 1, "max_overdue_days": 9},
              "images": None, "servers": {**base, "open": 1, "critical": 0, "overdue": 1, "overdue_critical": 0,
                                          "max_overdue_days": 4, "stale": 3, "due_soon": 1, "kev": 0},
              "not_scanned": {}, "since": now - dt.timedelta(hours=24), "now": now, "scope": "all",
              "sla_days": {"kev": 2}}
    result = build_digest(counts, tz_name="UTC")
    assert result["subject"] == "[ACİL] 1 kritik açık hedef kapanma süresini aştı – Günlük güvenlik özeti (2026-01-01)"
    lines = result["teams"].splitlines()
    top = lines.index("DİKKAT GEREKTİRENLER")
    assert top < lines.index("Repolar"), "aciliyet en ustte"
    assert lines[top + 1] == "  !! Hedef kapanma süresini aşan açık: 3, 1 tanesi kritik · en uzun gecikme: 9 gün"
    assert "  Süresi 2 gün içinde dolacak açık: 1" in lines and "  Kritik açık (CVSS 9+ ya da aktif istismar edilen): 3" in lines
    assert "KEV 2 gün · CVSS 9+ 3 gün" in result["teams"], "panel SLA ayari kullanilir"
    assert lines[lines.index("Repolar") + 2] == "  Hedef süresi geçmiş: 2"
    assert any(line.startswith("Taramadan çıkarılmış kaynaklarda kalan açık: 3") for line in lines)

    counts["repos"]["overdue_critical"] = 0
    assert build_digest(counts)["subject"].startswith("[DİKKAT] 3 açık hedef kapanma süresini aştı")
    for part in ("repos", "servers"):
        counts[part]["overdue"] = 0
    assert build_digest(counts)["subject"] == "Günlük güvenlik özeti (2026-01-01)"


def test_digest_items_carry_target_date_and_overdue_days_like_the_panel_sla():
    import datetime as dt
    from types import SimpleNamespace as F

    from core.digest import dedupe_items
    from core.sla import DEFAULT_SLA_DAYS

    today = dt.date(2026, 12, 8)
    since = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)

    def f(id_, vid, score, days_ago, kev=False):
        return F(id=id_, repo_id=1, lockfile_path="requirements.txt", ecosystem="PyPI", package_name=f"p{id_}",
                 version="1.0", canonical_vulnerability_id=vid, aliases=[], severity_cvss_score=score, kev=kev,
                 fix_status="PATCH_AVAILABLE", fix_version="1.1", resolved_at=None,
                 first_seen_at=dt.datetime.combine(today - dt.timedelta(days=days_ago), dt.time(9), dt.timezone.utc))

    items = {i.ids[0]: i for i in dedupe_items("repos", [f(1, "CVE-A", 9.8, 10), f(2, "CVE-B", 7.5, 13),
                                                          f(3, "CVE-C", 7.5, 2, kev=True)],
                                               since, set(), dict(DEFAULT_SLA_DAYS), today)}
    a, b, c = items["CVE-A"], items["CVE-B"], items["CVE-C"]
    assert a.critical and a.overdue and a.overdue_days == 7 and a.days_open == 10  # CVSS 9+: 3 gun
    assert not b.critical and not b.overdue and b.due_soon and b.days_left == 1  # CVSS 7+: 14 gun
    assert c.critical and c.overdue_days == 1, "KEV her zaman kritik, 1 gunluk hedef"
    assert dedupe_items("repos", [f(1, "CVE-A", 9.8, 10)], since, set())[0].days_left is None, "SLA verilmezse hesap yok"


def test_digest_excel_cells_are_text_not_formulas_and_urgency_is_readable():
    from types import SimpleNamespace as F

    from openpyxl import Workbook

    from core.digest_report import _fix, _ids, _put, _urgency, text

    ws = Workbook().active
    for col, value in enumerate(["=HYPERLINK(\"http://x\")", "+1+1", "-2", "@SUM(1)", "a\x00b\x1fc"], start=1):
        _put(ws, 1, col, value)
    assert [ws.cell(1, c).data_type for c in range(1, 5)] == ["s"] * 4, "kaynak metni formul olarak yazilmaz"
    assert ws.cell(1, 1).value == "=HYPERLINK(\"http://x\")" and ws.cell(1, 5).value == "a b c"
    assert text(None) == "-" and len(text("x" * 999)) == 300
    assert _urgency(F(days_left=-5, overdue=True, overdue_days=5, due_soon=False)) == "GECİKTİ · 5 gün"
    assert _urgency(F(days_left=1, overdue=False, overdue_days=0, due_soon=True)) == "Süre doluyor · 1 gün kaldı"
    assert _urgency(F(days_left=9, overdue=False, overdue_days=0, due_soon=False)) == "Süresi içinde · 9 gün kaldı"
    assert _ids(F(ids=["GHSA-a", "PYSEC-1", "CVE-2024-1"])) == ("CVE-2024-1", "GHSA-a, PYSEC-1")
    assert _ids(F(ids=["GHSA-b"])) == ("GHSA-b", "")
    assert _fix(F(fix_status="PATCH_AVAILABLE", fix_version="1.2.3")) == "1.2.3"
    assert _fix(F(fix_status="NO_FIX_YET", fix_version=None)) == "henüz yok"


def test_digest_counts_one_vulnerability_once_across_advisory_databases():
    import datetime as dt
    from types import SimpleNamespace as F

    from core.digest import dedupe_items

    since = dt.datetime(2026, 12, 5, tzinfo=dt.timezone.utc)

    def f(id_, vid, aliases, score=9.8, pkg="litellm", fix="NO_FIX_YET", fv=None, kev=False):
        return F(id=id_, repo_id=1, lockfile_path="requirements.txt", ecosystem="PyPI", package_name=pkg, version="1.0",
                 canonical_vulnerability_id=vid, aliases=aliases, severity_cvss_score=score, kev=kev, fix_status=fix,
                 fix_version=fv, first_seen_at=dt.datetime(2026, 12, 6), resolved_at=None)

    rows = [f(1, "GHSA-a", ["CVE-1", "PYSEC-1"], score=9.0), f(2, "PYSEC-1", ["CVE-1", "GHSA-a"], kev=True,
            fix="PATCH_AVAILABLE", fv="1.2"), f(3, "GHSA-b", ["CVE-2"]), f(4, "CVE-1", [], pkg="other")]
    items = dedupe_items("repos", rows, since, fix_ids={2})
    assert len(items) == 3, "GHSA-a ve PYSEC-1 ayni zafiyet (CVE-1): bir kez sayilir; baska paketteki CVE-1 ayri"
    merged = next(i for i in items if "GHSA-a" in i.ids)
    assert merged.ids[0] == "PYSEC-1" and set(merged.ids) == {"GHSA-a", "PYSEC-1", "CVE-1"}
    assert merged.kev and merged.cvss == 9.8 and merged.fix_version == "1.2" and merged.fix_published and merged.new
    # Bir Debian duyurusu (DSA) birden cok CVE'yi kapsar: ortak DSA kimligi FARKLI CVE'leri birlestirmez.
    dsa = [f(5, "CVE-7", ["DSA-1"], pkg="ffmpeg"), f(6, "CVE-8", ["DSA-1"], pkg="ffmpeg")]
    assert len(dedupe_items("repos", dsa, since, fix_ids=set())) == 2


def test_old_md_email_format_reads_as_digest_plus_list(monkeypatch):
    import core.settings_store as store

    monkeypatch.setattr(store, "get_setting", lambda session, key, default=None: {"scope": "all", "email_format": "md"})
    assert store.notification_rules(None)["email_format"] == "both"


def test_patchable_scope_filters_only_findings_without_a_patch():
    from core.notifications import SmtpSettings, TeamsSettings, wants_fix

    assert wants_fix("all", "NO_FIX_YET") and wants_fix("patchable", "PATCH_AVAILABLE")
    assert not wants_fix("patchable", "NO_FIX_YET") and not wants_fix("patchable", None)
    smtp = SmtpSettings(host="h", port=25, use_tls=False, from_address="a@b", scope="patchable")
    assert not smtp.wants_fix("FIX_UNKNOWN")
    # Aktif istismar edilen bulgu yamasi bilinmese de iki kanaldan da gecer.
    assert wants_fix("patchable", None, kev=True) and smtp.wants_fix("NO_FIX_YET", kev=True)
    assert TeamsSettings(webhook_url="u", events={}, scope="patchable").wants_fix("FIX_UNKNOWN", kev=True)
    assert TeamsSettings(webhook_url="u", events={}).wants_fix("NO_FIX_YET")


def test_digest_email_says_which_findings_have_a_patch():
    """2026-12-15 kullanici istegi: maili okuyan paneldeki "yalniz yamali / hepsi" ayarini bilmeyebilir."""
    import datetime as dt

    from core.digest import DigestItem, _high_counts, build_digest

    now = dt.datetime(2026, 1, 10, 6, 0, tzinfo=dt.timezone.utc)

    def mail(*specs):
        items = [DigestItem(source=1, ids=[cve], package=f"p{n}", version="1", where="-", fix_status=fix, fix_version=None,
                            cvss=9.1, kev=False, first_seen=now, days_left=1) for n, (cve, fix) in enumerate(specs)]
        repos = {"open": items, "closed": [], "stale": []}
        return build_digest({"repos": _high_counts(repos), "images": None, "servers": None, "items": {"repos": repos},
                             "names": {"repos": {1: "acme/pay"}}, "not_scanned": {}, "now": now,
                             "since": now - dt.timedelta(hours=24), "scope": "all"})

    mixed = mail(("CVE-2026-1", "PATCH_AVAILABLE"), ("CVE-2026-2", "NO_FIX_YET"), ("CVE-2026-3", "WONT_FIX"),
                 ("CVE-2026-4", "FIX_UNKNOWN"), ("CVE-2026-5", "NO_FIX_YET"), ("CVE-2026-5", "PATCH_AVAILABLE"))
    words = [(line.split(" · ")[0], line.split(" · ")[3]) for line in mixed["body"].splitlines() if line.startswith("CVE-")]
    assert sorted(words) == [("CVE-2026-1", "yama: Var"), ("CVE-2026-2", "yama: Yok"), ("CVE-2026-3", "yama: Yok"),
                             ("CVE-2026-4", "yama: Belirsiz"), ("CVE-2026-5", "yama: Var"), ("CVE-2026-5", "yama: Yok")]
    assert "2 açığın yaması var, 4 açık için bilinen yama yok." in mixed["body"] and "2 açığın yaması var" in mixed["html"]
    assert "Açıkların hiçbiri için bilinen yama yok." in mail(("CVE-2026-2", "NO_FIX_YET"))["body"]
    blocked = mail(("CVE-2026-6", "CONSTRAINT_BLOCKED"), ("CVE-2026-7", "WORKAROUND"))["body"]
    assert blocked.count("yama: Yok") == 1 and blocked.count("yama: Var") == 1
    assert "1 açığın yaması var, 1 açık için bilinen yama yok." in blocked
    assert "yaması var" not in mail()["body"], "acik yoksa yama cumlesi de yok"


def test_patch_blocked_by_a_version_constraint_is_var_in_rows_summary_and_alerts():
    """A published patch is never "Yok": the rows of both tables, the summary line and the alerts agree."""
    import datetime as dt

    from core.digest import DigestItem, _high_counts, build_digest
    from core.infra_notifications import _severity, sca_email_html, sca_email_text
    from core.models import Finding

    now = dt.datetime(2026, 1, 10, 6, 0, tzinfo=dt.timezone.utc)
    items = [DigestItem(source=1, ids=[f"CVE-2026-{n}"], package="p", version="1", where="-", fix_status=fix, fix_version=None,
                        cvss=8.1, kev=False, first_seen=now, days_left=days)
             for n, (fix, days) in enumerate((("CONSTRAINT_BLOCKED", 1), ("CONSTRAINT_BLOCKED", 9), ("NO_FIX_YET", 9)))]
    repos = {"open": items, "closed": [], "stale": []}
    mail = build_digest({"repos": _high_counts(repos), "images": None, "servers": None, "items": {"repos": repos},
                         "names": {"repos": {1: "acme/pay"}}, "not_scanned": {}, "now": now,
                         "since": now - dt.timedelta(hours=24), "scope": "all"})
    assert "DİĞER AÇIKLAR" in mail["body"], "one blocked item in each table"
    assert mail["body"].count("yama: Var") == 2 and mail["body"].count("yama: Yok") == 1
    assert mail["html"].count(">Var</b>") == 2 and mail["html"].count(">Yok</b>") == 1
    for part in ("body", "html"):
        assert "2 açığın yaması var, 1 açık için bilinen yama yok." in mail[part]

    finding = Finding(id=7, repo_id=1, lockfile_path="package-lock.json", ecosystem="npm", purl="pkg:npm/x@1", package_name="x",
                      version="1", canonical_vulnerability_id="CVE-2026-9", aliases=[], severity_cvss_score=9.8, kev=False,
                      fix_status="CONSTRAINT_BLOCKED", first_seen_at=now)
    assert "Yama: Var" in sca_email_text(finding, "acme/pay", None)[1]
    assert ">Var</b>" in sca_email_html(finding, "acme/pay", None)
    assert _severity(finding).endswith("yama: Var")


def test_overdue_card_is_red_above_zero_and_neutral_at_zero():
    """2026-12-15 kullanici sorusu: yesil 0, hep yesil olan "Kapanan"in yaninda basari sayisi gibi okunuyordu."""
    import datetime as dt

    from core import email_html as eh
    from core.digest import build_digest

    now = dt.datetime(2026, 1, 1, 6, 0, tzinfo=dt.timezone.utc)

    def card(overdue, label):
        part = {"open": 4, "new": 0, "closed": 0, "fix_published": 0, "overdue": overdue, "max_overdue_days": overdue}
        page = build_digest({"repos": part, "images": None, "servers": None, "not_scanned": {}, "now": now,
                             "since": now - dt.timedelta(hours=24), "scope": "all"})["html"]
        cell = page[:page.index(f">{label}</span></td>")].rsplit("<td ", 1)[1]
        return re.search(r'bgcolor="([^"]+)"', cell).group(1), re.search(r"font-weight:700;color:([^;]+);", cell).group(1)

    c = eh.C
    assert card(2, "Süresi geçmiş") == (c["red_bg"], c["red"])
    assert card(0, "Süresi geçmiş") == (c["head"], c["text"]) == card(0, "Yeni")
    assert card(2, "Kapanan") == card(0, "Kapanan") == (c["green_bg"], c["green"])


def test_a_package_name_cut_for_length_ends_with_an_ellipsis_and_stays_within_the_limit():
    from core.digest import plain

    cut = plain("x" * 200, 80)
    assert len(cut) == 80 and cut.endswith("…")
    assert plain("short", 80) == "short" and plain(None) == "-"
