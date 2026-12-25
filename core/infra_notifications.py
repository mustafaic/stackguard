"""A4: imaj/sunucu olaylari icin bildirimler (mevcut iletisim modeli, master_prompt.md 6).

Olaylar:
  * critical_infra_finding: baseline OLMAYAN, acik, KEV'de olan ya da CVSS >= 9 yeni imaj/sunucu bulgusu
    (veya sonradan KEV'e giren). TEK konsolide mesaj (ayni zafiyet 30 sunucuda 30 e-posta olmaz).
  * host_key_mismatch: pinli host anahtari uyusmuyor (olasi MITM) -- sunucu basina gunde bir.

Icerik: e-posta (kurum ici SMTP) varlik/paket/zafiyet adlarini tasir; Teams'e (dis hizmet) YALNIZ sayi ve
panel baglantisi gider (docs/THREAT_MODEL.md 9). Her oge (kanal, alici) basina bir kez gonderilir; gonderim
basarisizsa kayit geri alinir ve sonraki turda yeniden denenir (sessiz kayip yok)."""

from __future__ import annotations

import datetime as dt
import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.access import AccessScope, FULL_ACCESS, KIND_HOST, KIND_IMAGE, KIND_REPO, recipients_for
from core.digest import PATCH_COLORS, fmt_time, patch_word, tz_label
from core.models import (
    Finding, FindingEvent, Host, HostFinding, HostFindingEvent, ImageFinding, ImageFindingEvent, ImageInstance,
    NotificationLog, Repository,
)
from core import email_html as eh
from core.settings_store import kev_alert_cutoff, notification_rules
from core.notifications import (
    CHANNEL_EMAIL, CHANNEL_TEAMS, EVENT_CRITICAL_SCA_FINDING, TEAMS_RECIPIENT, SmtpSettings, TeamsSettings,
    build_minimal_teams_text, record_and_maybe_send, record_and_maybe_send_teams, send_email, send_teams_message,
)

LOG = logging.getLogger(__name__)

EVENT_CRITICAL_INFRA_FINDING = "critical_infra_finding"
EVENT_HOST_KEY_MISMATCH = "host_key_mismatch"
CRITICAL_CVSS = 9.0  # varsayilan; gercek esik Bildirim ayarlarindan (core/settings_store.py notification_rules)
WINDOW_HOURS = 48
MAX_ITEMS_PER_RUN = 5000  # guvenlik siniri; 48 saatlik pencere icin cok yuksek
MAX_LINES = 50
_OPEN = ("OPEN", "IN_PROGRESS", "REOPENED")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass
class Item:
    key: str  # NotificationLog.dedup_key
    line: str  # yalniz e-postada kullanilir
    # "Yalniz yamasi yayimlanmislar" kapsami (Bildirimler sayfasi) kanal basina bu alana bakar; None = yama
    # kavrami yok (ör. host anahtari uyusmazligi) -> her zaman gonderilir.
    fix_status: Optional[str] = None
    # Kaynak (core/access.py): kaynak sahipleri yalniz kendi kaynaklarinin ogelerini alir. None = yalniz genel alicilar.
    kind: Optional[str] = None
    resource: Any = None
    kev: bool = False  # aktif istismar nedeniyle yama filtresinden muaf
    deployments: Sequence[tuple[int, str]] = ()


def _clean(value: Any, limit: int = 120) -> str:
    """Sunucu/imaj kaynakli metin GUVENILMEYEN: e-posta govdesine satir/baslik enjekte edemez."""
    return _CTRL_RE.sub(" ", str(value if value is not None else "")).strip()[:limit]


def _critical_clause(session: Session, model: Any) -> Any:
    """Anlik bildirim kosulu: CVSS >= esik (Bildirim ayarlari, varsayilan 9) ya da (acik ise) KEV listesinde."""
    rules = notification_rules(session)
    by_score = model.severity_cvss_score >= rules["critical_min_cvss"]
    return or_(model.kev.is_(True), by_score) if rules["kev_always"] else by_score


def _recent_event(model: Any, events: Any, event_type: str, since: dt.datetime) -> Any:
    return model.id.in_(select(events.finding_id).where(events.event_type == event_type, events.created_at >= since))


def _kev_since(model: Any, events: Any, since: dt.datetime, cutoff: dt.datetime) -> Any:
    return and_(model.kev.is_(True), _recent_event(model, events, "KEV_ADDED", max(since, cutoff)))


def _critical_rows(session: Session, model: Any, event_model: Any, since: dt.datetime,
                   cutoff: Optional[dt.datetime] = None) -> List[tuple[Any, bool]]:
    cutoff = cutoff or kev_alert_cutoff(session)
    kev_added = _kev_since(model, event_model, since, cutoff)
    fix_available = _recent_event(model, event_model, "FIX_AVAILABLE", since)
    bypass_patch = and_(model.kev.is_(True), or_(model.first_seen_at >= cutoff, kev_added))
    return list(session.execute(
        select(model, bypass_patch).where(
            model.lifecycle_status.in_(_OPEN), model.baseline.is_(False),
            _critical_clause(session, model),
            or_(model.first_seen_at >= since, fix_available, kev_added),
        ).order_by(model.kev.desc(), model.severity_cvss_score.desc().nullslast(), model.id).limit(MAX_ITEMS_PER_RUN)
    ).all())


def _severity(f: Any) -> str:
    score = f"CVSS {float(f.severity_cvss_score):.1f}" if f.severity_cvss_score is not None else "CVSS yok"
    score = f"{score}, KEV" if f.kev else score
    return f"{score}, yama: {patch_word(f.fix_status)}"


def critical_items(session: Session, since: dt.datetime) -> List[Item]:
    items: List[Item] = []
    cutoff = kev_alert_cutoff(session)
    host_rows = _critical_rows(session, HostFinding, HostFindingEvent, since, cutoff)
    hosts = {h.id: h for h in session.execute(select(Host.id, Host.hostname, Host.environment)
             .where(Host.id.in_({f.host_id for f, _ in host_rows})))} \
        if host_rows else {}
    for f, bypass_patch in host_rows:
        host = hosts.get(f.host_id)
        where = f"{host.hostname} ({host.environment})" if host else f"host {f.host_id}"
        items.append(Item(
            f"infra:host:{f.id}",
            f"[sunucu] {_clean(where)}: {_clean(f.canonical_vulnerability_id)} {_clean(f.source_package)} "
            f"{_clean(f.version)} ({_severity(f)})", f.fix_status, KIND_HOST, f.host_id, bypass_patch))
    image_rows = _critical_rows(session, ImageFinding, ImageFindingEvent, since, cutoff)
    running: Dict[str, List[tuple[int, str]]] = {}
    if image_rows:
        for digest, host_id, hostname, container in session.execute(
            select(ImageInstance.platform_digest, ImageInstance.host_id, Host.hostname, ImageInstance.container_name)
            .join(Host, Host.id == ImageInstance.host_id)
            .where(ImageInstance.platform_digest.in_({f.image_digest for f, _ in image_rows}), ImageInstance.running.is_(True))
            .order_by(Host.hostname, ImageInstance.container_name)
        ).all():
            running.setdefault(digest, []).append((host_id, f"{hostname}/{container}"))
    for f, bypass_patch in image_rows:
        items.append(Item(
            f"infra:image:{f.id}",
            f"[imaj] {_clean(f.image_digest, 19)}: {_clean(f.canonical_vulnerability_id)} "
            f"{_clean(f.package_name)} {_clean(f.version)} ({_severity(f)})", f.fix_status, KIND_IMAGE, f.image_digest,
            bypass_patch, running.get(f.image_digest) or ()))
    return items


def _item_line(item: Item, scope: AccessScope) -> str:
    if item.kind != KIND_IMAGE:
        return item.line
    places = [name for host_id, name in item.deployments if scope.can_host(host_id)]
    if not places:
        return item.line if not scope.unrestricted else f"{item.line} · çalışan container yok"
    extra = f" +{len(places) - 3}" if len(places) > 3 else ""
    return f"{item.line} · çalışan: {_clean(', '.join(places[:3]) + extra, 300)}"


def host_key_items(session: Session) -> List[Item]:
    rows = session.execute(
        select(Host).where(Host.enabled.is_(True), Host.last_collect_error == "host_key_mismatch").order_by(Host.id)
    ).scalars().all()
    return [Item(
        f"hostkey:{h.id}:{(h.last_collect_at or dt.datetime.now(dt.timezone.utc)).date().isoformat()}",
        f"{_clean(h.hostname)} ({h.environment}, {_clean(h.ip, 64)}): host anahtarı pinli anahtarla uyuşmuyor",
        kind=KIND_HOST, resource=h.id,
    ) for h in rows]


def _link(panel_base_url: Optional[str], path: str) -> str:
    return f"{panel_base_url.rstrip('/')}{path}" if panel_base_url else path


_TEXTS: Dict[str, tuple] = {
    # olay: (konu, e-posta girisi, Teams basligi, panel yolu)
    EVENT_CRITICAL_INFRA_FINDING: (
        "[Kritik] Altyapıda {n} yeni kritik bulgu", "Yeni kritik/KEV imaj ve sunucu bulguları:",
        "Kritik altyapı bulgusu", "/infra"),
    EVENT_HOST_KEY_MISMATCH: (
        "[Güvenlik] {n} sunucuda host anahtarı uyuşmuyor",
        "Bağlantı kurulmadı. Yeniden kurulum değilse olası araya girme (MITM); parmak izini sunucu konsolundan doğrulayın.",
        "Host anahtarı uyuşmazlığı", "/infra/servers"),
}


def _claim(session: Session, event_type: str, items: Sequence[Item], channel: str, recipient: str, subject: str) -> List[Item]:
    done = set(session.execute(
        select(NotificationLog.dedup_key).where(
            NotificationLog.channel == channel, NotificationLog.recipient == recipient,
            NotificationLog.dedup_key.in_([i.key for i in items]))
    ).scalars().all())  # her turda binlerce bos INSERT denemesi yapilmasin
    fresh = []
    for item in (i for i in items if i.key not in done):
        result = session.execute(
            pg_insert(NotificationLog)
            .values(event_type=event_type, dedup_key=item.key, channel=channel, recipient=recipient, subject=subject[:300])
            .on_conflict_do_nothing(index_elements=["dedup_key", "channel", "recipient"])
            .returning(NotificationLog.id)
        )
        if result.first() is not None:
            fresh.append(item)
    return fresh


def _deliver(session: Session, event_type: str, items: Sequence[Item], channel: str, recipient: str,
             send: Callable[[List[Item]], None]) -> int:
    """Kayit + gonderim tek SAVEPOINT: gonderim hatasinda kayit geri alinir (sonraki turda yeniden denenir)."""
    savepoint = session.begin_nested()
    fresh = _claim(session, event_type, items, channel, recipient, _TEXTS[event_type][2])
    if not fresh:
        savepoint.rollback()
        return 0
    try:
        send(fresh)
    except Exception:  # noqa: BLE001 -- bir kanal/alici hatasi digerlerini durdurmamali
        savepoint.rollback()
        LOG.exception("Altyapi bildirimi gonderilemedi: event=%s channel=%s oge=%d", event_type, channel, len(fresh))
        return 0
    savepoint.commit()
    return len(fresh)


def _for_channel(items: Sequence[Item], channel_settings: Any) -> List[Item]:
    """Kanalin kapsamina (hepsi / yalniz yamali) uymayan oge o kanala GONDERILMEZ ve kaydedilmez -- yama
    sonradan cikinca (FIX_AVAILABLE) ayni oge yeniden aday olur."""
    return [i for i in items if i.fix_status is None or channel_settings.wants_fix(i.fix_status, i.kev)]


def send_batch(
    session: Session, event_type: str, items: Sequence[Item], smtp: Optional[SmtpSettings], recipients: Sequence[str],
    teams: Optional[TeamsSettings], panel_base_url: Optional[str] = None, *, tz_name: str = "UTC",
    now: Optional[dt.datetime] = None,
) -> Dict[str, int]:
    sent = {"email": 0, "teams": 0}
    if not items:
        return sent
    subject, intro, teams_title, path = _TEXTS[event_type]
    link = _link(panel_base_url, path)
    stamp = f"{fmt_time(now or dt.datetime.now(dt.timezone.utc), tz_name)} ({tz_label(tz_name)})"

    def email(recipient: str, scope: AccessScope = FULL_ACCESS) -> Callable[[List[Item]], None]:
        def run(fresh: List[Item]) -> None:
            shown = [_item_line(i, scope) for i in fresh[:MAX_LINES]]
            more = max(len(fresh) - MAX_LINES, 0)
            lines = shown + ([f"... ve {more} kayıt daha (panelde)."] if more else [])
            body = "\n".join([intro, f"Bildirim zamanı: {stamp} · son {WINDOW_HOURS} saatte tespit edilenler.", "",
                              *lines, "", f"Panel: {link}"])
            subj = subject.format(n=len(fresh))
            page = _batch_email_html(subj, intro, stamp, WINDOW_HOURS, shown, more, link)
            send_email(smtp, recipient, subj, body, html=page)

        return run

    if smtp is not None and smtp.wants(event_type):
        email_items = _for_channel(items, smtp)
        if email_items:
            general = list(recipients)
            for recipient in general:
                sent["email"] += _deliver(session, event_type, email_items, CHANNEL_EMAIL, recipient, email(recipient))
            # Kaynak sahipleri: yalniz kendi kaynaklarinin ogeleri (genel listede olan adres zaten hepsini aldi).
            for owner in getattr(recipients, "owners", ()):
                if owner.email in general or not owner.wants(event_type):
                    continue
                own = [i for i in email_items if i.kind is not None and owner.scope.allows(i.kind, i.resource)]
                if own:
                    sent["email"] += _deliver(session, event_type, own, CHANNEL_EMAIL, owner.email, email(owner.email, owner.scope))
    if teams is not None and teams.webhook_url and teams.events.get(event_type, False):
        def post(fresh: List[Item]) -> None:  # DIS HIZMET: varlik/paket/CVE adi YOK
            send_teams_message(teams.webhook_url, teams_title,
                               f"{len(fresh)} yeni kayıt ({stamp}). Ayrıntılar panelde: {link}")

        teams_items = _for_channel(items, teams)
        if teams_items:
            sent["teams"] += _deliver(session, event_type, teams_items, CHANNEL_TEAMS, TEAMS_RECIPIENT, post)
    return sent


def notify_infra(
    session: Session, smtp: Optional[SmtpSettings], recipients: Sequence[str], teams: Optional[TeamsSettings],
    panel_base_url: Optional[str] = None, now: Optional[dt.datetime] = None, *, tz_name: str = "UTC",
) -> Dict[str, Dict[str, int]]:
    if not (smtp and recipients) and not teams:
        return {}
    now = now or dt.datetime.now(dt.timezone.utc)
    return {
        EVENT_CRITICAL_INFRA_FINDING: send_batch(
            session, EVENT_CRITICAL_INFRA_FINDING, critical_items(session, now - dt.timedelta(hours=WINDOW_HOURS)),
            smtp, recipients, teams, panel_base_url, tz_name=tz_name, now=now),
        EVENT_HOST_KEY_MISMATCH: send_batch(
            session, EVENT_HOST_KEY_MISMATCH, host_key_items(session), smtp, recipients, teams, panel_base_url,
            tz_name=tz_name, now=now),
    }


def sca_email_text(finding: Finding, repo_name: Optional[str], panel_base_url: Optional[str], *,
                   tz_name: str = "UTC", fix_published: bool = False, kev_added: bool = False) -> tuple:
    """Kritik repo bulgusu e-postasi (konu, govde). Kurum ici SMTP: repo/paket/CVE adi icerebilir."""
    cvss = float(finding.severity_cvss_score) if finding.severity_cvss_score is not None else None
    fix = patch_word(finding.fix_status)
    prefix = "[Kritik][Yama yayımlandı]" if fix_published else "[Kritik][KEV]" if kev_added else "[Kritik]"
    subject = f"{prefix} {_clean(finding.package_name)} {_clean(finding.version)} -- {_clean(finding.canonical_vulnerability_id)}"
    lines = [
        _sca_title(fix_published, kev_added) + ".",
        f"Tespit zamanı: {fmt_time(finding.first_seen_at, tz_name)} ({tz_label(tz_name)})",
        "",
        f"Repo: {_clean(repo_name) if repo_name else finding.repo_id}",
        f"Dosya: {_clean(finding.lockfile_path, 300)}",
        f"Paket: {_clean(finding.package_name)}@{_clean(finding.version)}",
        f"Zafiyet: {_clean(finding.canonical_vulnerability_id)}",
        f"CVSS: {cvss if cvss is not None else '-'}{' · KEV (aktif sömürülüyor)' if finding.kev else ''}",
        f"Yama: {fix}",
    ]
    if panel_base_url:
        lines += ["", f"Panel: {_link(panel_base_url, f'/findings/{finding.id}')}"]
    return subject, "\n".join(lines)


def _sca_title(fix_published: bool, kev_added: bool) -> str:
    if fix_published:
        return "Yaması yeni yayımlanan kritik repo bulgusu"
    if kev_added:
        return "Aktif istismar listesine yeni eklenen repo bulgusu"
    return "Yeni kritik repo bulgusu"


def sca_email_html(finding: Finding, repo_name: Optional[str], panel_base_url: Optional[str], *,
                   tz_name: str = "UTC", fix_published: bool = False, kev_added: bool = False) -> str:
    """`sca_email_text`'in HTML esi (Outlook dahil; bkz. core/email_html.py). Ayni alanlar, ayni metinler."""
    cvss = float(finding.severity_cvss_score) if finding.severity_cvss_score is not None else None
    c = eh.C
    score = eh.esc(f"{cvss:.1f}" if cvss is not None else "-")
    if finding.kev:
        score += " " + eh.pill("KEV · aktif sömürülüyor", c["red"], c["red_bg"])
    word = patch_word(finding.fix_status)
    fix = f'<b style="color:{PATCH_COLORS[word]};">{word}</b>'
    title = _sca_title(fix_published, kev_added)
    when = f"{fmt_time(finding.first_seen_at, tz_name)} ({tz_label(tz_name)})"
    rows = [
        eh.row(eh.muted(f"Tespit zamanı: {eh.esc(when)}", 13), pad="0 0 10px 0"),
        eh.kv_table([
            ("Repo", f"<b>{eh.esc(_clean(repo_name) if repo_name else finding.repo_id)}</b>"),
            ("Dosya", eh.esc(_clean(finding.lockfile_path, 300))),
            ("Paket", eh.esc(f"{_clean(finding.package_name)}@{_clean(finding.version)}")),
            ("Zafiyet", f"<b>{eh.esc(_clean(finding.canonical_vulnerability_id))}</b>"),
            ("CVSS", score),
            ("Yama", fix),
        ]),
        *eh.footer_rows(link=_link(panel_base_url, f"/findings/{finding.id}") if panel_base_url else None,
                        link_label="Panelde aç", notes=[]),
    ]
    return eh.document(rows, title=title, preheader=f"{_clean(finding.package_name)} · {_clean(finding.canonical_vulnerability_id)}",
                       header_title=title)


def _batch_email_html(subject: str, intro: str, stamp: str, window: int, lines: List[str], more: int, link: str) -> str:
    """Konsolide altyapi bildirimi (kritik imaj/sunucu bulgulari, host anahtari uyusmazligi): her satir bir kayit."""
    c = eh.C
    table = []
    for line in lines:
        kind, _sep, rest = line.partition("] ") if line.startswith("[") else ("", "", line)
        label = kind.lstrip("[")
        shown = rest if label else line
        pill = eh.pill(label, c["blue"], c["blue_bg"]) + " " if label else ""
        table.append([f"{pill}{eh.esc(shown)}"])
    rows = [
        eh.row(eh.esc(intro), pad="0 0 4px 0"),
        eh.row(eh.muted(f"Bildirim zamanı: {eh.esc(stamp)} · son {window} saatte tespit edilenler.", 13), pad="0 0 12px 0"),
        eh.data_table((("Kayıt", 100, "left"),), table),
    ]
    if more:
        rows.append(eh.row(eh.muted(f"… ve {more} kayıt daha (panelde).", 13), pad="6px 0 0 0"))
    rows += eh.footer_rows(link=link, link_label="Panelde aç", notes=[])
    title = subject
    return eh.document(rows, title=title, preheader=intro, header_title=title)


def notify_sca_fix_published(
    session: Session, smtp: Optional[SmtpSettings], recipients: Sequence[str], teams: Optional[TeamsSettings],
    panel_base_url: Optional[str] = None, now: Optional[dt.datetime] = None, *, tz_name: str = "UTC",
) -> int:
    """Send recent fix and post-activation KEV events using the initial alert's recipient key."""
    if not (smtp and recipients) and not teams:
        return 0
    now = now or dt.datetime.now(dt.timezone.utc)
    since = now - dt.timedelta(hours=WINDOW_HOURS)
    fixed = and_(Finding.fix_status == "PATCH_AVAILABLE", _recent_event(Finding, FindingEvent, "FIX_AVAILABLE", since))
    kev_added = _kev_since(Finding, FindingEvent, since, kev_alert_cutoff(session))
    rows = session.execute(
        select(Finding, fixed).where(
            Finding.lifecycle_status.in_(_OPEN), Finding.baseline.is_(False), _critical_clause(session, Finding),
            or_(fixed, kev_added),
        ).order_by(Finding.id).limit(MAX_ITEMS_PER_RUN)
    ).all()
    if not rows:
        return 0
    names = {r.github_repo_id: r.full_name for r in session.execute(
        select(Repository).where(Repository.github_repo_id.in_({f.repo_id for f, _ in rows}))).scalars()}
    sent = 0
    for finding, fix_published in rows:
        if smtp and recipients and smtp.wants_fix(finding.fix_status, finding.kev):
            subject, body = sca_email_text(finding, names.get(finding.repo_id), panel_base_url, tz_name=tz_name,
                                           fix_published=fix_published, kev_added=not fix_published)
            sent += record_and_maybe_send(
                session, event_type=EVENT_CRITICAL_SCA_FINDING, dedup_key=f"finding:{finding.id}", channel=CHANNEL_EMAIL,
                recipients=recipients_for(recipients, KIND_REPO, finding.repo_id, EVENT_CRITICAL_SCA_FINDING),
                subject=subject, body=body,
                smtp_settings=smtp,
                html=sca_email_html(finding, names.get(finding.repo_id), panel_base_url, tz_name=tz_name,
                                    fix_published=fix_published, kev_added=not fix_published))
        if teams and teams.wants_fix(finding.fix_status, finding.kev):
            text = build_minimal_teams_text(EVENT_CRITICAL_SCA_FINDING, panel_base_url=panel_base_url)
            sent += record_and_maybe_send_teams(
                session, event_type=EVENT_CRITICAL_SCA_FINDING, dedup_key=f"finding:{finding.id}",
                title=text["title"], text=text["text"], teams_settings=teams)
    return sent
