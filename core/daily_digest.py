"""Shared window and mail format for digest delivery, preview and export."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, replace
from typing import Optional

from sqlalchemy.orm import Session

from core.access import AccessScope, FULL_ACCESS
from core.config import Settings
from core.digest import build_digest, digest_counts
from core.digest_report import digest_list_filename, digest_list_xlsx
from core.schedule import effective_digest_interval_hours
from core.settings_store import effective_panel_url, notification_rules


@dataclass(frozen=True)
class DigestOptions:
    now: dt.datetime
    since: dt.datetime
    images: bool
    servers: bool
    scope: str
    tz_name: str
    panel_url: Optional[str]
    attachment_name: Optional[str]

    def counts(self, session: Session, *, access: AccessScope = FULL_ACCESS) -> dict:
        return digest_counts(session, self.since, images=self.images, servers=self.servers, scope=self.scope,
                             now=self.now, tz_name=self.tz_name, access=access)

    def render(self, counts: dict, *, for_email: bool = True) -> dict:
        return build_digest(counts, panel_url=self.panel_url, tz_name=self.tz_name,
                            attachment_name=self.attachment_name if for_email else None)

    def with_format(self, email_format: Optional[str]) -> "DigestOptions":
        """Kisisel ozet bicimi (users.digest_format): "text" eksiz, "both" Excel ekli; None = yoneticinin kurali."""
        if email_format == "text":
            return replace(self, attachment_name=None)
        if email_format == "both" and self.attachment_name is None:
            return replace(self, attachment_name=digest_list_filename(self.now, self.tz_name))
        return self

    def attachments(self, session: Session, counts: dict) -> Optional[list[tuple[str, bytes]]]:
        if self.attachment_name is None:
            return None
        workbook = digest_list_xlsx(session, counts, tz_name=self.tz_name, panel_url=self.panel_url)
        return [(self.attachment_name, workbook)]


def make_digest_options(
    session: Session, config: Settings, now: dt.datetime, *, interval_hours: Optional[float] = None,
) -> DigestOptions:
    if not interval_hours:
        interval_hours = effective_digest_interval_hours(session, config)[0]
    rules = notification_rules(session)
    tz_name = config.display_timezone
    return DigestOptions(
        now=now,
        since=now - dt.timedelta(hours=interval_hours),
        images=config.image_scan_enabled or config.host_image_scan_enabled,
        servers=config.host_scan_enabled,
        scope=rules["scope"],
        tz_name=tz_name,
        panel_url=effective_panel_url(session, config.panel_base_url),
        attachment_name=digest_list_filename(now, tz_name) if rules["email_format"] == "both" else None,
    )
