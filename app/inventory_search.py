"""S6 / A2: "bu paket nerede kurulu?" -- saklanan envanterlerde (sunucu ve imaj SBOM'lari) paket adi aramasi.

Zafiyet verisinden BAGIMSIZDIR: yeni duyurulan bir zafiyet veritabanina girmeden once etkilenebilecek
varliklar, hostlara BAGLANMADAN bulunur. Surum karsilastirmasi YAPILMAZ (yalniz ad eslesir, surum gosterilir).
SBOM icerigi guvenilmeyen veridir: boyut siniri, alan tipi denetimi; sablonda autoescape."""

from __future__ import annotations

import gzip
import io
import json
import zlib
from typing import Any, Dict, Iterator, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.infra_queries import images_in_use, latest_host_scan_id
from core.access import AccessScope, FULL_ACCESS
from core.models import Host, HostScan, Image

MIN_QUERY = 2
MAX_MATCHES = 200
MAX_SBOM_BYTES = 40 * 1024 * 1024


def _components(blob: bytes) -> Optional[Iterator[Tuple[str, str, str]]]:
    """(paket, surum, kaynak paket) uretir; okunamayan / asiri buyuk envanter None."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(blob)) as handle:
            raw = handle.read(MAX_SBOM_BYTES + 1)
        if len(raw) > MAX_SBOM_BYTES:
            return None
        document = json.loads(raw.decode("utf-8"))
        components = document["components"]
        if not isinstance(components, list):
            return None
    except (OSError, EOFError, zlib.error, ValueError, KeyError, TypeError, RecursionError):
        return None

    def rows() -> Iterator[Tuple[str, str, str]]:
        for item in components:
            if not isinstance(item, dict) or item.get("type") != "library":
                continue
            name, version = item.get("name"), item.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            source = ""
            properties = item.get("properties")
            for prop in properties if isinstance(properties, list) else ():
                if isinstance(prop, dict) and prop.get("name") == "aquasecurity:trivy:SrcName":
                    source = str(prop.get("value") or "")
            yield name, version, source

    return rows()


def search_inventory(db: DbSession, query: str, scope: AccessScope = FULL_ACCESS) -> Optional[Dict[str, Any]]:
    """Sorgu cok kisaysa ya da bir zafiyet kimligiyse None."""
    term = query.strip().lower()
    if len(term) < MIN_QUERY or term.startswith(("cve-", "ghsa-", "dsa-", "usn-", "rhsa-", "go-", "pysec-", "mal-")):
        return None
    out: Dict[str, Any] = {
        "hosts": [], "images": [], "truncated": False, "unreadable": 0, "hosts_without_inventory": [],
        "host_count": 0, "image_count": 0,
    }

    def add(bucket: List[Dict[str, Any]], row: Dict[str, Any]) -> None:
        if len(bucket) >= MAX_MATCHES:
            out["truncated"] = True
        else:
            bucket.append(row)

    # Yalniz gorunen sunucularin son envanterini kucuk gruplarda oku.
    scan_id = latest_host_scan_id(HostScan.sbom_gz.is_not(None))
    hosts = (
        select(Host, HostScan.sbom_gz, HostScan.started_at, HostScan.third_party_packages)
        .outerjoin(HostScan, HostScan.id == scan_id).where(scope.clause(Host))
        .order_by(Host.hostname).execution_options(yield_per=16)
    )
    for host, blob, seen, third_party in db.execute(hosts):
        rows = _components(blob) if blob is not None else None
        if rows is None:
            out["hosts_without_inventory"].append(host)
            continue
        matched = False
        for name, version, source in rows:
            if term in name.lower() or term in source.lower():
                matched = True
                add(out["hosts"], {"host": host, "package": name, "version": version, "source": source,
                                   "third_party": False, "seen": seen})
        for item in third_party or []:
            name = str(item.get("name", "")) if isinstance(item, dict) else ""
            if term in name.lower():
                matched = True
                add(out["hosts"], {"host": host, "package": name, "version": str(item.get("version", "")), "source": "",
                                   "third_party": True, "seen": seen})
        out["host_count"] += matched

    images = (
        select(Image.digest, Image.sbom_gz).where(images_in_use(scope), Image.sbom_gz.is_not(None))
        .order_by(Image.digest).execution_options(yield_per=16)
    )
    for digest, blob in db.execute(images):
        rows = _components(blob)
        if rows is None:
            out["unreadable"] += 1
            continue
        matched = False
        for name, version, source in rows:
            if term in name.lower() or term in source.lower():
                matched = True
                add(out["images"], {"digest": digest, "package": name, "version": version, "source": source})
        out["image_count"] += matched
    return out
