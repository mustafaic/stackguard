"""Bulgu listelerinde kaynak secimi (2026-12-11 kullanici istegi: "x reposuna / imajina / sunucusuna ait tum
bulgulari gorebilmeliyim"). Her liste kendi kaynak turunu secer: repo bulgulari -> repo, imaj bulgulari -> imaj
adi (tum surumleri / digest'leri), sunucu bulgulari -> sunucu. Secenekler yalniz kullanicinin kapsamindaki
kaynaklardir (core/access.py); kapsam disi bir deger URL'den verilse de yok sayilir (app/list_filters.py)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Set, Tuple

from sqlalchemy import false, select
from sqlalchemy.orm import Session as DbSession

from app.i18n import N_
from app.list_filters import SourceFilter
from core.access import AccessScope, image_name_index
from core.models import Host, Image, Repository


def repo_source(db: DbSession, scope: AccessScope, value: str) -> SourceFilter:
    rows = db.execute(
        select(Repository.github_repo_id, Repository.full_name).where(scope.clause(Repository)).order_by(Repository.full_name)
    ).all()
    return SourceFilter("repo", N_("Repo"), (value or "").strip(), [(str(rid), name) for rid, name in rows])


def host_source(db: DbSession, scope: AccessScope, value: str) -> SourceFilter:
    rows = db.execute(
        select(Host.id, Host.hostname, Host.environment).where(scope.clause(Host)).order_by(Host.hostname)
    ).all()
    return SourceFilter("host", N_("Sunucu"), (value or "").strip(),
                        [(str(hid), f"{name} ({env})" if env else name) for hid, name, env in rows])


def image_names_in_scope(db: DbSession, scope: AccessScope) -> Dict[str, Set[str]]:
    """Kapsamdaki imaj adlari -> kapsamdaki digest'leri (yalniz panelde kaydi olan imajlar)."""
    known = set(db.scalars(select(Image.digest).where(scope.clause(Image))))
    if not known:
        return {}
    out: Dict[str, Set[str]] = {}
    for name, digests in image_name_index(db).items():
        mine = digests & known
        if mine:
            out[name] = mine
    return out


def image_source(db: DbSession, scope: AccessScope, value: str) -> Tuple[SourceFilter, Dict[str, Set[str]]]:
    names = image_names_in_scope(db, scope)
    return SourceFilter("image", N_("İmaj"), (value or "").strip(), [(n, n) for n in sorted(names)]), names


def source_clause(source: Optional[SourceFilter], column: Any, *, digests: Optional[Dict[str, Set[str]]] = None) -> Any:
    """Secili kaynak -> WHERE kosulu; secim yoksa None. Imaj icin `digests` (ad -> digest kumesi) verilir."""
    if source is None or not source.value:
        return None
    if digests is not None:
        wanted = digests.get(source.value) or set()
        return column.in_(sorted(wanted)) if wanted else false()
    try:
        return column == int(source.value)
    except ValueError:
        return false()
