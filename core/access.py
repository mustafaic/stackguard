"""Kaynak sahipligi ve erisim kapsami (2026-12-10 kullanici istegi).

Her calisanin sorumlu oldugu kaynaklar (repo, Docker imaji, sunucu) yonetici tarafindan kullaniciya atanir
(`resource_owners`). Yonetici her seyi gorur; goruntuleyici (viewer) YALNIZ sahibi oldugu kaynaklarin
verilerini gorur ve bildirimlerde yalniz bu kaynaklar icin dahil edilir.

Kaynak anahtarlari:
  * repo  : `repositories.github_repo_id` (metin olarak saklanir)
  * host  : `hosts.id` (metin olarak saklanir)
  * image : imaj ADI = `registry/depo` (etiket ve digest'siz). Digest her yeni build'de degisir; sahiplik
            ada baglanir, boylece yeni surum de ayni kisiye duser.

Imaj kapsami (digest kumesi) = sahip olunan imaj adlarinin guncel digest'leri + sahip olunan repolarin
Dockerfile/compose'unda gecen imajlar + sahip olunan sunucularda calisan container imajlari (repo/sunucu
sorumlusu oradaki imajdan da sorumludur).

Bu modul `app` ve `orchestrator` tarafindan ORTAK kullanilir (panel filtreleri ve bildirim alicilari ayni
kurali uygular)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Set

from sqlalchemy import delete, false, func, select, true
from sqlalchemy.orm import Session

from core.image_refs_parser import normalize_image_reference
from core.models import (
    Finding, Host, HostFinding, HostScan, Image, ImageFinding, ImageInstance, RepoImageRef, Repository,
    ResourceOwner, SecretFinding, User,
)

KIND_REPO = "repo"
KIND_IMAGE = "image"
KIND_HOST = "host"
KINDS = (KIND_REPO, KIND_IMAGE, KIND_HOST)
IMAGE_NAME_MAX = 500


def image_owner_name(ref: Optional[str]) -> Optional[str]:
    """Imaj referansi -> sahiplik anahtari `registry/depo` (etiket/digest atilir). Gecersizse None."""
    if not ref:
        return None
    parsed = normalize_image_reference(ref)
    if parsed is None:
        return None
    return f"{parsed.registry}/{parsed.repository}"[:IMAGE_NAME_MAX]


def _instance_name(inst: Any) -> Optional[str]:
    return image_owner_name(inst.registry_repo) or image_owner_name(inst.image_ref)


@dataclass(frozen=True)
class AccessScope:
    """`unrestricted` (yonetici) ise her sey; degilse yalniz kumelerdeki kaynaklar."""

    unrestricted: bool
    repo_ids: FrozenSet[int] = frozenset()
    host_ids: FrozenSet[int] = frozenset()
    image_digests: FrozenSet[str] = frozenset()
    image_names: FrozenSet[str] = frozenset()

    # ---- Python tarafi denetim ----------------------------------------------------------------------------
    def can_repo(self, repo_id: Any) -> bool:
        return self.unrestricted or repo_id in self.repo_ids

    def can_host(self, host_id: Any) -> bool:
        return self.unrestricted or host_id in self.host_ids

    def can_image(self, digest: Any) -> bool:
        return self.unrestricted or digest in self.image_digests

    def allows(self, kind: str, key: Any) -> bool:
        if kind == KIND_REPO:
            return self.can_repo(key)
        if kind == KIND_HOST:
            return self.can_host(key)
        if kind == KIND_IMAGE:
            return self.can_image(key)
        return self.unrestricted

    @property
    def empty(self) -> bool:
        return not self.unrestricted and not (self.repo_ids or self.host_ids or self.image_digests)

    # ---- SQL tarafi --------------------------------------------------------------------------------------
    def _in(self, column: Any, values: FrozenSet[Any]) -> Any:
        if self.unrestricted:
            return true()
        return column.in_(sorted(values)) if values else false()

    def repo_clause(self, column: Any) -> Any:
        return self._in(column, self.repo_ids)

    def host_clause(self, column: Any) -> Any:
        return self._in(column, self.host_ids)

    def image_clause(self, column: Any) -> Any:
        return self._in(column, self.image_digests)

    def clause(self, model: Any) -> Any:
        """Model -> o modelin kaynak kolonuna gore kapsam kosulu."""
        if model in (Finding, SecretFinding, RepoImageRef):
            return self.repo_clause(model.repo_id)
        if model is Repository:
            return self.repo_clause(Repository.github_repo_id)
        if model is ImageFinding:
            return self.image_clause(ImageFinding.image_digest)
        if model is Image:
            return self.image_clause(Image.digest)
        if model in (HostFinding, HostScan, ImageInstance):
            return self.host_clause(model.host_id)
        if model is Host:
            return self.host_clause(Host.id)
        raise ValueError(f"kapsam tanimsiz model: {model!r}")


FULL_ACCESS = AccessScope(unrestricted=True)


def owned_keys(session: Session, user_id: int) -> Dict[str, Set[str]]:
    out: Dict[str, Set[str]] = {kind: set() for kind in KINDS}
    for kind, key in session.execute(
        select(ResourceOwner.resource_type, ResourceOwner.resource_key).where(ResourceOwner.user_id == user_id)
    ).all():
        out.setdefault(kind, set()).add(key)
    return out


def _int_keys(keys: Iterable[str]) -> FrozenSet[int]:
    out = set()
    for key in keys:
        try:
            out.add(int(key))
        except (TypeError, ValueError):
            continue
    return frozenset(out)


def image_digests_for(session: Session, names: Iterable[str], repo_ids: Iterable[int],
                      host_ids: Iterable[int]) -> FrozenSet[str]:
    """Sahip olunan imaj adlari + repolarin referanslari + sunucularda calisanlar -> `images.digest` kumesi."""
    names, repo_ids, host_ids = set(names), set(repo_ids), set(host_ids)
    digests: Set[str] = set()
    if names or repo_ids:
        refs = select(RepoImageRef.repo_id, RepoImageRef.image_name, RepoImageRef.platform_digest,
                      RepoImageRef.digest).where(RepoImageRef.is_current.is_(True))
        if not names:
            refs = refs.where(RepoImageRef.repo_id.in_(repo_ids))
        for ref in session.execute(refs.distinct()):
            if ref.repo_id in repo_ids or (names and image_owner_name(ref.image_name) in names):
                digests.update(d for d in (ref.platform_digest, ref.digest) if d)
    if names or host_ids:
        instances = select(ImageInstance.host_id, ImageInstance.registry_repo, ImageInstance.image_ref,
                           ImageInstance.platform_digest, ImageInstance.held_digest)
        if not names:
            instances = instances.where(ImageInstance.host_id.in_(host_ids))
        for inst in session.execute(instances.distinct()):
            if inst.host_id in host_ids or (names and _instance_name(inst) in names):
                digests.update(d for d in (inst.platform_digest, inst.held_digest) if d)
    return frozenset(digests)


def image_name_index(session: Session) -> Dict[str, Set[str]]:
    """Imaj adi (`registry/depo`) -> bilinen digest'ler: repolardaki guncel referanslar + sunucularda calisanlar.
    Bulgu listelerindeki "Imaj" secimi ve Kaynaklarim sayfasi bir adin TUM surumlerini (digest'lerini) bununla bulur."""
    out: Dict[str, Set[str]] = {}
    refs = select(RepoImageRef.image_name, RepoImageRef.platform_digest, RepoImageRef.digest)
    for ref in session.execute(refs.where(RepoImageRef.is_current.is_(True)).distinct()):
        name = image_owner_name(ref.image_name)
        if name:
            out.setdefault(name, set()).update(d for d in (ref.platform_digest, ref.digest) if d)
    instances = select(ImageInstance.registry_repo, ImageInstance.image_ref, ImageInstance.platform_digest,
                       ImageInstance.held_digest)
    for inst in session.execute(instances.distinct()):
        name = _instance_name(inst)
        if name:
            out.setdefault(name, set()).update(d for d in (inst.platform_digest, inst.held_digest) if d)
    return out


def scope_for_user(session: Session, user: Optional[User]) -> AccessScope:
    """Yonetici: tam erisim. Goruntuleyici: yalniz atanan kaynaklar (atama yoksa hicbir sey)."""
    if user is None:
        return AccessScope(unrestricted=False)
    if user.role == "admin":
        return FULL_ACCESS
    keys = owned_keys(session, user.id)
    repo_ids = _int_keys(keys[KIND_REPO])
    host_ids = _int_keys(keys[KIND_HOST])
    names = frozenset(keys[KIND_IMAGE])
    return AccessScope(
        unrestricted=False, repo_ids=repo_ids, host_ids=host_ids, image_names=names,
        image_digests=image_digests_for(session, names, repo_ids, host_ids),
    )


# ---- atama ekrani icin secenekler -------------------------------------------------------------------------

def known_image_names(session: Session) -> List[str]:
    """Panelde secilebilecek imaj adlari: repolardaki guncel referanslar + sunucularda calisan container'lar."""
    names: Set[str] = set()
    for (image_name,) in session.execute(
        select(RepoImageRef.image_name).where(RepoImageRef.is_current.is_(True), RepoImageRef.image_name.is_not(None)).distinct()
    ).all():
        name = image_owner_name(image_name)
        if name:
            names.add(name)
    for inst in session.execute(select(ImageInstance.registry_repo, ImageInstance.image_ref).distinct()):
        name = _instance_name(inst)
        if name:
            names.add(name)
    return sorted(names)


def set_owned(session: Session, user_id: int, kind: str, keys: Iterable[str], *, created_by: Optional[int] = None) -> Dict[str, List[str]]:
    """`kind` icin kullanicinin sahiplik listesini `keys` ile DEGISTIRIR. Donen: {'added': [...], 'removed': [...]}."""
    if kind not in KINDS:
        raise ValueError(kind)
    wanted = {k.strip() for k in keys if k and k.strip()}
    current = {
        row.resource_key: row for row in session.execute(
            select(ResourceOwner).where(ResourceOwner.user_id == user_id, ResourceOwner.resource_type == kind)
        ).scalars()
    }
    added = sorted(wanted - set(current))
    removed = sorted(set(current) - wanted)
    for key in removed:
        session.delete(current[key])
    for key in added:
        session.add(ResourceOwner(user_id=user_id, resource_type=kind, resource_key=key, source="manual",
                                  created_by_user_id=created_by))
        if kind == KIND_REPO:
            # Elle atama kazanir: repodaki otomatik sahipler (baska kullanicilar) kaldirilir.
            session.execute(delete(ResourceOwner).where(
                ResourceOwner.resource_type == KIND_REPO, ResourceOwner.resource_key == key,
                ResourceOwner.source == "auto", ResourceOwner.user_id != user_id))
    session.flush()
    return {"added": added, "removed": removed}


def set_resource_owners(session: Session, kind: str, key: str, user_ids: Iterable[int], *,
                        created_by: int, add_only: bool = False) -> Dict[str, List[int]]:
    """Replace or extend the team. Only explicitly selected automatic owners become manual."""
    if kind not in KINDS:
        raise ValueError(kind)
    repo = session.get(Repository, int(key), with_for_update=True, populate_existing=True) if kind == KIND_REPO else None
    if kind == KIND_REPO and repo is None:
        raise ValueError(key)
    if kind != KIND_REPO:
        session.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"resource-owners:{kind}:{key}", 0))))
    current = {row.user_id: row for row in session.scalars(select(ResourceOwner).where(
        ResourceOwner.resource_type == kind, ResourceOwner.resource_key == key,
    ).with_for_update())}
    requested = set(user_ids)
    wanted = set(session.scalars(select(User.id).where(
        User.id.in_(requested), User.is_active.is_(True) | User.id.in_(current),
    )))
    if wanted != requested:
        raise ValueError("Unavailable owner")
    added = sorted(wanted - current.keys())
    removed = [] if add_only else sorted(current.keys() - wanted)
    promoted = sorted(uid for uid in wanted & current.keys() if current[uid].source == "auto")
    for uid in removed:
        session.delete(current[uid])
    for uid in promoted:
        current[uid].source = "manual"
        current[uid].created_by_user_id = created_by
    for uid in added:
        session.add(ResourceOwner(user_id=uid, resource_type=kind, resource_key=key, source="manual",
                                  created_by_user_id=created_by))
    return {"added": added, "removed": removed, "promoted": promoted}


@dataclass(frozen=True)
class SourceOwner:
    """Bir kaynagin sorumlusu (yonetici ozetinde "kimi uyarmali" bilgisi)."""
    user_id: int
    username: str
    full_name: Optional[str]
    email: Optional[str]
    active: bool

    @property
    def label(self) -> str:
        return (self.full_name or "").strip() or self.username


_OWNER_FIELDS = (User.id, User.username, User.full_name, User.email, User.is_active)


def _direct_owners(session: Session, kind: str, keys: Iterable[str]) -> List[tuple[str, SourceOwner]]:
    """[(kaynak anahtari, sorumlu)] -- panel listeleri ve gunluk ozet ayni atamayi okur."""
    return [(key, SourceOwner(*fields)) for key, *fields in session.execute(
        select(ResourceOwner.resource_key, *_OWNER_FIELDS).join(User, User.id == ResourceOwner.user_id)
        .where(ResourceOwner.resource_type == kind, ResourceOwner.resource_key.in_(sorted(keys)))
        .order_by(User.username)).all()]


def source_owners(session: Session, kind: str, sources: Iterable[Any]) -> Dict[Any, List[SourceOwner]]:
    """{kaynak: [sorumlular]} -- `sources` ogelerinin kendi turundeki anahtari: repo = github_repo_id, host = hosts.id,
    imaj = DIGEST. Sorumlusu olmayan kaynak sozlukte YOKTUR. Imaj sorumlusu `scope_for_user` ile ayni kuraldir
    (imaj adi sahibi + imajin gectigi reponun sahibi + imajin calistigi sunucunun sahibi)."""
    wanted = {s for s in sources if s is not None}
    if not wanted:
        return {}
    out: Dict[Any, List[SourceOwner]] = {}

    def add(source: Any, owner: SourceOwner) -> None:
        bucket = out.setdefault(source, [])
        if owner not in bucket:
            bucket.append(owner)

    if kind in (KIND_REPO, KIND_HOST):
        by_key = {str(s): s for s in wanted}
        for key, owner in _direct_owners(session, kind, by_key):
            add(by_key[key], owner)
        return out
    if kind != KIND_IMAGE:
        raise ValueError(kind)
    users: Dict[int, SourceOwner] = {}
    keys: Dict[int, Dict[str, Set[str]]] = {}
    for kind, key, *fields in session.execute(
        select(ResourceOwner.resource_type, ResourceOwner.resource_key, *_OWNER_FIELDS)
        .join(User, User.id == ResourceOwner.user_id).order_by(User.username)
    ).all():
        owner = SourceOwner(*fields)
        users[owner.user_id] = owner
        keys.setdefault(owner.user_id, {k: set() for k in KINDS})[kind].add(key)
    for user_id, owned_keys_ in keys.items():
        digests = image_digests_for(session, owned_keys_[KIND_IMAGE], _int_keys(owned_keys_[KIND_REPO]),
                                    _int_keys(owned_keys_[KIND_HOST]))
        for digest in sorted(digests & wanted):
            add(digest, users[user_id])
    return out


def owner_names_by_key(session: Session, kind: str, keys: Iterable[Any]) -> Dict[str, List[str]]:
    wanted = {str(key) for key in keys}
    if not wanted:
        return {}
    names: Dict[str, List[str]] = {}
    for key, owner in _direct_owners(session, kind, wanted):
        names.setdefault(key, []).append(owner.username)
    return names


def owners_of(session: Session, kind: str, key: Any) -> List[User]:
    return list(session.execute(
        select(User).join(ResourceOwner, ResourceOwner.user_id == User.id).where(
            ResourceOwner.resource_type == kind, ResourceOwner.resource_key == str(key)).order_by(User.username)
    ).scalars().all())


def owner_counts(session: Session) -> Dict[int, Dict[str, int]]:
    """user_id -> {repo, image, host: adet}."""
    out: Dict[int, Dict[str, int]] = {}
    for user_id, kind in session.execute(
        select(ResourceOwner.user_id, ResourceOwner.resource_type)
    ).all():
        bucket = out.setdefault(user_id, {k: 0 for k in KINDS})
        bucket[kind] = bucket.get(kind, 0) + 1
    return out


def delete_resource_owners(session: Session, kind: str, key: Any) -> int:
    """Kaynak silinince sahiplik kayitlari da silinir (yetim kayit kalmasin)."""
    rows = session.execute(
        select(ResourceOwner).where(ResourceOwner.resource_type == kind, ResourceOwner.resource_key == str(key))
    ).scalars().all()
    for row in rows:
        session.delete(row)
    return len(rows)


# ---- bildirim alicilari ----------------------------------------------------------------------------------

@dataclass
class OwnerRecipient:
    user_id: int
    username: str
    email: str
    scope: AccessScope
    # Kisisel tercih (users.notify_events): olay -> acik/kapali; eksik anahtar = acik.
    events: Optional[Dict[str, bool]] = None
    # Kisisel gunluk ozet bicimi ("text" | "both"); None = yoneticinin kurali.
    digest_format: Optional[str] = None

    def wants(self, event_type: Optional[str]) -> bool:
        return event_type is None or bool((self.events or {}).get(event_type, True))


class Audience(list):
    """Bildirim alicilari. Liste ogeleri = Bildirimler sayfasindaki EK alicilar (hesabi olmayan adresler, her seyi
    alir); `owners` = hesap sahipleri: yonetici tam yetkiyle her seyi, goruntuleyici yalniz kendi kaynaklariyla
    ilgili bildirimi alir (ikisi de kisisel tercihiyle). Duz liste bekleyen eski kod degismeden calisir; `bool`
    sahip varsa da dogrudur."""

    def __init__(self, everyone: Iterable[str] = (), owners: Iterable[OwnerRecipient] = ()):
        super().__init__(everyone)
        self.owners: List[OwnerRecipient] = list(owners)

    def __bool__(self) -> bool:
        return len(self) > 0 or bool(self.owners)


def recipients_for(recipients: Any, kind: str, key: Any, event_type: Optional[str] = None) -> List[str]:
    """Bir kaynaga ait bildirimin alicilari: genel alicilar + o kaynagin kapsamindaki, o olayi kapatmamis
    sahipler (tekrarsiz)."""
    out: List[str] = list(recipients or [])
    for owner in getattr(recipients, "owners", ()):
        if owner.scope.allows(kind, key) and owner.wants(event_type) and owner.email not in out:
            out.append(owner.email)
    return out


def owner_recipients(session: Session, allowed_domains: Iterable[str]) -> List[OwnerRecipient]:
    """E-posta adresi izinli alan adinda olan, aktif ve bildirim almayi kapatmamis hesaplar (2026-12-28):
    yoneticiler TUM kaynaklar icin (tam yetki), goruntuleyiciler en az bir kaynagi varsa yalniz kendi kaynaklari
    icin. Yoneticinin adresi artik ek alici listesine yazilmaz; hesabindaki adrese kendiliginden gider."""
    from core.notifications import split_recipients  # dongusel import olmasin

    domains = list(allowed_domains)
    users = session.execute(
        select(User).where(User.role.in_(("admin", "viewer")), User.is_active.is_(True), User.email.is_not(None),
                           User.notify_email.is_(True)).order_by(User.role, User.username)
    ).scalars().all()
    out: List[OwnerRecipient] = []
    for user in users:
        if not domains or not split_recipients([user.email], domains)[0]:
            continue
        scope = scope_for_user(session, user)
        if scope.empty:
            continue
        out.append(OwnerRecipient(user_id=user.id, username=user.username, email=user.email, scope=scope,
                                  events=user.notify_events, digest_format=user.digest_format))
    return out


def account_emails(session: Session) -> Dict[str, User]:
    """Kucuk harfli e-posta -> hesap. Bir hesabin adresi ek alici olarak KULLANILMAZ (2026-12-28): yonetici kendi
    tercihiyle tum bildirimleri zaten alir, goruntuleyici yalniz kendi kaynaklarinin bildirimini alabilir."""
    out: Dict[str, User] = {}
    for user in session.execute(select(User).where(User.email.is_not(None)).order_by(User.id)).scalars():
        address = (user.email or "").strip().lower()
        if address:
            out.setdefault(address, user)
    return out


def extra_recipients(session: Session, addresses: Iterable[str]) -> List[str]:
    """Ek alici listesinden hesaplara ait adresler cikmis hali (gonderimde kullanilan liste)."""
    accounts = account_emails(session)
    return [a for a in addresses if a.strip().lower() not in accounts]


def resource_options(session: Session, kind: str) -> List[Dict[str, str]]:
    """Selectable ownership keys and labels for a single resource type."""
    if kind == KIND_REPO:
        repos = session.execute(select(Repository.github_repo_id, Repository.full_name).order_by(Repository.full_name))
        return [{"key": str(rid), "label": name} for rid, name in repos]
    if kind == KIND_HOST:
        hosts = session.execute(select(Host.id, Host.hostname, Host.environment).order_by(Host.hostname))
        return [{"key": str(hid), "label": f"{name} ({env})"} for hid, name, env in hosts]
    if kind == KIND_IMAGE:
        return [{"key": name, "label": name} for name in known_image_names(session)]
    return []


def resource_choices(session: Session) -> Dict[str, List[Dict[str, str]]]:
    return {kind: resource_options(session, kind) for kind in KINDS}


def owner_labels(session: Session, keys: Dict[str, Set[str]]) -> Dict[str, List[str]]:
    """Kullanicinin sahip oldugu kaynaklarin okunur adlari (silinmis kaynak anahtariyla gosterilir)."""
    repo_ids = _int_keys(keys.get(KIND_REPO, ()))
    host_ids = _int_keys(keys.get(KIND_HOST, ()))
    repos = dict(session.execute(select(Repository.github_repo_id, Repository.full_name)
                                 .where(Repository.github_repo_id.in_(repo_ids))).all()) if repo_ids else {}
    hosts = dict(session.execute(select(Host.id, Host.hostname).where(Host.id.in_(host_ids))).all()) if host_ids else {}
    return {
        KIND_REPO: sorted(repos.get(int(k), f"#{k}") if k.isdigit() else k for k in keys.get(KIND_REPO, ())),
        KIND_HOST: sorted(hosts.get(int(k), f"#{k}") if k.isdigit() else k for k in keys.get(KIND_HOST, ())),
        KIND_IMAGE: sorted(keys.get(KIND_IMAGE, ())),
    }


__all__ = [
    "AccessScope", "Audience", "FULL_ACCESS", "KINDS", "KIND_HOST", "KIND_IMAGE", "KIND_REPO", "OwnerRecipient",
    "delete_resource_owners", "image_digests_for", "image_name_index", "image_owner_name", "known_image_names", "owned_keys",
    "owner_counts", "owner_labels", "owner_recipients", "owners_of", "recipients_for", "resource_choices", "resource_options",
    "account_emails", "extra_recipients",
    "SourceOwner", "scope_for_user", "set_owned", "set_resource_owners", "source_owners",
]
