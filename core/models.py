"""SQLAlchemy modelleri. Asama 1: repositories, jobs, scan_triggers,
system_heartbeats. Asama 2: scan_runs, advisory_mirror_syncs,
component_snapshots, kev_entries, epss_scores, findings, finding_events,
finding_sources (master_prompt.md 3.4, 4.5, 7-Asama 2). Asama 3: users,
sessions, audit_log, api_tokens, secret_findings, secret_finding_events
(master_prompt.md 4.4, 5, 7-Asama 3)."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy import false as sa_false
from sqlalchemy import true as sa_true
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


# V3 R2: varsayilan dalin sentinel ref'i (gercek dal adi degisse bile kararli).
DEFAULT_REF = "@default"


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (
        CheckConstraint("discovered_via in ('github_app','manual_pat','connection')", name="repositories_discovered_via_check"),
    )

    github_repo_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    full_name: Mapped[str] = mapped_column(String(500), nullable=False, unique=True)
    owner: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(255), nullable=False)
    visibility: Mapped[str] = mapped_column(String(20), nullable=False)
    archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    fork: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # A3/A10 (master_prompt.md 6): "Repo bazli tarama politikasi (dahil/
    # harici + gerekce, audit'li)". True ise orchestrator bu repoyu
    # yoklama/tetikleme dongulerinde ATLAR (bkz. orchestrator/main.py
    # _poll_tick, orchestrator/triggers.py consume_triggers_and_enqueue).
    scan_excluded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scan_exclude_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Panelden GitHub token ile repo ekleme (hibrit model, 2026-11-10 kullanici
    # karari): repo GitHub App'in org-wide kesfinden mi ('github_app',
    # varsayilan/mevcut davranis) yoksa admin'in panelden girdigi bir
    # fine-grained PAT ile mi ('manual_pat') eklendigini isaretler. Tarama
    # zamaninda hangi token kullanilacagini bu alan belirler (bkz.
    # orchestrator/github_auth.py::resolve_token_for_repo, core.models.RepoCredential).
    discovered_via: Mapped[str] = mapped_column(String(20), nullable=False, default="github_app", server_default="github_app")
    # GitHub baglantisi (2026-12-11): discovered_via='connection' repolar token'i bu baglantidan alir (GithubConnection).
    connection_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("github_connections.id", ondelete="SET NULL"), nullable=True, index=True)
    # master_prompt.md 3.2.1: Hat A (Asama 2) bu alani HEAD SHA karsilastirmasinda kullanir.
    last_seen_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    # master_prompt.md 4.4: secret taramasi icin ayri takip -- `last_scanned_sha..HEAD`
    # araligi (Hat A'nin last_seen_sha'sindan BAGIMSIZ, Asama 3).
    last_scanned_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    # V3-2 D1: imaj referanslarinin (Dockerfile/compose) son BASARILI toplanma zamani;
    # NULL = hic toplanmadi (ozellik yeni acildiysa geri-doldurma isi bunu hedefler).
    image_refs_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    contributors_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        CheckConstraint("status in ('pending','running','done','failed')", name="jobs_status_check"),
        Index("ix_jobs_claim", "status", "priority", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    job_type: Mapped[str] = mapped_column(String(50), nullable=False)
    repo_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # master_prompt.md 3.4: (tip, repo, sha/blob_sha, scanner_version) -> ayni is iki kez islenmez.
    idempotency_key: Mapped[str] = mapped_column(String(300), nullable=False, unique=True)
    # Dusuk sayi = yuksek oncelik (0 = en yuksek). master_prompt.md 3.5: taze commit
    # isleri toplu islerden once calisir.
    priority: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=100)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=5)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ScanTrigger(Base):
    __tablename__ = "scan_triggers"
    __table_args__ = (
        CheckConstraint("source in ('poll','manual','webhook','reconcile')", name="scan_triggers_source_check"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    source: Mapped[str] = mapped_column(String(20), nullable=False)
    # Webhook payload'indan gelen SHA gibi GUVENILMEYEN bilgi icin serbest not;
    # gercek durum her zaman GitHub API'den okunur (master_prompt.md 3.5).
    note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class SystemHeartbeat(Base):
    """Watchdog'un izledigi, her bilesenin "son basarili" zaman damgasi
    (master_prompt.md 6 "Dead man's switch"). Asama 1'de sadece orchestrator
    claim-loop'u yazar; Asama 2'de hat_a_daily/hat_b_daily gibi satirlar eklenecek."""

    __tablename__ = "system_heartbeats"

    component: Mapped[str] = mapped_column(String(100), primary_key=True)
    last_success_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    detail: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


# --- Asama 2: Hat A / Hat B / Finding modeli --------------------------------


class ScanRun(Base):
    """Her extraction/match calistirmasinin denetim kaydi (master_prompt.md
    4.5: "Her scan/match run: repo, branch, commit SHA, lockfile blob
    SHA'lari, scanner adi+surumu, advisory DB zaman damgasi, ham cikti
    referansi"). RESOLVED kurali ve sanity-gate bu tabloya bakarak karar verir."""

    __tablename__ = "scan_runs"
    __table_args__ = (
        CheckConstraint(
            "run_type in ('extraction','immediate_match','daily_match','secret_scan','image_scan','host_scan')",
            name="scan_runs_run_type_check",
        ),
        CheckConstraint(
            "status in ('success','partial','failed','needs_review')", name="scan_runs_status_check"
        ),
        Index("ix_scan_runs_repo_type", "repo_id", "run_type", "started_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    run_type: Mapped[str] = mapped_column(String(30), nullable=False)
    repo_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    ref: Mapped[str] = mapped_column(String(255), nullable=False, default=DEFAULT_REF, server_default=DEFAULT_REF)
    commit_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    lockfile_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    lockfile_blob_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    scanner_name: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    scanner_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    advisory_db_as_of: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    # Sanity-gate detayi: dosya basina {path, blob_sha, status} listesi,
    # bilesen sayisi oncesi/sonrasi vb. (master_prompt.md 3.2.7).
    details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    raw_output_ref: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AdvisoryMirrorSync(Base):
    """Advisory/KEV/EPSS senkron geçmişi (zaman damgası+checksum kaydı,
    master_prompt.md 3.3/5). Bulgu kapatma kuralı bu tabloya bakar: taze
    ve başarılı bir senkron olmadan hiçbir bulgu RESOLVED olamaz."""

    __tablename__ = "advisory_mirror_syncs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(50), nullable=False)  # ör. 'osv-npm', 'kev', 'epss'
    synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    succeeded: Mapped[bool] = mapped_column(Boolean, nullable=False)
    item_count: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    checksum: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class ComponentSnapshot(Base):
    """Hat A ciktisi: bir lockfile'daki bilesen listesi (master_prompt.md
    3.2.6). Eslestirme stratejisinden bagimsiz sorgulanabilir (blast
    radius, coverage icin, bkz. 3.3). `is_current=False` olanlar gecmis
    (audit) icin tutulur, aktif eslestirmede kullanilmaz."""

    __tablename__ = "component_snapshots"
    __table_args__ = (
        Index("ix_component_snapshots_current_lookup", "repo_id", "lockfile_path", "is_current"),
        Index("ix_component_snapshots_unique_set", "ecosystem", "name", "version", "is_current"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    lockfile_path: Mapped[str] = mapped_column(Text, nullable=False)
    # V3 R2: (repo, ref) snapshot -- '@default' = varsayilan dal (geriye uyumlu).
    ref: Mapped[str] = mapped_column(String(255), nullable=False, default=DEFAULT_REF, server_default=DEFAULT_REF)
    lockfile_blob_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_run_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(30), nullable=False)
    purl: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(String(200), nullable=False)
    scope: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")  # prod/dev/optional/unknown
    relation: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")  # direct/transitive/unknown
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class KevEntry(Base):
    """CISA KEV katalogu (master_prompt.md 2/4.6). CVE ID anahtar."""

    __tablename__ = "kev_entries"

    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    date_added: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    vulnerability_name: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class EpssScore(Base):
    """EPSS skorlari (master_prompt.md 4.6). CVE ID anahtar, en son senkrondan
    gelen tek skor tutulur (gecmis trend Asama 4 kapsaminda ayrica ele alinabilir)."""

    __tablename__ = "epss_scores"

    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    score: Mapped[float] = mapped_column(Numeric(6, 5), nullable=False)
    percentile: Mapped[float] = mapped_column(Numeric(6, 5), nullable=False)
    as_of_date: Mapped[date] = mapped_column(Date, nullable=False)
    synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class Finding(Base):
    """SCA bulgusu (master_prompt.md 4.2, 4.3, 4.5). Dogal anahtar: repo +
    lockfile yolu + component (purl+surum) + canonical vulnerability ID."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint(
            "repo_id", "ref", "lockfile_path", "purl", "version", "canonical_vulnerability_id",
            name="uq_findings_natural_key",
        ),
        CheckConstraint(
            "verification_status in ('VERIFIED','NEEDS_REVIEW')", name="findings_verification_status_check"
        ),
        CheckConstraint(
            "lifecycle_status in ('OPEN','IN_PROGRESS','RESOLVED','REOPENED','FALSE_POSITIVE',"
            "'NOT_AFFECTED','ACCEPTED_RISK')",
            name="findings_lifecycle_status_check",
        ),
        CheckConstraint(
            "fix_status in ('PATCH_AVAILABLE','NO_FIX_YET','FIX_UNKNOWN','WONT_FIX',"
            "'CONSTRAINT_BLOCKED','WORKAROUND')",
            name="findings_fix_status_check",
        ),
        Index("ix_findings_repo_status", "repo_id", "lifecycle_status"),
        Index("ix_findings_component", "ecosystem", "package_name", "version"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ref: Mapped[str] = mapped_column(String(255), nullable=False, default=DEFAULT_REF, server_default=DEFAULT_REF)
    lockfile_path: Mapped[str] = mapped_column(Text, nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(30), nullable=False)
    purl: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(String(200), nullable=False)
    scope: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    relation: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")

    canonical_vulnerability_id: Mapped[str] = mapped_column(String(100), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)

    severity_cvss_vector: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity_cvss_score: Mapped[Optional[float]] = mapped_column(Numeric(3, 1), nullable=True)
    severity_source: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    severity_conflict: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)

    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_added_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    epss_score: Mapped[Optional[float]] = mapped_column(Numeric(6, 5), nullable=True)
    epss_percentile: Mapped[Optional[float]] = mapped_column(Numeric(6, 5), nullable=True)

    fix_status: Mapped[str] = mapped_column(String(30), nullable=False, default="FIX_UNKNOWN")
    fix_version: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    fix_version_is_major_bump: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    verification_status: Mapped[str] = mapped_column(String(20), nullable=False)
    needs_review_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    lifecycle_status: Mapped[str] = mapped_column(String(20), nullable=False, default="OPEN")
    baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_scan_run_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class FindingEvent(Base):
    """Append-only olay gecmisi (master_prompt.md 4.3: "kim/ne zaman/neden/kanit")."""

    __tablename__ = "finding_events"

    scan_run_id: Mapped[Optional[int]] = mapped_column(BigInteger, index=True)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    from_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    to_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    actor: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class FindingSource(Base):
    """Bir bulgunun hangi scan_run'lardan kanit aldigi (master_prompt.md
    4.5: "Finding birden cok kaynaktan kanit alabilir (scan_sources)")."""

    __tablename__ = "finding_sources"
    __table_args__ = (UniqueConstraint("finding_id", "scan_run_id", name="uq_finding_sources"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    scan_run_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    raw_vulnerability_id: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


# --- Asama 3: auth, audit, API tokens, secret findings ----------------------


class User(Base):
    """Yerel hesap (master_prompt.md 5 "Uygulama guvenligi"). Harici IdP yok.
    TOTP (2FA) KULLANICI KARARIYLA KALDIRILDI (2026-11-09, bkz.
    docs/ASSUMPTIONS.md #14) -- sadece parola ile giris yapilir."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role in ('admin','viewer')", name="users_role_check"),
        CheckConstraint("digest_format in ('text', 'both')", name="users_digest_format_check"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    full_name: Mapped[Optional[str]] = mapped_column(String(120))
    avatar: Mapped[Optional[bytes]] = mapped_column(LargeBinary, deferred=True)
    avatar_large: Mapped[Optional[bytes]] = mapped_column(LargeBinary, deferred=True)
    avatar_version: Mapped[Optional[str]] = mapped_column(String(16))
    # argon2id hash (core.auth) -- DUZ METIN PAROLA ASLA TUTULMAZ.
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_login_attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # A6 "Bugun" ekrani (master_prompt.md 6): "son ziyaretinden beri yeni
    # olanlar rozetle". NULL = henuz hic ziyaret yok -> hicbir sey "yeni"
    # sayilmaz (ilk ziyarette tum gecmis bulgular yanlislikla yeni gorunmesin).
    last_dashboard_visit_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # Kaynak sahipligi (2026-12-10): sahibi oldugu kaynaklarin bildirimleri bu adrese gider (core/access.py).
    # NULL = kisisel bildirim yok. `notify_email` kullanicinin kendi tercihidir (Bildirimler sayfasi).
    email: Mapped[Optional[str]] = mapped_column(String(254), nullable=True)
    notify_email: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    # Kisisel tercih (2026-12-25): olay -> acik/kapali; NULL ya da eksik anahtar = acik (core/access.py).
    notify_events: Mapped[Optional[dict[str, bool]]] = mapped_column(JSONB, nullable=True)
    # Kisisel gunluk ozet bicimi: "text" | "both"; NULL = yoneticinin bildirim kuralindaki bicim.
    digest_format: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    # Otomatik sahip atama (2026-12-11): bu kullanicinin GitHub kullanici adi. Repoda en cok commit atan kisiyi
    # panel kullanicisina esler (core/owner_assignment.py). NULL = eslesmemis. Buyuk/kucuk harf ayrimi yok (benzersiz).
    github_login: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class RepoContributor(Base):
    """Reponun en cok commit atan kisileri (GitHub `contributors` verisi, varsayilan dal): yalniz kamuya acik
    GitHub kullanici adi + commit sayisi -- e-posta / ad SAKLANMAZ. Orchestrator doldurur, panel yalniz okur."""

    __tablename__ = "repo_contributors"
    __table_args__ = (UniqueConstraint("repo_id", "login", name="uq_repo_contributors"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("repositories.github_repo_id", ondelete="CASCADE"), nullable=False, index=True)
    login: Mapped[str] = mapped_column(String(100), nullable=False)
    contributions: Mapped[int] = mapped_column(Integer, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ResourceOwner(Base):
    """Kaynak sahipligi (2026-12-10 kullanici istegi): kullanici <-> repo / imaj adi / sunucu. Goruntuleyici
    yalniz sahibi oldugu kaynaklari gorur ve yalniz onlar icin bildirim alir (core/access.py). Anahtar
    bicimleri: repo = github_repo_id, host = hosts.id, image = 'registry/depo' (etiketsiz)."""

    __tablename__ = "resource_owners"
    __table_args__ = (
        UniqueConstraint("user_id", "resource_type", "resource_key", name="uq_resource_owners"),
        CheckConstraint("resource_type in ('repo','image','host')", name="resource_owners_type_check"),
        Index("ix_resource_owners_resource", "resource_type", "resource_key"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(10), nullable=False)
    resource_key: Mapped[str] = mapped_column(String(500), nullable=False)
    # 'manual' = yonetici atadi; 'auto' = en cok commit atan kisi kuraliyla atandi (core/owner_assignment.py).
    # Otomatik atama yalniz 'auto' satirlari yonetir; 'manual' satirlara ve elle degisen repolara dokunmaz.
    source: Mapped[str] = mapped_column(String(10), nullable=False, default="manual", server_default="manual")
    created_by_user_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Session(Base):
    """Sunucu tarafi oturum kaydi (master_prompt.md 5: "Oturum cerezi HttpOnly
    + Secure + SameSite, bosta zaman asimi"). Cerezde SADECE bu id tutulur;
    DB-destekli olmasi admin'e "oturumu zorla kapat" imkani verir."""

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # rastgele token (hash degil, kendisi)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    """master_prompt.md 5: "giris, durum degisikligi, suppression,
    kullanici/rol/ayar/API-token degisikligi, export." Append-only."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    actor_username: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    target_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    detail: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ApiToken(Base):
    """master_prompt.md 5: "Read-only API token'lari (hash'li saklanir,
    scope'lu, sureli, audit'li)". Token'in kendisi SADECE olusturulurken
    gosterilir, DB'de yalnizca hash'i tutulur."""

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    scope: Mapped[str] = mapped_column(String(20), nullable=False, default="read")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SecretFinding(Base):
    """Secret bulgusu (master_prompt.md 4.4 -- SCA'dan FARKLI kurallar):
    koddan silinince RESOLVED OLMAZ, sadece admin "rotate edildi" onayiyla
    kapanir. Ham secret degeri hicbir sutunda TUTULMAZ -- sadece hash'i."""

    __tablename__ = "secret_findings"
    __table_args__ = (
        UniqueConstraint("repo_id", "custom_fingerprint", name="uq_secret_findings_natural_key"),
        CheckConstraint(
            "lifecycle_status in ('OPEN','ROTATED','FALSE_POSITIVE','ACCEPTED_RISK')",
            name="secret_findings_lifecycle_status_check",
        ),
        Index("ix_secret_findings_repo_status", "repo_id", "lifecycle_status"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(100), nullable=False)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    # Kendi fingerprint'imiz: rule_id + file_path + secret-content-hash
    # (satirdan BAGIMSIZ, kararli -- bkz. docs/ASSUMPTIONS.md #3).
    custom_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    # Gitleaks'in KENDI fingerprint'i (satir numarasina bagli, sadece kanit/referans).
    gitleaks_fingerprint: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    secret_content_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    commit_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    line_number: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    entropy: Mapped[Optional[float]] = mapped_column(Numeric(6, 3), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    # master_prompt.md 4.4: koddan kaldirilmis olmak RESOLVED yapmaz, sadece
    # bu bayrak False olur (FIX_PENDING benzeri ara sinyal).
    present_in_current_code: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    lifecycle_status: Mapped[str] = mapped_column(String(20), nullable=False, default="OPEN")
    baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    rotated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    rotated_by_user_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    rotation_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class SecretFindingEvent(Base):
    """Append-only olay gecmisi (secret_findings icin, finding_events'in esi)."""

    __tablename__ = "secret_finding_events"

    scan_run_id: Mapped[Optional[int]] = mapped_column(BigInteger, index=True)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    secret_finding_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    from_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    to_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    actor: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


# --- Asama 4: ayarlar (SLA/bildirim) + bildirim idempotency ------------------


class Setting(Base):
    """Admin'in panelden degistirdigi ayarlar (master_prompt.md 6 A10):
    SLA hedef sureleri, bildirim kanali aç/kapat + alici listesi. SMTP
    sunucu parametreleri BURADA DEGIL -- sunucu config'inde (core/config.py,
    env) kalir (master_prompt.md 5: "SMTP sunucu parametreleri sunucu
    config'inde kalir"). Secret iceren degerler (ör. Teams webhook URL'si)
    bu tabloda SADECE sifreli yazilmalidir -- su an (Asama 4 part 3) hicbir
    secret-iceren ayar burada TUTULMUYOR (Teams webhook'u kapsam disi,
    bkz. docs/ASSUMPTIONS.md)."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
    updated_by_user_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)


class NotificationLog(Base):
    """master_prompt.md 6 "Gurultu kontrolleri": ayni olay/alici/kanal
    ucluzu BIR KEZ gonderilir -- uq_notification_log_dedup bunu DB
    seviyesinde garanti eder (ON CONFLICT DO NOTHING ile idempotent yazim,
    bkz. core/notifications.py)."""

    __tablename__ = "notification_log"
    __table_args__ = (
        UniqueConstraint("dedup_key", "channel", "recipient", name="uq_notification_log_dedup"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(300), nullable=False)
    channel: Mapped[str] = mapped_column(String(20), nullable=False)
    recipient: Mapped[str] = mapped_column(String(300), nullable=False)
    subject: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


# --- Faz 1 (2026-11-10): panelden GitHub token ile repo ekleme (hibrit model) ----


class RepoOnboardingRequest(Base):
    """Admin'in panelden girdigi "owner/repo + PAT" istegi. `repositories.
    github_repo_id` onboarding ANINDA henuz bilinmiyor (GitHub'in kendi
    numeric ID'si, sadece GitHub'a sorulunca ogrenilir) -- bu yuzden istek
    burada AYRI tutulur; orchestrator GitHub'dan cozup dogruladiktan SONRA
    asil `repositories` satirini yazar (discovered_via='manual_pat') ve
    bu istegi 'validated' yapar. Token DEGERI hicbir zaman log'a/audit_log'a
    yazilmaz -- SADECE burada (Fernet ile sifreli) ve basariyla cozulunce
    `repo_credentials`'ta durur."""

    __tablename__ = "repo_onboarding_requests"
    __table_args__ = (
        CheckConstraint("status in ('pending','validated','failed')", name="repo_onboarding_requests_status_check"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    owner: Mapped[str] = mapped_column(String(255), nullable=False)
    repo_name: Mapped[str] = mapped_column(String(255), nullable=False)
    encrypted_token: Mapped[str] = mapped_column(Text, nullable=False)
    requested_by_user_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    resolved_github_repo_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    validated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class RepoCredential(Base):
    """discovered_via='manual_pat' bir repo icin kalici kimlik bilgisi.
    GitHub App'in installation token'inin tersine, bu repo App'in gorebildigi
    kapsamin DISINDA -- taramanin HER adiminda (extraction, secret_scan) bu
    repoya ozel token kullanilir (bkz. orchestrator/github_auth.py::
    resolve_token_for_repo). Fernet ile sifreli (core/backup_crypto.py,
    Teams webhook ile AYNI mekanizma, ayri bir anahtar dosyasi:
    REPO_TOKEN_ENCRYPTION_KEY_PATH) -- ham token hicbir zaman duz metin
    DB sutununda tutulmaz."""

    __tablename__ = "repo_credentials"

    github_repo_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    encrypted_token: Mapped[str] = mapped_column(Text, nullable=False)
    added_by_user_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
    last_validated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_validation_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


# --- GitHub baglantilari (2026-12-11): bir token -> cok repo -----------------------------------------------------


class GithubConnection(Base):
    """Admin'in panelden girdigi TEK token ve kapsam ayarlari. Token `repo_token_encryption_key` ile sifreli
    (RepoCredential ile ayni anahtar); suresi dolunca yalniz burada yenilenir, bagli tum repolar onu kullanir.

    mode     : 'discover' = token'in gordugu repolar listelenir (ilk senkrondan sonra admin secer, sonra yeni
               repolar `auto_add_new` ise kendiliginden eklenir) | 'list' = yalniz admin'in yazdigi repolar.
    status   : 'pending' (dogrulama bekliyor) | 'preview' (ilk liste hazir, admin secimi bekleniyor) |
               'active' | 'error' (`last_error`).
    Panel GitHub'a hic baglanmaz: tum GitHub cagrilarini orchestrator yapar (orchestrator/connections.py)."""

    __tablename__ = "github_connections"
    __table_args__ = (
        CheckConstraint("mode in ('discover','list')", name="github_connections_mode_check"),
        CheckConstraint("status in ('pending','preview','active','error')", name="github_connections_status_check"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    encrypted_token: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(String(20), nullable=False, default="discover", server_default="discover")
    # Virgullu org/kullanici adlari (buyuk/kucuk harf duyarsiz). Bos = token'in gordugu tum sahipler.
    owner_filter: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    auto_add_new: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    skip_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    skip_forks: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending", server_default="pending")
    token_login: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    token_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    sync_requested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class GithubConnectionRepo(Base):
    """Bir baglantinin gordugu (ya da listeyle istenen) repo ve admin'in secimi.
    state: 'pending' (listede yazili, henuz GitHub'a sorulmadi) | 'visible' | 'gone' (token artik gormuyor) |
    'not_found' (listede yazili ama token goremiyor / yok)."""

    __tablename__ = "github_connection_repos"
    __table_args__ = (
        CheckConstraint("state in ('pending','visible','gone','not_found')", name="github_connection_repos_state_check"),
        UniqueConstraint("connection_id", "full_name", name="uq_github_connection_repos_name"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    connection_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("github_connections.id", ondelete="CASCADE"), nullable=False, index=True)
    github_repo_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    full_name: Mapped[str] = mapped_column(String(500), nullable=False)
    default_branch: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    visibility: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    fork: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    selected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    state: Mapped[str] = mapped_column(String(20), nullable=False, default="pending", server_default="pending")
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# --- V3-1: ek ref'ler (R2) ve lockfile'siz manifest bagimliliklari (R4) -----


class RepoRef(Base):
    """Repo basina TAKIP EDILEN ek branch/tag (R2). Varsayilan dal burada
    TUTULMAZ (Repository.default_branch + DEFAULT_REF)."""

    __tablename__ = "repo_refs"
    __table_args__ = (
        UniqueConstraint("repo_id", "ref", name="uq_repo_refs_repo_ref"),
        CheckConstraint("kind in ('branch','tag')", name="repo_refs_kind_check"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ref: Mapped[str] = mapped_column(String(255), nullable=False)  # 'heads/release/1.2' | 'tags/v1.0.0'
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    last_seen_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ManifestDependency(Base):
    """Lockfile'i OLMAYAN manifest'in surum KISITI (R4). Cozulmus surum degildir:
    eslesme aralik kesisimiyle yapilir ve en fazla 'POSSIBLY_AFFECTED' (Needs
    Review) uretir, asla VERIFIED degil."""

    __tablename__ = "manifest_dependencies"
    __table_args__ = (Index("ix_manifest_deps_current", "repo_id", "ref", "manifest_path", "is_current"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ref: Mapped[str] = mapped_column(String(255), nullable=False, default=DEFAULT_REF, server_default=DEFAULT_REF)
    manifest_path: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_blob_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_run_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(30), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    version_constraint: Mapped[str] = mapped_column(String(200), nullable=False)
    scope: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

# --- V3-2: imaj CVE taramasi (D1, D3-D6) -------------------------------------
# Tasarim karari (docs/V3_ANALYSIS.md 10): imaj bulgulari `findings`'ten AYRI
# tablolarda, DIGEST basina TEK KEZ tutulur; hangi repo/host'un o digest'i
# kullandigi `repo_image_refs` (V3-4'te `image_instances`) ile baglanir.


class Image(Base):
    """Digest ile tanimli bir imaj (icerigi degil, ENVANTERI). Imaj katmanlari
    taramadan sonra SILINIR; saklanan: CycloneDX envanteri (gzip) + OS meta."""

    __tablename__ = "images"
    __table_args__ = (
        CheckConstraint("status in ('pending','ready','not_assessed','failed')", name="images_status_check"),
    )

    digest: Mapped[str] = mapped_column(String(100), primary_key=True)  # 'sha256:<64 hex>'
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    not_assessed_reason: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    os_family: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    eosl: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    size_bytes: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    component_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    sbom_gz: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    sbom_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    pull_attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    last_error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    pulled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # A2: envanterin kaynagi ('registry' | 'archive' = elle ice aktarilan docker save arsivi) ve imajin
    # bir hostta CALISIRKEN gorulup gorulmedigi (kapanis nedeni IMAGE_NOT_RUNNING / IMAGE_NOT_REFERENCED).
    acquired_via: Mapped[str] = mapped_column(String(10), nullable=False, default="registry", server_default="registry")
    seen_running_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_matched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_match_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    last_match_db_as_of: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
    # repositories.scan_excluded ile AYNI desen: admin bu imaji gecici olarak cekim/eslestirmeden
    # cikarabilir (ör. sunulması planlanan bir imaj, kaldirilacak eski bir surum). Mevcut bulgular
    # listede kalir ama guncellenmez (bkz. orchestrator/images.py acquire_image/images_needing_match).
    scan_excluded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    scan_exclude_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class RepoImageRef(Base):
    """D1: repodaki Dockerfile*/compose*.yml icindeki FROM/image: referansi.
    `status='unresolved'` (cozulemeyen ARG/degisken) Coverage'da UNRESOLVED_REF."""

    __tablename__ = "repo_image_refs"
    __table_args__ = (
        CheckConstraint("kind in ('dockerfile','compose')", name="repo_image_refs_kind_check"),
        CheckConstraint("status in ('resolved','unresolved')", name="repo_image_refs_status_check"),
        Index("ix_repo_image_refs_repo", "repo_id", "ref", "is_current"),
        Index("ix_repo_image_refs_digest", "digest"),
        Index("ix_repo_image_refs_platform_digest", "platform_digest"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ref: Mapped[str] = mapped_column(String(255), nullable=False, default=DEFAULT_REF, server_default=DEFAULT_REF)
    path: Mapped[str] = mapped_column(Text, nullable=False)
    blob_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(12), nullable=False)
    line_no: Mapped[int] = mapped_column(Integer, nullable=False)
    stage: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)  # Dockerfile asama adi / compose servis adi
    raw_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    image_name: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)  # normalize (registry/repo:tag[@digest])
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    note: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    digest: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    digest_resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # A2: `digest` (etiketin gosterdigi; index olabilir) icindeki platform manifesti = `images` anahtari.
    platform_digest: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    resolve_error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ImageFinding(Base):
    """Bir imajdaki (digest) paket + advisory bulgusu. Dogal anahtar: digest +
    paket + surum + canonical advisory ID. Trivy'nin vendor `Status`'u
    `fix_status`'a eslenir (core/image_model.py)."""

    __tablename__ = "image_findings"
    __table_args__ = (
        UniqueConstraint("image_digest", "pkg_key", "version", "canonical_vulnerability_id", name="uq_image_findings_key"),
        CheckConstraint(
            "lifecycle_status in ('OPEN','IN_PROGRESS','RESOLVED','REOPENED','FALSE_POSITIVE','NOT_AFFECTED','ACCEPTED_RISK')",
            name="image_findings_lifecycle_check",
        ),
        CheckConstraint(
            "fix_status in ('PATCH_AVAILABLE','NO_FIX_YET','FIX_UNKNOWN','WONT_FIX')", name="image_findings_fix_check"
        ),
        Index("ix_image_findings_digest_status", "image_digest", "lifecycle_status"),
        Index("ix_image_findings_vuln", "canonical_vulnerability_id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    image_digest: Mapped[str] = mapped_column(String(100), nullable=False)
    pkg_key: Mapped[str] = mapped_column(String(500), nullable=False)  # purl, yoksa 'class:type:ad'
    pkg_class: Mapped[str] = mapped_column(String(20), nullable=False)  # 'os-pkgs' | 'lang-pkgs'
    pkg_type: Mapped[str] = mapped_column(String(30), nullable=False)  # debian, alpine, npm, pip ...
    package_name: Mapped[str] = mapped_column(String(300), nullable=False)
    version: Mapped[str] = mapped_column(String(200), nullable=False)
    purl: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    canonical_vulnerability_id: Mapped[str] = mapped_column(String(100), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    severity_label: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    severity_cvss_score: Mapped[Optional[float]] = mapped_column(Numeric(3, 1), nullable=True)
    severity_cvss_vector: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    severity_source: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    data_source: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # Trivy DataSource.ID (debian, nvd, ghsa...)
    vendor_status: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)  # Trivy Status (ham)
    engines: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=lambda: ["trivy"], server_default=text("'[\"trivy\"]'::jsonb"))
    engine_conflict: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_added_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    epss_score: Mapped[Optional[float]] = mapped_column(Numeric(6, 5), nullable=True)
    epss_percentile: Mapped[Optional[float]] = mapped_column(Numeric(6, 5), nullable=True)
    fix_status: Mapped[str] = mapped_column(String(30), nullable=False, default="FIX_UNKNOWN")
    fix_version: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    fix_note: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    lifecycle_status: Mapped[str] = mapped_column(String(20), nullable=False, default="OPEN")
    resolved_reason: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scan_run_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ImageFindingEvent(Base):
    __tablename__ = "image_finding_events"

    scan_run_id: Mapped[Optional[int]] = mapped_column(BigInteger, index=True)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    from_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    to_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    actor: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

# --- V3-3: sunucu (host) OS CVE taramasi (S1-S7) -----------------------------------------------


class Host(Base):
    """S1 sunucu envanteri. SSH ozel anahtari BURADA TUTULMAZ: `credential_ref` yalniz executor'in
    anahtar dizinindeki dosya ADIdir. `host_key` = PINLI host genel anahtari (zorunlu; parola girisi yok)."""

    __tablename__ = "hosts"
    __table_args__ = (
        CheckConstraint("environment in ('prod','nonprod')", name="hosts_environment_check"),
        CheckConstraint("ssh_port between 1 and 65535", name="hosts_port_check"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    ssh_port: Mapped[int] = mapped_column(Integer, nullable=False, default=22, server_default="22")
    ssh_user: Mapped[str] = mapped_column(String(64), nullable=False)
    credential_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    host_key: Mapped[str] = mapped_column(Text, nullable=False)  # 'ssh-ed25519 AAAA...' (tek satir)
    host_key_fingerprint: Mapped[str] = mapped_column(String(100), nullable=False)  # 'SHA256:...'
    environment: Mapped[str] = mapped_column(String(10), nullable=False, default="nonprod", server_default="nonprod")
    owner: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    scan_frequency_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24, server_default="24")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    # son basarili toplamadan: os/kernel
    os_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    os_version_id: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    os_pretty: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    kernel: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    eosl: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_collect_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_collect_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    last_collect_error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    last_success_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # A1: zamanlama (gunluk limit, bakim penceresi, elle istek) ve toplayici/runtime meta verisi
    maintenance_window: Mapped[Optional[str]] = mapped_column(String(11), nullable=True)  # 'HH:MM-HH:MM' UTC
    collect_requested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)  # toplayici calismis olabilecek son an
    collector_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    runtime: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)  # docker | podman | none
    runtime_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    image_inventory_status: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    image_inventory_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class HostScan(Base):
    """Bir toplamanin envanteri (+ eslestirme turu). Ham cikti `raw_collections`'ta tutulur ve islenince
    silinir; kalici envanter `sbom_gz` (son N tarama) -- yeni CVE cikinca hostlara BAGLANMADAN yeniden
    eslestirilir. `gate_reason` dolu tarama SONRAKI taramalar icin TABAN OLAMAZ (S6)."""

    __tablename__ = "host_scans"
    __table_args__ = (
        CheckConstraint(
            "status in ('collected','success','partial','failed','collect_failed','inventory')", name="host_scans_status_check"
        ),
        Index("ix_host_scans_host", "host_id", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    gate_reason: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    raw_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    package_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ignored_kernel_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    third_party_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    third_party_packages: Mapped[Optional[list[Any]]] = mapped_column(JSONB, nullable=True)
    sbom_gz: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_matched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_match_db_as_of: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class HostFinding(Base):
    __tablename__ = "host_findings"
    __table_args__ = (
        UniqueConstraint("host_id", "canonical_vulnerability_id", "source_package", name="uq_host_findings_source_key"),
        CheckConstraint(
            "lifecycle_status in ('OPEN','IN_PROGRESS','RESOLVED','REOPENED','FALSE_POSITIVE','NOT_AFFECTED','ACCEPTED_RISK')",
            name="host_findings_lifecycle_check",
        ),
        CheckConstraint(
            "fix_status in ('PATCH_AVAILABLE','NO_FIX_YET','FIX_UNKNOWN','WONT_FIX')", name="host_findings_fix_check"
        ),
        Index("ix_host_findings_host_status", "host_id", "lifecycle_status"),
        Index("ix_host_findings_vuln", "canonical_vulnerability_id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    pkg_key: Mapped[str] = mapped_column(String(500), nullable=False)
    pkg_class: Mapped[str] = mapped_column(String(20), nullable=False)
    pkg_type: Mapped[str] = mapped_column(String(30), nullable=False)
    package_name: Mapped[str] = mapped_column(String(300), nullable=False)
    version: Mapped[str] = mapped_column(String(200), nullable=False)
    purl: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    canonical_vulnerability_id: Mapped[str] = mapped_column(String(100), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    severity_label: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    severity_cvss_score: Mapped[Optional[float]] = mapped_column(Numeric(3, 1), nullable=True)
    severity_cvss_vector: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    severity_source: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    data_source: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    vendor_status: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    # S6: anahtar kaynak paket; `binary_packages` = etkilenen kurulu ikili paketler.
    source_package: Mapped[str] = mapped_column(String(300), nullable=False)
    binary_packages: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    engines: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=lambda: ["trivy"], server_default=text("'[\"trivy\"]'::jsonb"))
    engine_conflict: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_added_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    epss_score: Mapped[Optional[float]] = mapped_column(Numeric(6, 5), nullable=True)
    epss_percentile: Mapped[Optional[float]] = mapped_column(Numeric(6, 5), nullable=True)
    fix_status: Mapped[str] = mapped_column(String(30), nullable=False, default="FIX_UNKNOWN")
    fix_version: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    fix_note: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    lifecycle_status: Mapped[str] = mapped_column(String(20), nullable=False, default="OPEN")
    resolved_reason: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scan_run_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class CollectionJob(Base):
    """A1: orchestrator yazar, executor OKUR (kisitli DB rolu: yalniz durum kolonlarini gunceller).
    Baglanti bilgisi `hosts`'un KOPYASIdir: executor `hosts` tablosuna erisemez."""

    __tablename__ = "collection_jobs"
    __table_args__ = (
        CheckConstraint("status in ('pending','running','done','failed','cancelled')", name="collection_jobs_status_check"),
        Index("uq_collection_jobs_active_host", "host_id", unique=True, postgresql_where=text("status in ('pending','running')")),
        Index("ix_collection_jobs_status", "status", "not_before"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False, default="pending", server_default="pending")
    reason: Mapped[str] = mapped_column(String(12), nullable=False, default="scheduled", server_default="scheduled")
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    maintenance_window: Mapped[Optional[str]] = mapped_column(String(11), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    ssh_port: Mapped[int] = mapped_column(Integer, nullable=False)
    ssh_user: Mapped[str] = mapped_column(String(64), nullable=False)
    credential_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    host_key: Mapped[str] = mapped_column(Text, nullable=False)
    environment: Mapped[str] = mapped_column(String(10), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    claimed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)


class RawCollection(Base):
    """A1: executor'in yazdigi ham sonuc (GUVENILMEYEN bayt dizisi). Host kimligi `job_id` uzerinden
    okunur; executor'in beyan ettigi baska kimlik yoktur. Islenince `payload` NULL'lanir."""

    __tablename__ = "raw_collections"
    __table_args__ = (
        CheckConstraint("payload IS NULL OR octet_length(payload) <= 10485760", name="raw_collections_payload_size_check"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(BigInteger, nullable=False, unique=True)
    outcome: Mapped[str] = mapped_column(String(40), nullable=False)  # 'ok' | hata kodu
    executed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)  # toplayici calismis olabilir mi
    payload: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    payload_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    detail: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    processed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class ImageInstance(Base):
    """A1: hostta CALISAN container -> imaj eslesmesi, anahtar (host, container adi). Container env/mount/
    komut/label/port/ag bilgisi TOPLANMAZ. `origin`: registry manifestiyle dogrulama sonucu
    (core/image_origin.py); `RepoDigests` tek basina registry kaniti DEGILDIR."""

    __tablename__ = "image_instances"
    __table_args__ = (
        UniqueConstraint("host_id", "container_name", name="uq_image_instances_host_container"),
        Index("ix_image_instances_digest", "platform_digest"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    container_name: Mapped[str] = mapped_column(String(255), nullable=False)
    runtime: Mapped[str] = mapped_column(String(10), nullable=False)
    image_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    image_id: Mapped[str] = mapped_column(String(80), nullable=False)  # 'sha256:<hex>'
    digest_hint: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    repo_digests: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    image_created: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    os: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    arch: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    origin: Mapped[str] = mapped_column(String(30), nullable=False, default="pending", server_default="pending")
    registry_repo: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    index_digest: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    platform_digest: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    config_digest: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    size_bytes: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)  # manifest katman toplami (sikistirilmis)
    origin_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    running: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    # A2 kapanis korumasi: container imaji degisince onceki digest, yeni imajin kaynagi belirlenene VE
    # gate'ten gecmis bir envanter degisikligi dogrulayana kadar "kullanimda" sayilir.
    held_digest: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    confirmed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    import_approved_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)  # arsiv ice aktarma onayi
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class HostFindingEvent(Base):
    __tablename__ = "host_finding_events"

    scan_run_id: Mapped[Optional[int]] = mapped_column(BigInteger, index=True)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    from_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    to_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    actor: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
