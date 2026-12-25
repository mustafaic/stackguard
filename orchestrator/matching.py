"""Hat B: eslestirme -- anlik (commit sonrasi) ve gunluk tam
(master_prompt.md 3.3).

Anlik: bir repo'nun degisen lockfile blob'u DOGRUDAN worker'a verilir
(S2 stratejisi, bkz. docs/MATCHING_SPIKE.md), sonuc o repo'nun
bulgularina islenir -- dakikalar icinde geri bildirim.

Gunluk tam: TUM repolardaki benzersiz (ecosystem,name,version) kumesi
cikarilir, sentetik bir CycloneDX SBOM olusturulur (S1), worker'a BIR KEZ
verilir (repo sayisi kadar degil); sonuc TUM ilgili (repo,lockfile)
ikilisine dagitilir. Boylece her gun N repo yerine M (<<N) benzersiz
bilesen eslestirilir (master_prompt.md 3.1).

RESOLVED kurali icin DB tazeligi sarti: bkz. is_advisory_data_fresh().
"""

from __future__ import annotations

import datetime as dt
import json
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from adapters.osv_scanner import NormalizedPackageMatch, run as run_osv_scanner_binary
from core.finding_model import (
    STATUS_RESOLVED,
    BuiltFinding,
    build_findings_for_component,
    component_key,
    ingest_lockfile_findings,
    normalize_version_for_ecosystem,
)
from core.lockfile_parser import ParsedComponent
from core.enrichment import enrich_findings
from core.config import load_settings
from core.infra_notifications import sca_email_html, sca_email_text
from core.settings_store import effective_panel_url, notification_rules
from core.repo_cycle import in_daily_scope
from core.models import DEFAULT_REF, AdvisoryMirrorSync, ComponentSnapshot, Finding, Repository, ScanRun
from core.access import KIND_REPO, recipients_for
from core.notifications import (
    CHANNEL_EMAIL,
    EVENT_CRITICAL_SCA_FINDING,
    SmtpSettings,
    TeamsSettings,
    build_minimal_teams_text,
    record_and_maybe_send,
    record_and_maybe_send_teams,
    should_notify_critical_sca,
)
from core.worker_protocol import (
    WorkerJob,
    clear_staging,
    is_result_ready,
    read_result,
    serialized_staging,
    stage_input_file,
    write_job,
)

WORKER_JOB_TIMEOUT_SECONDS = 180
WORKER_POLL_INTERVAL_SECONDS = 0.3

# master_prompt.md 3.3: "Bulgu kapatma icin ek kosul: ... DB taze olmali
# (maksimum yas config'de)". Hangi kaynaklarin "zorunlu taze" sayildigi.
REQUIRED_FRESH_SOURCES = ("kev", "epss")


@serialized_staging
def run_osv_scan_job(
    staging_dir: Path, binary_path: str, db_cache_dir: str, input_filename: str, content: bytes,
    timeout_seconds: int = WORKER_JOB_TIMEOUT_SECONDS, db_profile: Optional[str] = None,
) -> Tuple[int, List[NormalizedPackageMatch]]:
    """Worker'a bir 'osv_scan' isi verir (dosya tabanli protokol uzerinden,
    gercek calistirmada worker/main.py bunu isler). Donen: (exit_code, matches)."""
    from adapters.osv_scanner import parse as parse_osv_output

    clear_staging(staging_dir)
    stage_input_file(staging_dir, input_filename, content)
    write_job(staging_dir, WorkerJob(job_id=str(uuid.uuid4()), job_kind="osv_scan", input_filename=input_filename, db_profile=db_profile))

    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if is_result_ready(staging_dir):
            result = read_result(staging_dir)
            clear_staging(staging_dir)
            matches = parse_osv_output(result.stdout) if result.exit_code in (0, 1) else []
            return result.exit_code, matches
        time.sleep(WORKER_POLL_INTERVAL_SECONDS)
    clear_staging(staging_dir)
    raise RuntimeError(f"Worker osv_scan zaman asimi: {input_filename}")


def required_fresh_sources(ecosystems: Optional[Iterable[str]] = None) -> List[str]:
    """V3-0 B3: v2'de yalniz KEV/EPSS zorunluydu; OSV ekosistem DB'si bayat
    olsa bile 'taze' gorunuyordu. Artik kullanilan HER ekosistemin
    `osv-<ekosistem>` kaynagi de zorunlu (kullanilmayan ekosistem engellemez)."""
    return [*REQUIRED_FRESH_SOURCES, *(f"osv-{e}" for e in sorted(set(ecosystems or [])))]


def is_advisory_data_fresh(session: Session, max_age_seconds: int, ecosystems: Optional[Iterable[str]] = None) -> bool:
    """master_prompt.md 3.3/4.6: senkron basarisiz/bayatsa hicbir bulgu
    kapanmaz. Zorunlu kaynaklarin (KEV, EPSS + ilgili OSV ekosistemleri)
    HER BIRI icin en son BASARILI senkron max_age_seconds icinde olmali."""
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=max_age_seconds)
    for source in required_fresh_sources(ecosystems):
        latest = session.execute(
            select(func.max(AdvisoryMirrorSync.synced_at)).where(
                AdvisoryMirrorSync.source == source, AdvisoryMirrorSync.succeeded.is_(True)
            )
        ).scalar_one_or_none()
        if latest is None or latest < cutoff:
            return False
    return True


def current_ecosystems(session: Session, repo_id: Optional[int] = None) -> List[str]:
    stmt = select(ComponentSnapshot.ecosystem).where(ComponentSnapshot.is_current.is_(True)).distinct()
    if repo_id is not None:
        stmt = stmt.where(ComponentSnapshot.repo_id == repo_id)
    else:
        stmt = stmt.where(in_daily_scope(ComponentSnapshot))
    return list(session.execute(stmt).scalars().all())


def _notify_critical_sca_findings(
    session: Session, created_findings: List[Finding], smtp_settings: Optional[SmtpSettings], notify_recipients: Optional[List[str]],
    teams_settings: Optional[TeamsSettings] = None,
) -> None:
    """master_prompt.md 6 'Iletisim modeli': 'KEV'de olan veya CVSS >= 9
    SCA bulgusu (baseline degil) -> ANINDA'. Kanal konfigure/acik degilse
    (smtp_settings None veya alici yoksa) core.notifications zaten no-op
    doner -- burada erken cikis SADECE gereksiz dongu/sorguyu atlar.

    Teams kanali (varsa) AYRI ve PARALEL calisir -- e-posta govdesinin
    aksine docs/THREAT_MODEL.md 9 geregi paket/CVE detayi ICERMEZ (bkz.
    core.notifications.build_minimal_teams_text)."""
    if not created_findings or (not (smtp_settings and notify_recipients) and not teams_settings):
        return
    config = load_settings()
    rules = notification_rules(session)
    repo_names: Dict[int, str] = {}
    for finding in created_findings:
        cvss = float(finding.severity_cvss_score) if finding.severity_cvss_score is not None else None
        if not should_notify_critical_sca(kev=finding.kev, cvss_score=cvss, is_baseline=finding.baseline,
                                          critical_cvss_threshold=rules["critical_min_cvss"],
                                          kev_always=rules["kev_always"]):
            continue
        # "Yalniz yamasi yayimlanmislar" kapsami: KEV olmayan yamasiz bulgu simdi gonderilmez; yama cikinca
        # core/infra_notifications.py::notify_sca_fix_published ayni dedup anahtariyla gonderir.
        if smtp_settings and notify_recipients and smtp_settings.wants_fix(finding.fix_status, finding.kev):
            if finding.repo_id not in repo_names:
                repo = session.get(Repository, finding.repo_id)
                repo_names[finding.repo_id] = repo.full_name if repo else str(finding.repo_id)
            subject, body = sca_email_text(finding, repo_names[finding.repo_id],
                                           effective_panel_url(session, config.panel_base_url),
                                           tz_name=config.display_timezone)
            record_and_maybe_send(
                session, event_type=EVENT_CRITICAL_SCA_FINDING, dedup_key=f"finding:{finding.id}",
                channel=CHANNEL_EMAIL,
                recipients=recipients_for(notify_recipients, KIND_REPO, finding.repo_id, EVENT_CRITICAL_SCA_FINDING),
                subject=subject, body=body, smtp_settings=smtp_settings,
                html=sca_email_html(finding, repo_names[finding.repo_id],
                                    effective_panel_url(session, config.panel_base_url), tz_name=config.display_timezone),
            )
        if teams_settings and teams_settings.wants_fix(finding.fix_status, finding.kev):
            teams_text = build_minimal_teams_text(EVENT_CRITICAL_SCA_FINDING)
            record_and_maybe_send_teams(
                session, event_type=EVENT_CRITICAL_SCA_FINDING, dedup_key=f"finding:{finding.id}",
                title=teams_text["title"], text=teams_text["text"], teams_settings=teams_settings,
            )


def run_immediate_match(
    session: Session,
    staging_dir: Path,
    osv_binary_path: str,
    db_cache_dir: str,
    repo_id: int,
    lockfile_path: str,
    lockfile_blob_sha: str,
    lockfile_content: bytes,
    db_is_fresh: bool,
    is_baseline: bool = False,
    smtp_settings: Optional[SmtpSettings] = None,
    notify_recipients: Optional[List[str]] = None,
    teams_settings: Optional[TeamsSettings] = None,
    ref: str = DEFAULT_REF,
) -> ScanRun:
    """Bir repo'nun TEK bir degisen lockfile'i icin anlik eslestirme
    (master_prompt.md 3.3: "commit sonrasi aninda eslestirme")."""
    scan_run = ScanRun(
        run_type="immediate_match", repo_id=repo_id, ref=ref, lockfile_path=lockfile_path,
        lockfile_blob_sha=lockfile_blob_sha, scanner_name="osv-scanner", status="success",
    )
    session.add(scan_run)
    session.flush()

    try:
        exit_code, matches = run_osv_scan_job(
            staging_dir, osv_binary_path, db_cache_dir, lockfile_path.rsplit("/", 1)[-1], lockfile_content
        )
    except Exception as exc:  # noqa: BLE001
        scan_run.status = "failed"
        scan_run.error = str(exc)
        scan_run.finished_at = dt.datetime.now(dt.timezone.utc)
        return scan_run

    if exit_code not in (0, 1):
        scan_run.status = "failed"
        scan_run.error = f"osv-scanner exit_code={exit_code}"
        scan_run.finished_at = dt.datetime.now(dt.timezone.utc)
        return scan_run

    components = session.execute(
        select(ComponentSnapshot).where(
            ComponentSnapshot.repo_id == repo_id, ComponentSnapshot.ref == ref,
            ComponentSnapshot.lockfile_path == lockfile_path, ComponentSnapshot.is_current.is_(True),
        )
    ).scalars().all()

    matches_by_key = {component_key(m.ecosystem, m.name, m.version): m for m in matches}
    unmatched = find_unmatched_vulnerable_packages(
        matches, {component_key(c.ecosystem, c.name, c.version) for c in components}
    )

    built: List[BuiltFinding] = []
    for comp in components:
        key = component_key(comp.ecosystem, comp.name, comp.version)
        match = matches_by_key.get(key)
        if match is None or not match.vulnerabilities:
            continue
        parsed = ParsedComponent(comp.ecosystem, comp.name, comp.version, comp.scope, comp.relation, comp.purl)
        built.extend(build_findings_for_component(repo_id, parsed, match))
    for bf in built:
        bf.lockfile_path = lockfile_path

    # DB bayatsa Hat B basariyla calismis olsa da bulgu KAPATILAMAZ (4.6);
    # ingest_lockfile_findings'e "success" DISINDA bir durum veririz.
    ingest_status = "success" if db_is_fresh else "needs_review"
    stats, created_findings = ingest_lockfile_findings(session, repo_id, lockfile_path, scan_run.id, ingest_status, built, is_baseline, ref=ref)
    # B1: KEV/EPSS bildirimden ONCE baglanmali (should_notify_critical_sca finding.kev'e bakar).
    enrich_findings(session, [f.id for f in created_findings])
    _notify_critical_sca_findings(session, created_findings, smtp_settings, notify_recipients, teams_settings)
    scan_run.details = {**stats, "db_fresh": db_is_fresh, **_unmatched_details(unmatched)}
    scan_run.finished_at = dt.datetime.now(dt.timezone.utc)
    return scan_run


UNMATCHED_SAMPLE_LIMIT = 20


def find_unmatched_vulnerable_packages(matches: List[NormalizedPackageMatch], component_keys: set) -> List[str]:
    """V3-0 B2 guvenlik agi: OSV-Scanner'in bildirdigi ZAFIYETLI bir paketin
    envanterde karsiligi yoksa (ad/surum temsili uyusmazligi) bulgu sessizce
    dusmesin -- scan_runs.details'e yazilir, Coverage'da gorunur."""
    out = []
    for m in matches:
        if m.vulnerabilities and component_key(m.ecosystem, m.name, m.version) not in component_keys:
            out.append(f"{m.ecosystem}:{m.name}@{m.version}")
    return out


def _unmatched_details(unmatched: List[str]) -> Dict[str, Any]:
    if not unmatched:
        return {}
    return {"unmatched_vulnerable_packages": len(unmatched), "unmatched_sample": unmatched[:UNMATCHED_SAMPLE_LIMIT]}


def build_synthetic_sbom(components: List[Tuple[str, str, str, Optional[str]]]) -> bytes:
    """S1 stratejisi (bkz. docs/MATCHING_SPIKE.md): gunluk tam eslestirme
    icin benzersiz bilesen kumesinden minimal bir CycloneDX 1.5 SBOM uretir."""
    cdx_components = []
    for ecosystem, name, version, purl in components:
        comp: Dict[str, Any] = {"type": "library", "name": name, "version": version}
        if purl:
            comp["purl"] = purl
        cdx_components.append(comp)
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": cdx_components}
    return json.dumps(doc).encode("utf-8")


def run_daily_match(
    session: Session, staging_dir: Path, osv_binary_path: str, db_cache_dir: str, db_is_fresh: bool,
    smtp_settings: Optional[SmtpSettings] = None, notify_recipients: Optional[List[str]] = None,
    teams_settings: Optional[TeamsSettings] = None,
) -> ScanRun:
    """Gunluk tam eslestirme: benzersiz bilesen kumesi -> sentetik SBOM ->
    TEK worker cagrisi -> tum (repo,lockfile) ikililerine dagitim."""
    scan_run = ScanRun(run_type="daily_match", status="success", scanner_name="osv-scanner")
    session.add(scan_run)
    session.flush()

    all_current = session.execute(
        select(ComponentSnapshot).where(ComponentSnapshot.is_current.is_(True), in_daily_scope(ComponentSnapshot))
    ).scalars().all()

    unique_components: Dict[Tuple[str, str, str], Optional[str]] = {}
    groups: Dict[Tuple[int, str, str], List[ComponentSnapshot]] = {}
    for comp in all_current:
        norm_version = normalize_version_for_ecosystem(comp.ecosystem, comp.version)
        key = (comp.ecosystem, comp.name, norm_version)
        unique_components.setdefault(key, comp.purl)
        groups.setdefault((comp.repo_id, comp.ref, comp.lockfile_path), []).append(comp)

    if not unique_components:
        scan_run.details = {"unique_components": 0}
        scan_run.finished_at = dt.datetime.now(dt.timezone.utc)
        return scan_run

    sbom_bytes = build_synthetic_sbom([(eco, name, ver, purl) for (eco, name, ver), purl in unique_components.items()])

    try:
        exit_code, matches = run_osv_scan_job(staging_dir, osv_binary_path, db_cache_dir, "bom.json", sbom_bytes)
    except Exception as exc:  # noqa: BLE001
        scan_run.status = "failed"
        scan_run.error = str(exc)
        scan_run.finished_at = dt.datetime.now(dt.timezone.utc)
        return scan_run

    if exit_code not in (0, 1):
        scan_run.status = "failed"
        scan_run.error = f"osv-scanner exit_code={exit_code}"
        scan_run.finished_at = dt.datetime.now(dt.timezone.utc)
        return scan_run

    matches_by_key = {component_key(m.ecosystem, m.name, m.version): m for m in matches}
    unmatched = find_unmatched_vulnerable_packages(
        matches, {component_key(e, n, v) for (e, n, v) in unique_components}
    )

    totals = {"created": 0, "updated": 0, "resolved": 0, "reopened": 0}
    ingest_status = "success" if db_is_fresh else "needs_review"
    for (repo_id, comp_ref, lockfile_path), comps in groups.items():
        built: List[BuiltFinding] = []
        for comp in comps:
            key = component_key(comp.ecosystem, comp.name, comp.version)
            match = matches_by_key.get(key)
            if match is None or not match.vulnerabilities:
                continue
            parsed = ParsedComponent(comp.ecosystem, comp.name, comp.version, comp.scope, comp.relation, comp.purl)
            built.extend(build_findings_for_component(repo_id, parsed, match))
        for bf in built:
            bf.lockfile_path = lockfile_path
        stats, created_findings = ingest_lockfile_findings(session, repo_id, lockfile_path, scan_run.id, ingest_status, built, is_baseline=False, ref=comp_ref)
        enrich_findings(session, [f.id for f in created_findings])
        _notify_critical_sca_findings(session, created_findings, smtp_settings, notify_recipients, teams_settings)
        for key in totals:
            totals[key] += stats[key]

    scan_run.details = {"unique_components": len(unique_components), "db_fresh": db_is_fresh, **totals, **_unmatched_details(unmatched)}
    scan_run.finished_at = dt.datetime.now(dt.timezone.utc)
    return scan_run
