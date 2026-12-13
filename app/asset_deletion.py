"""Transactional, panel-only removal. Source systems and shared image names stay intact."""
import datetime as dt

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from core.image_model import resolve_for_removed_host
from core.image_usage import digests_in_use
from core.access import KIND_HOST, KIND_REPO, delete_resource_owners
from core.models import (
    CollectionJob, Host, HostFinding, HostFindingEvent, HostScan, RawCollection,
    ComponentSnapshot, Finding, FindingEvent, FindingSource, GithubConnectionRepo, Image,
    ImageFinding, ImageFindingEvent, ImageInstance, Job, ManifestDependency, RepoCredential,
    RepoImageRef, RepoOnboardingRequest, RepoRef, Repository, ScanRun, ScanTrigger,
    SecretFinding, SecretFindingEvent,
)


def remove_repo(db: Session, repo: Repository) -> dict | None:
    rid = repo.github_repo_id
    # Lock queued work too so it cannot be claimed between the check and deletion.
    jobs = db.scalars(select(Job.status).where(Job.repo_id == rid, Job.status.in_(("pending", "running")))
                      .with_for_update()).all()
    if "running" in jobs:
        return None
    # Keep the connection's catalogue entry deselected. A fresh entry could be auto-selected.
    db.execute(update(GithubConnectionRepo).where(GithubConnectionRepo.github_repo_id == rid).values(selected=False))
    db.execute(delete(RepoCredential).where(RepoCredential.github_repo_id == rid))
    db.execute(delete(RepoOnboardingRequest).where(RepoOnboardingRequest.resolved_github_repo_id == rid))
    ids = select(Finding.id).where(Finding.repo_id == rid)
    db.execute(delete(FindingEvent).where(FindingEvent.finding_id.in_(ids)))
    db.execute(delete(FindingSource).where(FindingSource.finding_id.in_(ids)))
    secrets = select(SecretFinding.id).where(SecretFinding.repo_id == rid)
    db.execute(delete(SecretFindingEvent).where(SecretFindingEvent.secret_finding_id.in_(secrets)))
    for model in (Finding, SecretFinding, ComponentSnapshot, ManifestDependency, RepoRef, RepoImageRef,
                  ScanRun, ScanTrigger, Job):
        db.execute(delete(model).where(model.repo_id == rid))
    detail = {"full_name": repo.full_name, "owners_removed": delete_resource_owners(db, KIND_REPO, rid)}
    db.delete(repo)  # repo_contributors cascades via the foreign key.
    return detail


def remove_image(db: Session, image: Image) -> dict:
    digest = image.digest
    ids = select(ImageFinding.id).where(ImageFinding.image_digest == digest)
    db.execute(delete(ImageFindingEvent).where(ImageFindingEvent.finding_id.in_(ids)))
    count = db.execute(delete(ImageFinding).where(ImageFinding.image_digest == digest)).rowcount
    db.execute(delete(ScanRun).where(ScanRun.run_type == "image_scan", ScanRun.details["digest"].astext == digest))
    # Only clear resolution results. Keep Dockerfile declarations and running container inventory.
    db.execute(update(RepoImageRef).where(RepoImageRef.platform_digest == digest).values(
        platform_digest=None, digest_resolved_at=None, resolve_error=None))
    db.execute(update(RepoImageRef).where(RepoImageRef.digest == digest).values(
        digest=None, digest_resolved_at=None, resolve_error=None))
    db.execute(update(ImageInstance).where(ImageInstance.platform_digest == digest).values(
        platform_digest=None, origin="pending", origin_checked_at=None, import_approved_by=None, confirmed_at=None))
    db.execute(update(ImageInstance).where(ImageInstance.held_digest == digest).values(held_digest=None))
    db.delete(image)
    return {"findings_removed": count}


def remove_host(db: Session, host: Host) -> dict | None:
    host_id = host.id
    jobs = db.scalars(select(CollectionJob.status).where(CollectionJob.host_id == host_id,
                      CollectionJob.status.in_(("pending", "running"))).with_for_update()).all()
    if "running" in jobs:
        return None
    detail = {"hostname": host.hostname, "ip": host.ip}
    db.execute(delete(ScanRun).where(ScanRun.run_type == "host_scan", ScanRun.details["host_id"].astext == str(host_id)))
    scan_ids = db.execute(select(HostScan.id).where(HostScan.host_id == host_id)).scalars().all()
    finding_ids = db.execute(select(HostFinding.id).where(HostFinding.host_id == host_id)).scalars().all()
    if finding_ids:
        db.query(HostFindingEvent).filter(HostFindingEvent.finding_id.in_(finding_ids)).delete(synchronize_session=False)
        db.query(HostFinding).filter(HostFinding.host_id == host_id).delete(synchronize_session=False)
    if scan_ids:
        db.query(HostScan).filter(HostScan.host_id == host_id).delete(synchronize_session=False)
    job_ids = db.execute(select(CollectionJob.id).where(CollectionJob.host_id == host_id)).scalars().all()
    if job_ids:
        db.query(RawCollection).filter(RawCollection.job_id.in_(job_ids)).delete(synchronize_session=False)
        db.query(CollectionJob).filter(CollectionJob.host_id == host_id).delete(synchronize_session=False)
    used = db.execute(
        select(ImageInstance.platform_digest, ImageInstance.held_digest).where(ImageInstance.host_id == host_id)
    ).all()
    db.query(ImageInstance).filter(ImageInstance.host_id == host_id).delete(synchronize_session=False)
    db.flush()
    orphaned = {d for row in used for d in row if d} - digests_in_use(db)
    detail["image_findings_closed"] = resolve_for_removed_host(db, orphaned)
    detail["owners_removed"] = delete_resource_owners(db, KIND_HOST, host_id)
    db.delete(host)
    return detail
