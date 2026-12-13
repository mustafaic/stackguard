"""Keep the originating scan on finding lifecycle events."""
import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None

_SOURCES = (
    ("finding", "finding_id", """r.run_type IN ('daily_match', 'immediate_match')
        AND (r.repo_id IS NULL OR (r.repo_id = f.repo_id AND r.ref = f.ref
             AND (r.lockfile_path IS NULL OR r.lockfile_path = f.lockfile_path)))
        AND (e.event_type = 'RESOLVED' OR EXISTS (
            SELECT 1 FROM finding_sources s WHERE s.finding_id = f.id AND s.scan_run_id = r.id
        ))"""),
    ("secret_finding", "secret_finding_id", "r.run_type = 'secret_scan' AND r.repo_id = f.repo_id"),
    ("host_finding", "finding_id", "r.run_type = 'host_scan' AND r.details->>'host_id' = f.host_id::text"),
    ("image_finding", "finding_id", "r.run_type = 'image_scan' AND r.details->>'digest' = f.image_digest"),
)


def upgrade() -> None:
    for prefix, key, target in _SOURCES:
        table = f"{prefix}_events"
        op.add_column(table, sa.Column("scan_run_id", sa.BigInteger(), nullable=True))
        # Repo and secret runs use PostgreSQL now(), just like events. Host/image
        # runs use the application clock instead. Use their shared transaction
        # only for this one-time backfill, never as a persistent key.
        same_batch = "r.started_at = e.created_at" if prefix in ("finding", "secret_finding") else "r.xmin = e.xmin"
        op.execute(f"""
            WITH candidates AS (
                SELECT e.id, r.id AS run_id, r.details->>lower(e.event_type) AS expected,
                       count(*) OVER (PARTITION BY e.id) AS matches,
                       count(*) OVER (PARTITION BY r.id, e.event_type) AS found
                FROM {table} e
                JOIN {prefix}s f ON f.id = e.{key}
                JOIN scan_runs r ON {same_batch} AND {target}
                WHERE e.actor = 'system' AND (
                    (e.event_type = 'CREATED' AND e.reason IN ('baseline', 'new_finding')) OR
                    (e.event_type = 'RESOLVED' AND e.reason = 'not_present_in_latest_successful_scan') OR
                    (e.event_type = 'REOPENED' AND e.reason IN ('seen_again', 'component_vulnerability_seen_again'))
                ) AND r.details->>lower(e.event_type) ~ '^[1-9][0-9]*$'
            )
            UPDATE {table} e SET scan_run_id = c.run_id FROM candidates c
            WHERE c.id = e.id AND c.matches = 1 AND c.found::text = c.expected
        """)
        op.create_index(f"ix_{table}_scan_run_id", table, ["scan_run_id"])


def downgrade() -> None:
    for prefix, _, _ in _SOURCES:
        op.drop_column(f"{prefix}_events", "scan_run_id")
