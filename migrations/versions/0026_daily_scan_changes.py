"""Recover changes from daily scans sharing the same transaction timestamp."""
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The two daily matchers use separate PostgreSQL savepoints, but now() is
    # identical for both. Only accept a unique writing transaction and the
    # complete reported batch. Never infer closure from today's finding status.
    op.execute("""
        WITH candidates AS (
            SELECT e.id, r.id AS run_id, r.details->>'resolved' AS expected,
                   count(*) OVER (PARTITION BY e.id) AS matches,
                   count(*) OVER (PARTITION BY r.id) AS found
            FROM finding_events e JOIN scan_runs r
              ON r.started_at = e.created_at AND r.xmin = e.xmin
            WHERE e.scan_run_id IS NULL AND e.actor = 'system'
              AND e.event_type = 'RESOLVED' AND e.reason = 'not_present_in_latest_successful_scan'
              AND r.run_type = 'daily_match' AND r.repo_id IS NULL
              AND r.details->>'resolved' ~ '^[1-9][0-9]*$'
        )
        UPDATE finding_events e SET scan_run_id = c.run_id FROM candidates c
        WHERE e.id = c.id AND c.matches = 1 AND c.found::text = c.expected
          AND NOT EXISTS (SELECT 1 FROM finding_events other
                          WHERE other.scan_run_id = c.run_id AND other.event_type = 'RESOLVED')
    """)
    # Older manifest summaries omitted reopened counts. A positive observation
    # has its own finding_sources row identifying the scan.
    op.execute("""
        WITH matches AS (
            SELECT e.id, min(r.id) AS run_id
            FROM finding_events e
            JOIN finding_sources s ON s.finding_id = e.finding_id
            JOIN scan_runs r ON r.id = s.scan_run_id AND r.started_at = e.created_at
            WHERE e.scan_run_id IS NULL AND e.actor = 'system' AND e.event_type = 'REOPENED'
              AND e.reason = 'component_vulnerability_seen_again'
              AND r.run_type = 'daily_match' AND r.scanner_name = 'manifest-range'
              AND r.details->>'reopened' IS NULL
            GROUP BY e.id HAVING count(*) = 1
        )
        UPDATE finding_events e SET scan_run_id = m.run_id FROM matches m WHERE e.id = m.id
    """)


def downgrade() -> None:
    # Keep recovered links, which are valid on 0025 as well.
    pass
